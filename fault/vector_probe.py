"""Pod-local helper sent by kubectl exec. Only storage summaries cross the exec boundary."""

import errno
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
from uuid import UUID, uuid4


def check(ok):
    if not ok:
        raise ValueError("Invalid vector worker observation")


def catalog(action):
    rid = uuid4().hex
    frame = dict(version=1, nonce=os.environ["RUSTFS_CATALOG_WORKER_NONCE"], request_id=rid,
                 action=action, timeout_ms=35000)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(40)
        sock.connect(os.environ["RUSTFS_CATALOG_WORKER_SOCKET"])
        sock.sendall(json.dumps(frame).encode()+b"\n")
        with sock.makefile("rb") as stream:
            line = stream.readline(4*1024**2+1)
    check(line.endswith(b"\n"))
    reply = json.loads(line)
    check(reply["version"] == 1 and reply["request_id"] == rid and reply["status"] == "ok"
          and reply["node_id"] == os.environ["RUSTFS_CATALOG_WORKER_NODE_ID"])
    return reply["result"]


def canary(root):
    try:
        with tempfile.TemporaryDirectory(dir=root, prefix=".s3chaos-") as folder:
            with (Path(folder)/"canary").open("xb") as file:
                file.write(b"vector-io-probe")
                file.flush()
                os.fsync(file.fileno())
    except OSError as exc:
        if exc.errno not in (errno.EIO, errno.ENOSPC):
            raise
        return errno.errorcode[exc.errno]
    return "ok"


def shard_length(obj, size):
    # Current RustFS streaming bitrot prepends a 32-byte digest to every encoded block.
    data, block = obj["EcM"], obj["EcBSize"]
    check(data > 0 and block > 0 and size >= 0 and obj["CSumAlgo"] == 1)
    count, tail = divmod(size, block)
    full = (block + data - 1) // data
    return count * (full + 32) + ((tail + data - 1) // data + 32 if tail else 0)


def inspect_object(path, length, key):
    """Inspect the current XL2 object and its inline or external shards without exporting metadata."""
    import msgpack

    with (path/"xl.meta").open("rb") as file:
        check(file.read(4) == b"XL2 " and len(file.read(4)) == 4)
        outer = msgpack.Unpacker(file, raw=False, max_buffer_size=16*1024**2)
        stream = msgpack.Unpacker(raw=False)
        stream.feed(next(outer))
        header, version, count, _, body = (next(stream) for _ in range(5))
        check(header > 0 and version > 0 and count == 1)
        obj = msgpack.unpackb(body, raw=False)["V2Obj"]
        check(obj["Size"] == sum(obj["PartSizes"]) and obj["Size"] >= length)
        if not key:
            check(obj["Size"] == length)
        headers = {k.lower(): v for k, v in (obj["MetaUsr"] or {}).items()}
        if key:
            check(headers["x-amz-server-side-encryption"] == "aws:kms"
                  and headers["x-amz-server-side-encryption-aws-kms-key-id"] == key)
        if obj.get("DDir") and any(obj["DDir"]):
            directory = path/str(UUID(bytes=obj["DDir"]))
            if directory.is_dir():
                for number, size in zip(obj["PartNums"], obj["PartSizes"], strict=True):
                    check((directory/f"part.{number}").stat().st_size == shard_length(obj, size))
                return
        # Inline objects follow the metadata CRC and one inline encoding byte.
        next(outer)
        file.seek(8+outer.tell())
        check(file.read(1) == b"\x01")
        data = msgpack.unpackb(file.read(16*1024**2), raw=True)
        shard, = data.values()
        check(len(shard) == shard_length(obj, obj["Size"]))


def run(command):
    check(command["uid"] == os.environ["RUSTFS_CATALOG_WORKER_NODE_ID"])
    if command["action"] == "catalog":
        return catalog(command["request"])
    root = Path(command["root"])
    check(re.fullmatch(r"/[a-zA-Z0-9_-]+", str(root)) and root.is_mount() and (root/".rustfs.sys").is_dir())
    if command["action"] == "canary":
        return canary(root)
    physical = command["physical"]
    check(re.fullmatch("rustfs-v-(?:[a-f0-9]{32}|[a-f0-9]{48})", physical))
    base = root/physical
    if command["action"] == "retirement":
        pending = root/".rustfs.sys/s3vectors/catalog/bucket-pending-retirements/v1"
        return dict(pending=any(pending.glob(f"*/{physical}/*.json/xl.meta")),
                    objects=any(base.rglob("xl.meta")))
    check(command["action"] == "files")
    prefix = f".rustfs-table/{UUID(command['instance'])}/dataset/"
    for name, length in command["objects"].items():
        check(name.startswith(prefix) and ".." not in name.split("/") and length >= 0)
        path = base/name
        check(path.resolve().is_relative_to(base.resolve()))
        inspect_object(path, length, command.get("key"))
    return len(command["objects"])


if __name__ == "__main__":
    print(json.dumps(run(json.load(sys.stdin))))
