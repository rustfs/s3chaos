"""Observe RustFS repair of single missing or damaged files in a private four-directory deployment."""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import tempfile
import time
from uuid import UUID

from botocore.exceptions import ClientError, IncompleteReadError, ResponseStreamingError

from fault.local_process_recovery import server
from fault.recovery_data import BUCKET, RecoveryFailure, client, require
from protocol.evidence import positive_int


KEY = "repair"
SIZE = 4 * 1024**2 + 17
# Select two different data positions and one metadata file on a third device.
FAULTS = (("current-part", 1, 1), ("metadata", 3, None), ("historical-part", 2, 0))
SCENARIOS = {"shard-repair": FAULTS, "shard-corruption": (FAULTS[0],), "metadata-corruption": (FAULTS[1],)}
OFFSETS = {"current-part": 4096, "metadata": 205}
TIMEOUT_NS = 20_000_000_000


def digest(value):
    return {"size": len(value), "sha256": hashlib.sha256(value).hexdigest()}


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path,
            "Expected a private regular file")
    return info.st_ino


def fingerprint(path):
    inode = regular(path)
    with path.open("rb") as data:
        return {"inode": inode, "size": os.fstat(data.fileno()).st_size,
                "sha256": hashlib.file_digest(data, "sha256").hexdigest()}


def layout(meta, version):
    """Accept only the XL2 two-data/two-parity layout produced by this fixture."""
    marker = b"\xa2ID\xc4\x10" + UUID(version).bytes + b"\xa4DDir\xc4\x10"
    require(meta.startswith(b"XL2 ") and meta.count(marker) == 1, "Version missing from XL2 metadata")
    start = meta.index(marker) + len(marker)
    require(len(meta) >= start + 16, "Missing data directory ID")
    directory = UUID(bytes=meta[start:start + 16])
    # Consecutive MessagePack fields written by filemeta's encode_to_with_options.
    fields = (b"\xa6EcAlgo\x01\xa3EcM\x02\xa3EcN\x02\xa7EcBSize\xce\x00\x10\x00\x00\xa7EcIndex")
    offset = start + 16
    require(directory.int and len(meta) > offset + len(fields) and meta.startswith(fields, offset),
            "Unsupported erasure layout")
    index = meta[offset + len(fields)]
    require(1 <= index <= 4, "Invalid shard index")
    return str(directory), index


def inventory(disks, versions):
    result = {}
    for disk in disks:
        obj = disk / BUCKET / KEY
        meta = obj / "xl.meta"
        regular(meta)
        data = meta.read_bytes()
        require(data.count(b"\xa2ID\xc4\x10") == 2, "Unexpected XL2 version count")
        entries = [layout(data, v["version"]) for v in versions]
        names = [name for name, index in entries]
        require(len(set(names)) == 2 and entries[0][1] == entries[1][1]
                and {p.name for p in obj.iterdir()} == {"xl.meta", *names}, "Unexpected object files")
        files = {"xl.meta": digest(data)}
        for name in names:
            directory = obj / name
            require(stat.S_ISDIR(directory.lstat().st_mode) and list(directory.iterdir()) == [directory / "part.1"],
                    "Expected one data part per version")
            part = directory / "part.1"
            regular(part)
            files[name + "/part.1"] = digest(part.read_bytes())
        result[disk.name] = {"index": entries[0][1], "directories": names,
                             "versions": [v["version"] for v in versions], "files": files}
    return result


def target(baseline, index, revision):
    disk, = [name for name, entry in baseline.items() if entry["index"] == index]
    entry = baseline[disk]
    name = "xl.meta" if revision is None else entry["directories"][revision] + "/part.1"
    return f"{disk}/{BUCKET}/{KEY}/{name}", entry["files"][name]


def isolate(root, baseline, fault):
    require(fault in FAULTS and valid_inventory(baseline), "Unrecognized fault or storage layout")
    name, index, revision = fault
    relative, expected = target(baseline, index, revision)
    destination = root / "isolated" / name
    path = root / relative
    require(path.is_relative_to(root) and path.resolve(strict=True) == path
            and destination.parent.resolve(strict=True) == destination.parent
            and not os.path.lexists(destination), "Unsafe isolation path")
    original = fingerprint(path)
    require(original == dict(expected, inode=original["inode"]), "Source changed before isolation")
    path.rename(destination)
    require(not os.path.lexists(path) and fingerprint(destination) == original, "Failed to isolate one original")
    return {"path": relative, "original": original, "absent": True, "removed_ns": time.time_ns()}


def install_damaged_copy(root, step, current, baseline):
    """Retain both controls. Only newly created files receive the changed bytes."""
    original = root / "isolated" / step["name"]
    control = original.with_suffix(".damaged")
    active = root / step["path"]
    require(step["name"] in OFFSETS and valid_inventory(baseline), "Unexpected mutation layout")
    _, index, revision = FAULTS[1] if step["name"] == "metadata" else FAULTS[0]
    relative, expected = target(baseline, index, revision)
    require(step["path"] == relative and active.is_relative_to(root)
            and active.parent.resolve(strict=True) == active.parent and fingerprint(original) == step["original"]
            and step["original"] == dict(expected, inode=step["original"]["inode"]),
            "Unexpected repair fixture")
    data = bytearray(original.read_bytes())
    # Offset 4096 lies in the first shard payload, beyond the leading bitrot checksum.
    offset = OFFSETS[step["name"]]
    if step["name"] == "metadata":
        tag = current["etag"].strip('"').encode("ascii")
        field = b"\xa9PartETags\x91\xd9\x20" + tag
        require(len(tag) == 32 and data.count(field) == 1 and data.index(field)+len(field)-len(tag) == offset,
                "Unexpected single-part ETag position in XL2 metadata")
    before = data[offset]
    data[offset] ^= 1
    for path in (control, active):
        with path.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    mutation = {"offset": offset, "before": before, "after": data[offset],
                "control": fingerprint(control), "installed": fingerprint(active), "installed_ns": time.time_ns()}
    # Read the active copy back from storage and undo exactly the one change in memory.
    observed = bytearray(active.read_bytes())
    observed[offset] ^= 1
    require(observed == original.read_bytes() and valid_mutation(step, mutation, current),
            "Damaged shard differs outside the intended byte")
    step["mutation"] = mutation


def valid_mutation(step, mutation, current):
    source, control, installed = step["original"], mutation["control"], mutation["installed"]
    offset, before, after = mutation["offset"], mutation["before"], mutation["after"]
    return (positive_int(offset) and offset < source["size"] and type(before) is type(after) is int
            and 0 <= before <= 255 and after == before ^ 1
            and offset == OFFSETS[step["name"]]
            and (step["name"] != "metadata" or before == ord(current["etag"].strip('"')[0]))
            and positive_int(mutation["installed_ns"]) and step["removed_ns"] < mutation["installed_ns"]
            and positive_int(control["inode"]) and positive_int(installed["inode"])
            and source["inode"] not in (control["inode"], installed["inode"])
            and control["size"] == source["size"] and control["sha256"] != source["sha256"]
            and re.fullmatch("[a-f0-9]{64}", control["sha256"]) and matches(installed, control))


def receipt(response):
    meta = response["ResponseMetadata"]
    require(meta["HTTPStatusCode"] == 200 and meta["RetryAttempts"] == 0 and meta["RequestId"],
            "Missing successful first-attempt SDK receipt")
    return {"status": 200, "request_id": meta["RequestId"], "retries": 0}


def get_version(s3, expected, explicit, rows):
    extra = {"VersionId": expected["version"]} if explicit else {}
    reply = s3.get_object(Bucket=BUCKET, Key=KEY, **extra)
    with closing(reply["Body"]) as body:
        content = digest(body.read())
    actual = dict(content, version=reply["VersionId"], etag=reply["ETag"], metadata=reply["Metadata"])
    rows.append(dict(actual, requested=extra.get("VersionId"), http=receipt(reply)))
    require(actual == expected and reply["ContentLength"] == actual["size"], "Version readback differs")


def head_versions(s3, versions):
    heads = []
    for i, explicit in ((1, False), (0, True), (1, True)):
        expected = versions[i]
        requested = expected["version"] if explicit else None
        reply = s3.head_object(Bucket=BUCKET, Key=KEY, **({"VersionId": requested} if explicit else {}))
        heads.append(dict(requested=requested, version=reply["VersionId"], etag=reply["ETag"],
                          size=reply["ContentLength"], metadata=reply["Metadata"], http=receipt(reply)))
    return heads


def check_excess_loss(binary, root, disks, address, record, checkpoint):
    """Only move current-version files from the stopped, disposable 2+2 deployment."""
    record["phase"] = "excess-loss"
    step = record["excess"] = dict(moved=[], failures=[], historical=[])
    versions = record["versions"]
    baseline = record["steps"][0]["inventory"]
    controls = root / "excess"
    controls.mkdir()
    for index in (1, 2, 3):
        relative, expected = target(baseline, index, 1)
        path, saved = root / relative, controls / str(index)
        original = fingerprint(path)
        require(original == dict(expected, inode=original["inode"]) and not os.path.lexists(saved),
                "Current shard changed before isolation")
        path.rename(saved)
        require(not os.path.lexists(path) and fingerprint(saved) == original, "Lost isolation control")
        step["moved"].append(dict(path=relative, original=original, removed_ns=time.time_ns()))
    checkpoint()
    with server(binary, root, address, disks) as process, closing(client("s3", "http://" + address)) as s3:
        step.update(pid=process.pid, ready_ns=time.time_ns())
        for requested in (None, versions[1]["version"]):
            try:
                result = s3.get_object(Bucket=BUCKET, Key=KEY, **({"VersionId": requested} if requested else {}))
            except ClientError as exc:
                meta = exc.response["ResponseMetadata"]
                failed = dict(requested=requested, status=meta["HTTPStatusCode"], code=exc.response["Error"]["Code"],
                              request_id=meta.get("RequestId"), retries=meta["RetryAttempts"])
            else:
                failed = dict(requested=requested, **receipt(result), code=None, received=0)
                # An erasure read may fail after sending HTTP headers. A truncated
                # body must raise an explicit streaming error at the SDK boundary.
                with closing(result["Body"]) as body:
                    failed["declared"] = result["ContentLength"]
                    failed["version"] = result["VersionId"]
                    try:
                        for chunk in body.iter_chunks():
                            failed["received"] += len(chunk)
                    except (IncompleteReadError, ResponseStreamingError) as exc:
                        failed["code"] = type(exc).__name__
            step["failures"].append(failed)
            checkpoint()
        get_version(s3, versions[0], True, step["historical"])
        step["verified_ns"] = time.time_ns()
        require(process.poll() is None, "RustFS exited during the excess-loss check")
    step.update(returncode=process.returncode, stopped_ns=time.time_ns(),
                retained=[fingerprint(controls / str(i)) for i in (1, 2, 3)])
    checkpoint()


def valid_excess(record, receipts):
    versions, steps, step = record["versions"], record["steps"], record["excess"]
    heads = steps[-1]["heads"]
    if len(heads) != 3:
        return False
    for head, i, explicit in zip(heads, (1, 0, 1), (False, True, True)):
        expected = {k: v for k, v in versions[i].items() if k != "sha256"}
        if head != dict(expected, requested=expected["version"] if explicit else None, http=head["http"]):
            return False
        receipts.append(head["http"])
    if (len(step["moved"]) != 3 or len(step["failures"]) != 2 or len(step["historical"]) != 1
            or step["retained"] != [item["original"] for item in step["moved"]]
            or not positive_int(step["pid"]) or step["pid"] in {s["pid"] for s in steps}
            or type(step["returncode"]) is not int or step["returncode"] != 0):
        return False
    previous = steps[-1]["verified_ns"]
    inodes = {item["inode"] for item in steps[-1]["isolated"].values()}
    for i, moved in enumerate(step["moved"], 1):
        path, expected = target(steps[0]["inventory"], i, 1)
        inode = moved["original"]["inode"]
        if (not positive_int(inode) or inode in inodes or moved["path"] != path
                or moved["original"] != dict(expected, inode=inode)
                or not positive_int(moved["removed_ns"]) or not previous < moved["removed_ns"]):
            return False
        previous = moved["removed_ns"]
        inodes.add(inode)
    if (not all(positive_int(step[k]) for k in ("ready_ns", "verified_ns", "stopped_ns"))
            or not previous < step["ready_ns"] < step["verified_ns"] < step["stopped_ns"]):
        return False
    old = step["historical"][0]
    if old != dict(versions[0], requested=versions[0]["version"], http=old["http"]):
        return False
    receipts.append(old["http"])
    ids = {item["request_id"] for item in receipts}
    for obs, requested in zip(step["failures"], (None, versions[1]["version"])):
        rid = obs["request_id"]
        if (obs["requested"] != requested or type(obs["retries"]) is not int or obs["retries"] != 0
                or type(obs["status"]) is not int or rid in ids or not re.fullmatch(r"[a-zA-Z0-9._-]+", rid)):
            return False
        ids.add(rid)
        if obs["status"] == 200:
            if (obs["code"] not in ("ResponseStreamingError", "IncompleteReadError")
                    or obs["version"] != versions[1]["version"] or obs["declared"] != versions[1]["size"]
                    or type(obs["received"]) is not int or not 0 <= obs["received"] < obs["declared"]):
                return False
        elif (obs["status"], obs["code"]) != (503, "SlowDownRead"):
            return False
    return True


def check_acknowledged(endpoint, versions, sample):
    """An ambiguous later PUT may change the latest flag without invalidating an earlier receipt."""
    sample.update(reads=[], errors=[])
    with closing(client("s3", endpoint)) as reader:
        for version in versions:
            try:
                get_version(reader, version, True, sample["reads"])
            except Exception as exc:
                sample["errors"].append({"version": version["version"], "error": type(exc).__name__})
        result = reader.list_object_versions(Bucket=BUCKET, Prefix=KEY)
        sample["list_http"] = receipt(result)
        sample["listed"] = [v["VersionId"] for v in result.get("Versions", []) if v["Key"] == KEY]
        sample["verified"] = (not sample["errors"] and not result.get("IsTruncated")
                              and all(sample["listed"].count(v["version"]) == 1 for v in versions))


def readback(s3, versions, sample):
    sample.update(start_ns=time.time_ns(), reads=[])
    for revision, explicit in ((1, False), (0, True), (1, True)):
        get_version(s3, versions[revision], explicit, sample["reads"])
    listing = s3.list_object_versions(Bucket=BUCKET, Prefix=KEY)
    observed = [[v["Key"], v["VersionId"], v["IsLatest"], v["ETag"], v["Size"]] for v in listing["Versions"]]
    sample.update(list_http=receipt(listing), listed=observed, end_ns=time.time_ns())
    require(not listing.get("IsTruncated") and not listing.get("DeleteMarkers") and observed == history(versions),
            "Unexpected version inventory")


def history(versions):
    return [[KEY, versions[i]["version"], i == 1, versions[i]["etag"], versions[i]["size"]] for i in (1, 0)]


def wait_for_repair(s3, root, versions, step, checkpoint):
    path = root / step["path"]
    step.update(absent_at_ready=not os.path.lexists(path), probes=[], probe_started_ns=time.time_ns())
    start = time.monotonic_ns()
    while True:
        sample = {}
        step["probes"].append(sample)
        readback(s3, versions, sample)
        try:
            found = fingerprint(path)
        except FileNotFoundError:
            found = None
        elapsed = time.monotonic_ns() - start
        sample.update(observed_ns=time.time_ns(), elapsed_ns=elapsed, file=found)
        checkpoint()
        require(elapsed <= TIMEOUT_NS, "No verified repair within the observation window")
        if matches(found, step["original"]):
            return
        time.sleep(0.25)


def matches(found, original):
    return (found is not None and positive_int(found["inode"]) and found["inode"] != original["inode"]
            and found == dict(original, inode=found["inode"]))


def trial(binary, root, record, checkpoint):
    """Only the local process worker supplies this private, empty scratch directory."""
    require(root.name in SCENARIOS and root.parent.name.startswith("s3chaos-process-")
            and root.parent == Path.home() and not root.parent.is_symlink() and not root.is_symlink()
            and not any(root.iterdir()),
            "Expected the dedicated local process worker directory")
    with tempfile.TemporaryDirectory(dir=root, prefix="repair-") as directory:
        scratch = Path(directory).resolve(strict=True)
        record["scenario"] = root.name
        try:
            _run(binary, scratch, record, checkpoint)
        except (Exception, KeyboardInterrupt):
            # Capture the stopped-server state on failed reads without hiding the original failure.
            step = record["steps"][-1] if record.get("steps") else None
            if step and "mutation" in step:
                try:
                    path = scratch / step["path"]
                    step["failure_snapshot"] = {
                        "file": fingerprint(path) if os.path.lexists(path) else None,
                        "isolated": {p.name: fingerprint(p) for p in (scratch / "isolated").iterdir()},
                        "at_ns": time.time_ns()}
                except (OSError, RecoveryFailure) as error:
                    step["snapshot_error"] = type(error).__name__
            raise


def _run(binary, root, record, checkpoint):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{reservation.getsockname()[1]}"
    disks = [root / f"disk{i}" for i in range(4)]
    isolated = root / "isolated"
    for path in [*disks, isolated]:
        path.mkdir()
    record.update(bucket=BUCKET, key=KEY, versions=[], writes=[], steps=[])
    versions = record["versions"]
    retained = {}
    for name, index, revision in (("write", None, None), *SCENARIOS[record["scenario"]], ("verify", None, None)):
        record["phase"] = name
        step = {"name": name}
        record["steps"].append(step)
        checkpoint()
        if index:
            step.update(isolate(root, record["steps"][0]["inventory"], (name, index, revision)))
            retained[name] = step["original"]
            checkpoint()
            if record["scenario"] != "shard-repair":
                install_damaged_copy(root, step, versions[1], record["steps"][0]["inventory"])
                retained[name+".damaged"] = step["mutation"]["control"]
            checkpoint()
        with server(binary, root, address, disks) as process, closing(client("s3", "http://" + address)) as s3:
            step.update(pid=process.pid, ready_ns=time.time_ns())
            checkpoint()
            if name == "write":
                s3.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
                for i in range(2):
                    body = secrets.token_bytes(SIZE+i)
                    metadata = {"revision": str(i)}
                    try:
                        response = s3.put_object(Bucket=BUCKET, Key=KEY, Body=body, Metadata=metadata)
                        record["writes"].append(receipt(response))
                        versions.append(dict(digest(body), metadata=metadata, etag=response["ETag"],
                                             version=response["VersionId"]))
                    except (Exception, KeyboardInterrupt):
                        if versions:
                            partial = step["partial_readback"] = {"verified": False}
                            try:
                                check_acknowledged("http://" + address, versions, partial)
                            except (Exception, KeyboardInterrupt) as exc:
                                partial["readback_error"] = type(exc).__name__
                        raise
                    checkpoint()
            if index:
                wait_for_repair(s3, root, versions, step, checkpoint)
            else:
                step["readback"] = {}
                readback(s3, versions, step["readback"])
                if name == "verify" and record["scenario"] == "shard-corruption":
                    step["heads"] = head_versions(s3, versions)
            require(process.poll() is None, "RustFS exited during verification")
        step.update(returncode=process.returncode, stopped_ns=time.time_ns())
        require(process.returncode == 0, "RustFS did not stop cleanly")
        step.update(inventory=inventory(disks, versions), isolated={p.name: fingerprint(p) for p in isolated.iterdir()},
                    verified_ns=time.time_ns())
        checkpoint()
        require(step["inventory"] == record["steps"][0]["inventory"], "Stopped-server files differ from baseline")
        require(step["isolated"] == retained, "Isolated controls changed")
    if record["scenario"] == "shard-corruption":
        check_excess_loss(binary, root, disks, address, record, checkpoint)
    record.update(phase="complete")
    require(complete(dict(record, status="passed"), record["scenario"]), "Incomplete local repair evidence")
    record["status"] = "passed"


def valid_inventory(baseline):
    if set(baseline) != {f"disk{i}" for i in range(4)}:
        return False
    names = baseline["disk0"]["directories"]
    versions = baseline["disk0"]["versions"]
    if (len(names) != 2 or len(versions) != 2 or len(set(names+versions)) != 4
            or not all(UUID(n).int and str(UUID(n)) == n for n in names+versions)
            or sorted(d["index"] for d in baseline.values()) != [1, 2, 3, 4]):
        return False
    hashes = set()
    for disk in baseline.values():
        if (not positive_int(disk["index"]) or disk["directories"] != names
                or disk["versions"] != versions
                or set(disk["files"]) != {"xl.meta", *(name + "/part.1" for name in names)}):
            return False
        for name, f in disk["files"].items():
            if (set(f) != {"size", "sha256"} or not positive_int(f["size"])
                    or not re.fullmatch("[a-f0-9]{64}", f["sha256"])
                    or (name != "xl.meta" and not SIZE//2 <= f["size"] < SIZE)):
                return False
            hashes.add(f["sha256"])
    return len(hashes) == 12


def valid_readback(sample, versions, ids):
    reads = sample["reads"]
    if (len(reads) != 3 or sample["listed"] != history(versions)
            or not positive_int(sample["start_ns"]) or not positive_int(sample["end_ns"])
            or not all(type(row[2]) is bool for row in sample["listed"])):
        return False
    for row, index, explicit in zip(reads, (1, 0, 1), (False, True, True), strict=True):
        version = versions[index]
        if row != dict(version, requested=version["version"] if explicit else None, http=row["http"]):
            return False
        ids.append(row["http"])
    ids.append(sample["list_http"])
    return True


def complete(record, scenario="shard-repair"):
    """Recheck saved evidence independently of the worker's final status."""
    try:
        steps, versions = record["steps"], record["versions"]
        faults = SCENARIOS[scenario]
        if (record["status"] != "passed" or record["phase"] != "complete" or record.get("error")
                or record.get("scenario", "shard-repair") != scenario
                or record["bucket"] != BUCKET or record["key"] != KEY or len(record["writes"]) != 2
                or len(versions) != 2 or len({v["version"] for v in versions}) != 2
                or len({v["sha256"] for v in versions}) != 2
                or [s["name"] for s in steps] != ["write", *(f[0] for f in faults), "verify"]
                or len({s["pid"] for s in steps}) != len(steps)):
            return False
        for i, version in enumerate(versions):
            if (str(UUID(version["version"])) != version["version"] or not positive_int(version["size"])
                    or version["size"] != SIZE+i
                    or not re.fullmatch("[a-f0-9]{64}", version["sha256"])
                    or not version["etag"] or version["metadata"] != {"revision": str(i)}):
                return False
        baseline = steps[0]["inventory"]
        if not valid_inventory(baseline) or baseline["disk0"]["versions"] != [v["version"] for v in versions]:
            return False
        receipts = list(record["writes"])
        isolated, previous = {}, 0
        for n, step in enumerate(steps):
            if (not all(positive_int(step[k]) for k in ("pid", "ready_ns", "stopped_ns", "verified_ns"))
                    or any(key in step for key in ("failure_snapshot", "snapshot_error", "partial_readback"))
                    or type(step["returncode"]) is not int or step["returncode"] != 0
                    or step["inventory"] != baseline
                    or not previous < step["ready_ns"] < step["stopped_ns"] <= step["verified_ns"]):
                return False
            if 0 < n <= len(faults):
                _, index, revision = faults[n-1]
                path, expected = target(baseline, index, revision)
                original = step["original"]
                if (step["path"] != path or not positive_int(original["inode"]) or step["absent"] is not True
                        or not positive_int(step["removed_ns"]) or not positive_int(step["probe_started_ns"])
                        or original["inode"] in {obj["inode"] for obj in isolated.values()}
                        or type(step["absent_at_ready"]) is not bool or not previous < step["removed_ns"] < step["ready_ns"]
                        or original != dict(expected, inode=original["inode"]) or not step["probes"]):
                    return False
                isolated[step["name"]] = original
                if scenario != "shard-repair":
                    mutation = step["mutation"]
                    if not valid_mutation(step, mutation, versions[1]) or mutation["installed_ns"] >= step["ready_ns"]:
                        return False
                    isolated[step["name"]+".damaged"] = mutation["control"]
                elif "mutation" in step:
                    return False
                last, elapsed = step["probe_started_ns"], 0
                if last < step["ready_ns"]:
                    return False
                retained_inodes = {file["inode"] for file in isolated.values()}
                for i, probe in enumerate(step["probes"]):
                    if (not valid_readback(probe, versions, receipts)
                            or probe["file"] is not None and probe["file"]["inode"] in retained_inodes
                            or not positive_int(probe["observed_ns"]) or not positive_int(probe["elapsed_ns"])
                            or not last <= probe["start_ns"] < probe["end_ns"] <= probe["observed_ns"] < step["stopped_ns"]
                            or not elapsed < probe["elapsed_ns"] <= TIMEOUT_NS
                            or abs(probe["observed_ns"] - step["probe_started_ns"] - probe["elapsed_ns"]) > 10_000_000
                            or matches(probe["file"], original) != (i == len(step["probes"])-1)):
                        return False
                    last, elapsed = probe["observed_ns"], probe["elapsed_ns"]
            else:
                sample = step["readback"]
                if (not valid_readback(sample, versions, receipts)
                        or not step["ready_ns"] <= sample["start_ns"] < sample["end_ns"] < step["stopped_ns"]):
                    return False
            if step["isolated"] != isolated:
                return False
            previous = step["verified_ns"]
        if scenario == "shard-corruption" and not valid_excess(record, receipts):
            return False
        return (len({r["request_id"] for r in receipts}) == len(receipts)
                and all(type(r["status"]) is type(r["retries"]) is int and r["status"] == 200 and r["retries"] == 0
                        and re.fullmatch(r"[a-zA-Z0-9._-]+", r["request_id"])
                        for r in receipts))
    except (TypeError, ValueError, AttributeError, KeyError, IndexError):
        return False
