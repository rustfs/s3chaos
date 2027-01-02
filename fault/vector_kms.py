"""Disposable Moto KMS endpoint for an isolated Vectors tenant. Control is Pod-local only."""

from contextlib import contextmanager
import hashlib
import json
import os
import socket
import socketserver
import sys
import tempfile
from threading import Lock, Thread
import time
from uuid import uuid4


class Fault:
    def __init__(self):
        self.lock = Lock()
        self.issued = {}
        self.owner = None
        self.until = 0

    def control(self, cmd):
        if (cmd["action"] not in ("begin", "probe", "end") or not isinstance(cmd["owner"], str)
                or not cmd["owner"]):
            raise ValueError("Invalid KMS control request")
        with self.lock:
            if time.monotonic() >= self.until:
                self.owner = None
            if cmd["action"] == "end" and self.owner is None:
                return {"active": False}
            if cmd["action"] == "begin":
                if (self.owner or cmd["reason"] not in ("unavailable", "denied")
                        or not isinstance(cmd["key"], str) or not cmd["key"]
                        or not isinstance(cmd["sources"], dict) or not cmd["sources"]
                        or not all(v in ("read", "write", "maintenance") for v in cmd["sources"].values())):
                    raise ValueError("KMS experiment already active or invalid")
                self.key, self.reason = cmd["key"], cmd["reason"]
                self.sources, self.calls = cmd["sources"], {}
                self.owner, self.until = cmd["owner"], time.monotonic()+180
            elif not self.owner or self.owner != cmd["owner"]:
                raise ValueError("No matching KMS experiment")
            elif cmd["action"] == "end":
                self.owner = None
                return {"active": False}
            return dict(active=True, reason=self.reason, key=self.key, calls=list(self.calls.values()))

    def record(self, operation, reply):
        if operation in ("GenerateDataKey", "Encrypt") and reply.get("CiphertextBlob"):
            with self.lock:
                self.issued[hashlib.sha256(reply["CiphertextBlob"].encode()).digest()] = reply["KeyId"]

    def failure(self, address, operation, params):
        with self.lock:
            if not self.owner or time.monotonic() >= self.until or address not in self.sources:
                return
            key = params.get("KeyId")
            if operation == "Decrypt":
                # AWS Decrypt can omit KeyId. Match only envelopes previously issued for the test key.
                key = self.issued.get(hashlib.sha256(params["CiphertextBlob"].encode()).digest())
            if key not in (self.key, self.key.split("/")[-1]) or operation not in (
                    "DescribeKey", "Encrypt", "GenerateDataKey", "Decrypt"):
                return
            role = self.sources[address]
            rid = uuid4().hex
            self.calls.setdefault(role, dict(operation=role, key=self.key, cache="miss", result=self.reason,
                                             provider_id=rid, method=operation))
            return self.reason, rid


def application(fault):
    from flask import Response, request
    from moto.server import create_backend_app

    app = create_backend_app("kms")

    def operation():
        return request.headers.get("X-Amz-Target", "").split(".")[-1]

    @app.before_request
    def inject():
        if request.method == "POST":
            failure = fault.failure(request.remote_addr, operation(), request.get_json(force=True))
            if failure:
                reason, rid = failure
                status, code = ((403, "AccessDeniedException") if reason == "denied" else (503, "KMSInternalException"))
                return Response(json.dumps({"__type": code, "message": "Test KMS fault"}), status,
                                headers={"x-amzn-RequestId": rid, "x-amzn-ErrorType": code},
                                content_type="application/x-amz-json-1.1")

    @app.after_request
    def recorded(response):
        if response.status_code == 200 and operation() in ("GenerateDataKey", "Encrypt"):
            fault.record(operation(), response.get_json(force=True))
        return response

    return app


SOCKET = "/tmp/s3chaos-kms/control"


@contextmanager
def control_server(fault):
    class Control(socketserver.StreamRequestHandler):
        timeout = 5

        def handle(self):
            try:
                line = self.rfile.readline(4096)
                if not line.endswith(b"\n"):
                    raise ValueError("Incomplete KMS control request")
                result = fault.control(json.loads(line))
            except (ValueError, TypeError, KeyError, RecursionError, TimeoutError):
                result = {"error": "Invalid KMS control request"}
            try:
                self.wfile.write(json.dumps(result).encode()+b"\n")
            except (ConnectionError, TimeoutError):
                return

    link = os.path.dirname(SOCKET)
    with tempfile.TemporaryDirectory(prefix="s3chaos-kms-") as folder:
        with socketserver.UnixStreamServer(folder+"/control", Control) as server:
            # A previous process can leave its link behind on a persistent /tmp.
            if os.path.islink(link):
                os.unlink(link)
            os.symlink(folder, link)
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                yield
            finally:
                server.shutdown()
                if os.path.islink(link) and os.readlink(link) == folder:
                    os.unlink(link)


def serve():
    from werkzeug.serving import run_simple

    fault = Fault()
    with control_server(fault):
        run_simple("0.0.0.0", 5000, application(fault), threaded=True)


def control(cmd):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(10)
        client.connect(SOCKET)
        client.sendall(json.dumps(cmd).encode()+b"\n")
        with client.makefile("rb") as stream:
            result = json.loads(stream.readline(8192))
    if "error" in result:
        raise ValueError("KMS control request failed")
    if cmd["action"] == "end":
        import boto3
        kms = boto3.client("kms", endpoint_url="http://127.0.0.1:5000", region_name=cmd["key"].split(":")[3])
        info = kms.describe_key(KeyId=cmd["key"])["KeyMetadata"]
        if info["Arn"] != cmd["key"] or info["KeyState"] != "Enabled":
            raise ValueError("Test KMS key did not recover")
        result.update(reason="available")
    return result


if __name__ == "__main__":
    if sys.argv[1:] == ["control"]:
        print(json.dumps(control(json.load(sys.stdin))))
    else:
        serve()
