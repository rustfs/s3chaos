"""A short-lived IOChaos on a dedicated four-drive RustFS erasure set."""

import os
from subprocess import CalledProcessError
import time
from uuid import uuid4

from .vector_pods import check, container
from .vector_window import observed


class Volume:
    def __init__(self, target, roots, bucket):
        self.target, self.roots = target, roots
        self.count = int(os.getenv("S3CHAOS_VECTOR_FAILED_DRIVES", "1"))
        check(self.count in (1, 2) and len(set(roots.values())) == 1)
        self.names = target.names[:self.count]
        self.run = bucket[-32:]
        self.name = "vectors-"+uuid4().hex
        self.uid = None
        self.submitted = False
        items = target.ready()
        for name in target.names:
            c = container(items[name])
            env = {v["name"]: v.get("value") for v in c["env"]}
            check(env.get("RUSTFS_STORAGE_CLASS_STANDARD") == "EC:2"
                  and any(v["mountPath"] == roots[0] for v in c["volumeMounts"]),
                  "Volume cases require one dedicated drive per member and EC:2")

    def resource(self):
        data = self.target.cli("get", "iochaos.chaos-mesh.org", self.name, "--ignore-not-found", "-o", "json")
        if data:
            meta = data["metadata"]
            check(meta["labels"]["rustfs-fault-test/run-id"] == self.run
                  and meta["labels"]["app.kubernetes.io/managed-by"] == "s3chaos"
                  and meta["name"] == self.name and meta["namespace"] == self.target.ns
                  and (not self.uid or meta["uid"] == self.uid))
        return data

    def injected(self):
        obj = self.resource()
        if not obj:
            return False
        spec = obj["spec"]
        check(spec["selector"]["pods"] == {self.target.ns: self.names}
              and spec["volumePath"] == self.roots[0] and spec["path"] == self.roots[0]+"/**/*"
              and spec["duration"] == "120s" and spec["containerNames"] == ["rustfs"]
              and spec["action"] == "fault" and spec["percent"] == 100
              and spec["errno"] == {"EIO": 5, "ENOSPC": 28}[self.error]
              and set(spec["methods"]) == {"WRITE", "FSYNC"})
        status = obj.get("status", {})
        flags = {c["type"]: c["status"] for c in status.get("conditions", [])}
        exp = status.get("experiment", {})
        records = exp.get("containerRecords", [])
        return (flags.get("AllInjected") == flags.get("Selected") == "True" and flags.get("AllRecovered") == "False"
                and exp.get("desiredPhase") == "Run" and len(records) == self.count
                and {r["id"] for r in records if r["phase"] == "Injected" and r["injectedCount"] == 1}
                == {f"{self.target.ns}/{name}/rustfs" for name in self.names})

    def canaries(self):
        return [self.target.agent(i, "canary", root=root) for i, root in self.roots.items()]

    def begin(self, request):
        self.error, self.digest = request["errno"], request["body_sha256"]
        code = {"EIO": 5, "ENOSPC": 28}[self.error]
        check(self.canaries() == ["ok"]*4)
        ns = self.target.ns
        labels = {"rustfs-fault-test/run-id": self.run, "app.kubernetes.io/managed-by": "s3chaos"}
        spec = dict(mode="all", selector=dict(pods={ns: self.names}), containerNames=["rustfs"],
                    volumePath=self.roots[0], path=self.roots[0]+"/**/*", action="fault", errno=code, percent=100,
                    methods=["WRITE", "FSYNC"], duration="120s")
        resource = dict(apiVersion="chaos-mesh.org/v1alpha1", kind="IOChaos",
                        metadata=dict(name=self.name, namespace=ns, labels=labels), spec=spec)
        self.submitted = True
        obj = self.target.cli("create", "-f", "-", "-o", "json", body=resource)
        self.uid = obj["metadata"]["uid"]
        deadline = time.monotonic()+45
        while not self.injected():
            observed(time.monotonic() < deadline, "IOChaos activation not observed")
            time.sleep(.5)
        result = self.probe()
        return dict(volume=self.uid, errno=self.error, required=3, writable=4-result["errors"],
                    samples=result["samples"])

    def probe(self):
        samples = self.canaries()
        observed(samples == [self.error]*self.count + ["ok"]*(4-self.count) and self.injected(),
                 "IOChaos and drive write probes disagree")
        return dict(volume=self.uid, errno=self.error, active=True, samples=samples, errors=samples.count(self.error),
                    body_sha256=self.digest)

    def end(self):
        if self.submitted:
            obj = self.resource()
            if obj:
                uid = obj["metadata"]["uid"]
                endpoint = f"/apis/chaos-mesh.org/v1alpha1/namespaces/{self.target.ns}/iochaos/{self.name}"
                try:
                    self.target.cli("delete", "--raw", endpoint, "-f", "-",
                                    body=dict(kind="DeleteOptions", apiVersion="v1", preconditions=dict(uid=uid)))
                except CalledProcessError as exc:
                    # The TTL may have expired between the ownership check and the UID-bound delete.
                    if "Error from server (NotFound)" not in (exc.stderr or ""):
                        raise
            deadline = time.monotonic()+95
            while self.resource() or self.canaries() != ["ok"]*4:
                check(time.monotonic() < deadline, "IOChaos recovery unconfirmed")
                time.sleep(1)
        self.target.ready()
        return dict(volume=self.uid or self.name, writable=4)


def quota(endpoint, region, physical):
    from protocol.oidc.access import signed

    def admin(method, resource="quota", payload=None):
        for _ in range(61):
            with signed(endpoint, region, method, "/rustfs/admin/v3/"+resource+"/"+physical, payload=payload) as reply:
                if reply.status_code == 200:
                    data = reply.json()
                    check(data["bucket"] == physical)
                    return data
                check(reply.status_code == 503 and method == "GET")
            time.sleep(1)
        raise TimeoutError("Quota service did not recover")

    limit = 64*1024**2
    check(admin("GET")["quota"] is None, "Unexpected quota on the run-owned bucket")
    try:
        config = dict(quota=limit, quota_type="HARD", reservation_protocol=2)
        saved = admin("PUT", payload=config)
        check(all(saved[k] == v for k, v in config.items()))
        for _ in range(121):
            stats = admin("GET", "quota-stats")
            usage = stats["current_usage"]
            if usage:
                check(stats["quota_limit"] == limit and stats["remaining_quota"] == limit-usage)
                return dict(usage=usage, quota=limit)
            time.sleep(1)
        raise TimeoutError("Quota scanner did not observe the published data")
    finally:
        admin("DELETE")
        check(admin("GET")["quota"] is None, "Failed to remove the temporary quota")
