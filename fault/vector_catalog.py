"""Read committed Lance descriptors and maintenance evidence from RustFS native Catalog test workers."""

from base64 import b64decode
import json
import re
from subprocess import CalledProcessError
import time
from urllib.parse import urlsplit
from uuid import UUID

from .vector_pods import check
from .vector_window import observed


def descriptor(record, resource):
    data = json.loads(b64decode(record["payload_base64"], validate=True))
    binding = data["binding"]
    check(binding["table_id"] == resource["table_id"]
          and binding["bucket_incarnation"] == resource["bucket"]["bucket_incarnation"])
    return data


class Catalog:
    def __init__(self, target, member, bucket):
        self.target, self.member, self.bucket = target, member, bucket
        self.runtime = self.call("maintenance_open", execution_account="")["runtime_token"]

    def call(self, op, **fields):
        if op not in ("ping", "maintenance_open", "m4_fault_poll"):
            fields.update(runtime_token=self.runtime)
        return self.target.agent(self.member, "catalog", request=dict(op=op, **fields))

    def inspect(self, name="records"):
        resource = self.call("vector_resolve", bucket_name=self.bucket, index_name=name)
        bucket = resource["bucket"]
        check(resource["name"] == name and bucket["public_name"] == self.bucket
              and re.fullmatch(r"rustfs-v-(?:[0-9a-f]{32}|[0-9a-f]{48})", bucket["storage_bucket_id"]))
        self.identity = dict(instance=str(UUID(resource["table_id"])), physical=bucket["storage_bucket_id"])
        self.resource = resource
        info = self.call("vector_inspect", resource=resource)
        check(info["resource"] == resource and info["current"]["binding"]["bucket"] == bucket)
        self.info = info
        self.data = descriptor(info["current"]["binding"]["descriptor"], resource)
        self.version = self.data["manifest_version"]
        jobs = list(info["jobs"])
        for _ in range(32):
            if not info["next_cursor"]:
                self.jobs = [j["job"] for j in jobs]
                return self
            info = self.call("vector_inspect", resource=resource, cursor=info["next_cursor"])
            check(info["resource"] == resource and info["current"] == self.info["current"])
            jobs.extend(info["jobs"])
        raise ValueError("Exceeded the native job inspection budget")

    def build(self, active):
        search = self.data["binding"]["search"]
        check(set(search["fields"]) == {"title", "body"})
        if not active:
            checkpoint = search.get("build")
            observed(checkpoint and checkpoint["fields"] == ["body"], "Missed the text build checkpoint")
            job, completed = checkpoint["id"], checkpoint["completed_batches"]
        else:
            check(not search.get("build"))
            checkpoints = [descriptor(h["descriptor"], self.resource)["binding"].get("search", {}).get("build")
                           for h in self.info["history"]]
            batches = [c for c in checkpoints if c and c["fields"] == ["body"]]
            observed(batches, "No retained body backfill checkpoint")
            job, = {c["id"] for c in batches}
            # The final publication clears the checkpoint. Count it only after a successful job and ACTIVE.
            completed = 1 + max(c["completed_batches"] for c in batches)
            self.completed()
        return dict(job=job, processed=completed, instance=self.identity["instance"],
                    version=self.version, phase="ACTIVE" if active else "BUILDING")

    def completed(self):
        search = self.data["binding"]["search"]
        check("body" in search["fields"] and not search.get("build"))
        observed(any(j["kind"] == "TEXT_BUILD" and j["state"] == "SUCCEEDED" and j["resource"] == self.resource
                     for j in self.jobs), "No completed text maintenance job for the index")
        return "completed"

    def arm(self):
        check("body" in self.data["binding"]["search"]["fields"])
        result = self.call("m4_fault_arm", resource=self.resource, point="SdkCandidatePrepared",
                           occurrence=1, pause_timeout_ms=60000)
        self.token = result["fault_token"]
        check(result["observation"]["instance_id"] == self.info["instance_id"])
        return self.identity["instance"]

    def publication(self):
        gate = self.call("m4_fault_poll", fault_token=self.token)
        observed(gate["point"] == "SdkCandidatePrepared" and gate["resource"]["bucket"] == self.resource["bucket"]
                 and gate["instance_id"] == self.info["instance_id"]
                 and gate["resource"]["table_id"] == self.identity["instance"]
                 and gate["hits"] == gate["arrivals"] == gate["completions"] == 1
                 and gate["injected_before_catalog"] is True and gate["sdk_request_failure_error"] is None
                 and all(gate[k] is False for k in ("cancelled", "timed_out", "observation_failed",
                                                     "overflow", "released", "handle_dropped")),
                 "No unique interruption before Catalog publication")
        event = gate["observation"]
        candidate, failure = event["sdk_candidate"], event["sdk_request_failure"]
        check(candidate["operation"] == "put-vectors" and candidate["references"]
              and failure["source"] == "InjectedBeforeCatalog"
              and all(failure[k] == candidate[k] for k in ("observation_token", "commit_id", "request_digest_sha256")))
        manifest = descriptor(candidate["descriptor"], self.resource)
        check("body" in manifest["binding"]["search"]["fields"]
              and manifest["manifest_version"] == event["manifest_version"] > self.version)
        return dict(phase="text-publication", version=event["manifest_version"], instance=self.identity["instance"],
                    request_id=failure["http_request_id"], commit=candidate["commit_id"],
                    digest=candidate["request_digest_sha256"], files=len(candidate["references"]))

    def versions(self):
        return {name: self.inspect(name).version for name in ("records", "managed", "customer")}

    def customer_files(self, key):
        check(self.resource["name"] == "customer")
        ping = self.call("ping")
        local, = [urlsplit(e["url"]) for pool in ping["instance_endpoints"] for e in pool["endpoints"] if e["is_local"]]
        check(ping["store_context_matches"] and local.hostname == urlsplit(self.target.endpoints[self.member]).hostname)
        return self.verify_files({self.member: local.path}, key)

    def verify_files(self, roots, key=None):
        check(self.info["references_scope"] == "current_and_retained_committed_history")
        files = {ref["object_key"]: ref["content_length"] for ref in self.info["references"]}
        check(len(files) == len(self.info["references"]) and self.info["current"]["binding"]["metadata"]["object_key"] in files)
        # A member affected by IOChaos can still be healing after its write probe succeeds.
        deadline = time.monotonic()+120
        for member, root in roots.items():
            while True:
                try:
                    count = self.target.agent(member, "files", root=root, objects=files, key=key, **self.identity)
                    check(count == len(files))
                    break
                except CalledProcessError:
                    if key or time.monotonic() >= deadline:
                        raise
                    time.sleep(2)
        return len(files)


def drives(target):
    roots = []
    for member in range(4):
        ping = target.agent(member, "catalog", request=dict(op="ping"))
        pool, = ping["instance_endpoints"]
        check(ping["store_context_matches"] and pool["set_count"] == 1 and pool["drives_per_set"] == 4)
        urls = [urlsplit(e["url"]) for e in pool["endpoints"]]
        check(sorted(u.hostname for u in urls) == sorted(urlsplit(ep).hostname for ep in target.endpoints))
        local, = [u for u, e in zip(urls, pool["endpoints"]) if e["is_local"]]
        check(local.hostname == urlsplit(target.endpoints[member]).hostname
              and re.fullmatch(r"/[A-Za-z0-9_-]+", local.path))
        roots.append(local.path)
    return dict(enumerate(roots))


def retirement(target, roots, physical, *, pending):
    deadline = time.monotonic()+2700
    while True:
        records = [target.agent(i, "retirement", root=root, physical=physical) for i, root in roots.items()]
        if pending:
            observed(any(r["pending"] for r in records) and any(r["objects"] for r in records),
                     "Retirement was not pending on the original storage")
            return
        if all(r == dict(pending=False, objects=False) for r in records):
            return
        check(time.monotonic() < deadline, "Old storage remained after retirement")
        time.sleep(5)
