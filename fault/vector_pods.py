"""Kubernetes target checks and UID-bound operations for Vectors qualification."""

import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit


def check(condition, message="Unexpected Kubernetes test target or state"):
    if not condition:
        raise ValueError(message)


def kubectl(*args, body=None):
    output = subprocess.run(["kubectl", "--context", os.environ["RUSTFS_FAULT_TEST_EXPECTED_CONTEXT"],
                             "--request-timeout=45s", *args], text=True, input=json.dumps(body) if body else None,
                            check=True, timeout=50, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    return json.loads(output) if output.strip() else None


def container(info):
    item, = [c for c in info["spec"]["containers"] if c["name"] == "rustfs"]
    return item


def pod(info, endpoint):
    meta, status = info["metadata"], info["status"]
    state, = [c for c in status["containerStatuses"] if c["name"] == "rustfs"]
    settings = {e["name"]: e.get("value") for e in container(info).get("env", [])}
    enabled = settings.get("RUSTFS_S3VECTORS_MAINTENANCE_ENABLE")
    check(enabled in ("true", "on", "1", "false", "off", "0"))
    return dict(endpoint=endpoint, uid=meta["uid"], name=meta["name"], image=state["imageID"],
                maintenance=enabled in ("true", "on", "1"), ready=bool(state["ready"] and
                not meta.get("deletionTimestamp") and any(c["type"] == "Ready" and c["status"] == "True"
                                                         for c in status.get("conditions", []))))


def unavailable(current, uid):
    return not current or (current["metadata"]["uid"] != uid and not any(
        c["type"] == "Ready" and c["status"] == "True" for c in current["status"].get("conditions", [])))


class Target:
    def __init__(self, endpoints, *, destination=False):
        prefix = "S3CHAOS_VECTOR_DEST_" if destination else "RUSTFS_FAULT_TEST_"
        self.ns, self.tenant = (os.environ[prefix+k] for k in ("NAMESPACE", "TENANT"))
        check(os.environ["RUSTFS_FAULT_TEST_EXPECTED_CONTEXT"].strip()
              and all(re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", s) for s in (self.ns, self.tenant)))
        self.endpoints = endpoints
        self.rollout = None
        self.names = []
        for address in endpoints:
            host = urlsplit(address).hostname.split(".")
            check(host[4:] in ([], ["cluster", "local"]) and host[2:4] == [self.ns, "svc"] and re.fullmatch("[a-z0-9][a-z0-9-]*", host[0]))
            self.names.append(host[0])
        check(len(endpoints) == len(set(self.names)) and len(endpoints) in (2, 4))
        self.uid = self.identity()
        items = self.inventory()
        check(set(self.names) <= set(items) and (len(endpoints) == 2 or len(items) == 4))
        for address, name in zip(endpoints, self.names, strict=True):
            check(items[name]["spec"]["subdomain"] == urlsplit(address).hostname.split(".")[1])
        self.has_workers = all(any(entry["name"] == "RUSTFS_CATALOG_WORKER_NODE_ID"
                                   and entry.get("valueFrom", {}).get("fieldRef", {}).get("fieldPath") == "metadata.uid"
                                   for entry in container(items[n]).get("env", [])) for n in self.names)
        self.pods = [pod(items[n], ep) for n, ep in zip(self.names, endpoints, strict=True)]
        self.uids = [p["uid"] for p in self.pods]
        self.ips = [items[n]["status"].get("podIP") for n in self.names]

    def cli(self, *args, body=None):
        return kubectl("-n", self.ns, *args, body=body)

    def identity(self):
        namespace = kubectl("get", "namespace", self.ns, "-o", "json")["metadata"]
        check(namespace["labels"]["app.kubernetes.io/managed-by"] == "s3chaos"
              and namespace["annotations"]["rustfs.com/fault-test-tenant"] == self.tenant)
        return self.cli("get", "tenant", self.tenant, "-o", "json")["metadata"]["uid"]

    def inventory(self):
        items = self.cli("get", "pods", "-l", "rustfs.tenant="+self.tenant, "-o", "json")["items"]
        return {p["metadata"]["name"]: p for p in items}

    def ready(self):
        items = self.inventory()
        for i, name in enumerate(self.names):
            current = pod(items[name], self.endpoints[i])
            check(current["uid"] == self.uids[i] and current["ready"], "Pod changed or unavailable")
        return items

    def agent(self, member, action, **params):
        # Send the helper through exec. Worker nonces never leave the container.
        script = Path(__file__).with_name("vector_probe.py").read_text()
        return self.cli("exec", "-i", self.names[member], "-c", "rustfs", "--", "python3", "-c", script,
                        body=dict(action=action, uid=self.uids[member], **params))

    def template(self, owner):
        sts = self.cli("get", "statefulset", owner["name"], "-o", "json")
        spec, metadata = sts["spec"], sts["metadata"]
        check(metadata["uid"] == owner["uid"] and spec["updateStrategy"]["type"] == "OnDelete"
              and spec["template"]["metadata"]["labels"]["rustfs.tenant"] == self.tenant
              and spec["replicas"] == 4, "Expected a dedicated OnDelete StatefulSet")
        containers = spec["template"]["spec"]["containers"]
        idx, = [i for i, c in enumerate(containers) if c["name"] == "rustfs"]
        return metadata, idx, containers[idx]["image"]

    def patch_image(self, owner, metadata, idx, image):
        patch = [dict(op="test", path="/metadata/"+key, value=metadata[key]) for key in ("uid", "resourceVersion")]
        patch.append(dict(op="replace", path=f"/spec/template/spec/containers/{idx}/image", value=image))
        updated = self.cli("patch", "statefulset", owner["name"], "--type=json", "-p", json.dumps(patch), "-o", "json")
        check(container(updated["spec"]["template"])["image"] == image)

    def upgrade(self, member, owner, image):
        check(re.fullmatch(r"[a-z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}", image))
        metadata, idx, current = self.template(owner)
        if member:
            check(self.rollout and owner == self.rollout[0] and current == image)
            return
        check(current != image, "Target image already installed")
        # The API can commit a patch even if kubectl times out waiting for its response.
        self.rollout = (owner, current, image)
        self.patch_image(owner, metadata, idx, image)

    def rollback(self):
        if not self.rollout:
            return
        check(self.identity() == self.uid)
        owner, original, expected = self.rollout
        metadata, idx, current = self.template(owner)
        if current != original:
            check(current == expected, "StatefulSet image changed outside this run")
            self.patch_image(owner, metadata, idx, original)
        self.rollout = None

    def evict(self, member, image=None):
        items = self.ready()
        name, uid = self.names[member], self.uids[member]
        owner, = [o for o in items[name]["metadata"]["ownerReferences"] if o.get("controller")]
        check(owner["kind"] == "StatefulSet")
        if image:
            check(all(owner in items[n]["metadata"]["ownerReferences"] for n in self.names))
            self.upgrade(member, owner, image)
        eviction = dict(apiVersion="policy/v1", kind="Eviction", metadata=dict(name=name, namespace=self.ns),
                        deleteOptions=dict(preconditions=dict(uid=uid)))
        self.cli("create", "--raw", f"/api/v1/namespaces/{self.ns}/pods/{name}/eviction", "-f", "-", body=eviction)

    def wait_unavailable(self, member):
        name, uid = self.names[member], self.uids[member]
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            current = self.inventory().get(name)
            if unavailable(current, uid):
                return True
            if current["metadata"]["uid"] != uid:
                return False
            time.sleep(.2)
        raise TimeoutError("Pod did not leave service")

    def rejoin(self, member, image=None):
        name = self.names[member]
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            current = self.inventory().get(name)
            if current and current["metadata"]["uid"] != self.uids[member] and current["status"].get("containerStatuses"):
                result = pod(current, self.endpoints[member])
                if result["ready"]:
                    check(result["maintenance"] == self.pods[member]["maintenance"])
                    if image:
                        check(container(current)["image"] == image)
                    self.uids[member] = result["uid"]
                    self.ready()
                    return {k: result[k] for k in ("ready", "name", "uid", "image")}
            time.sleep(.5)
        raise TimeoutError("Pod replacement not observed")
