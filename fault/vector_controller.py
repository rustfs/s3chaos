"""One controller instance per qualification worker. All handles are private to the run."""

import os
import re
import time

from .vector_catalog import Catalog, drives, retirement
from .vector_pods import Target, check, unavailable
from .vector_volume import Volume, quota
from .vector_window import CoverageGap, observed


BASIC = {"vectors-pod-restart", "vectors-page-restart", "vectors-commit-loss", "vectors-delete-loss"}


class Controller:
    def __init__(self):
        self.catalogs = {}
        self.evicted = False
        self.image = None

    def __call__(self, request):
        if request["action"] == "describe":
            sample = self.describe(request)
        else:
            member = request["member"]
            target = self.destination if self.destination and member >= 2 else self.source
            offset = member-2 if target is self.destination else member
            check(request["case"] == self.case and request["bucket"] == self.bucket
                  and target.uid == request["deployment"] == target.identity()
                  and target.uids[offset] == request["uid"])
            sample = self.transition(target, offset, request)
        return dict(nonce=request["nonce"], observation=sample)

    def describe(self, request):
        self.case, self.bucket = request["case"], request["bucket"]
        endpoints = request["endpoints"]
        check(len(endpoints) == 4 and re.fullmatch("s3chaos-vf-[0-9a-f]{32}", self.bucket))
        restore = self.case == "vectors-restore"
        self.source = Target(endpoints[:2] if restore else endpoints)
        self.destination = Target(endpoints[2:], destination=True) if restore else None
        target = self.source
        result = dict(namespace=target.ns, tenant=target.tenant, deployment=target.uid, pods=list(target.pods))
        if restore:
            check(self.destination.uid != target.uid and self.destination.ns != target.ns)
            result.update(destination=self.destination.uid)
            result["pods"].extend(self.destination.pods)
        if self.case in BASIC:
            return result
        if not target.has_workers or (restore and not self.destination.has_workers):
            raise CoverageGap("This case requires native Catalog workers with Pod UID binding", unsupported=True)
        target.ready()
        self.catalog(target, 0)
        if restore:
            self.destination.ready()
            self.catalog(self.destination, 1)
        if self.case == "vectors-rolling":
            self.image = os.environ["S3CHAOS_VECTOR_UPGRADE_IMAGE"]
        if self.case.startswith(("vectors-volume-", "vectors-kms-")) or self.case == "vectors-retire-restart":
            self.roots = drives(target)
        if self.case.startswith("vectors-volume-"):
            self.volume = Volume(target, self.roots, self.bucket)
        if self.case.startswith("vectors-kms-"):
            check([p["maintenance"] for p in target.pods] == [True, False, False, False]
                  and len(set(target.ips)) == 4 and all(target.ips), "Isolate maintenance on the first Pod")
            self.kms_uid = self.kms_pod()
        return result

    def catalog(self, target, member):
        uid = target.uids[member]
        if uid not in self.catalogs:
            self.catalogs[uid] = Catalog(target, member, self.bucket)
        return self.catalogs[uid]

    def kms_pod(self):
        meta = self.source.cli("get", "pod", "vector-kms", "-o", "json")["metadata"]
        check(meta["labels"]["app.kubernetes.io/managed-by"] == "s3chaos"
              and meta["labels"]["app.kubernetes.io/name"] == "vector-kms")
        return meta["uid"]

    def kms(self, action, **options):
        check(self.kms_pod() == self.kms_uid)
        return self.source.cli("exec", "-i", "vector-kms", "-c", "kms", "--", "python3", "/app/vector_kms.py",
                               "control", body=dict(action=action, owner=self.bucket,
                                                    key=os.environ["S3CHAOS_VECTOR_KMS_KEY_ARN"], **options))

    def cold_calls(self):
        deadline = time.monotonic()+120
        while True:
            reply = self.kms("probe")
            observed(reply["active"], "KMS fault expired")
            calls = {call["operation"]: call for call in reply["calls"]}
            observed("read" in calls and "write" in calls, "The SDK requests missed the KMS endpoint")
            if "maintenance" in calls:
                break
            observed(time.monotonic() < deadline, "No cold KMS call from maintenance")
            time.sleep(1)
        return dict(calls=[calls[role] for role in ("read", "write", "maintenance")])

    def transition(self, target, member, request):
        action, uid = request["action"], request["uid"]
        case = self.case
        if case in ("vectors-commit-loss", "vectors-delete-loss"):
            target.ready()
            check(action in ("begin", "end"))
            return dict(uid=uid, ready=True, active=action == "begin", phase="request-path")
        if action == "probe":
            if case.startswith("vectors-volume-"):
                return self.volume.probe()
            if case.startswith("vectors-kms-"):
                if len(request["requests"]) == 1:
                    reply = self.kms("probe")
                    calls = {call["operation"]: call for call in reply["calls"]}
                    observed(reply["active"] and "read" in calls and "write" not in calls,
                             "Missing isolated read at the test KMS endpoint")
                    if "maintenance" not in calls:
                        self.catalog(target, 0).call("maintenance_tick")
                    return dict(calls=[calls["read"]])
                return self.cold_calls()
            return dict(uid=uid, unavailable=unavailable(target.inventory().get(target.names[member]), uid))
        if action == "begin":
            target.ready()
            return dict(self.begin(target, member, request), active=True, uid=uid)
        if action == "end":
            if case.startswith("vectors-kms-"):
                result = self.kms("end")
                check(result["active"] is False)
                target.ready()
                return dict(result, ready=True, uid=uid)
            if case.startswith("vectors-volume-"):
                return dict(self.volume.end(), active=False, ready=True, uid=uid)
            return self.finish_restart(target, member)
        target.ready()
        catalog = self.catalog(target, member)
        if action == "identify":
            if case == "vectors-retire-restart":
                return catalog.inspect().identity
            result = dict(versions=catalog.versions())
            if self.destination:
                result.update(destination=self.destination.uid)
            return result
        check(action == "verify")
        if case in ("vectors-rolling", "vectors-restore"):
            # Inspecting the encrypted customer manifest requires working key access.
            versions = catalog.versions()
            key = os.environ["S3CHAOS_VECTOR_KMS_KEY_ARN"]
            files = catalog.customer_files(key)
            return dict(versions=versions, deployment=target.uid, kms="available", key=key, encrypted=files)
        catalog.inspect()
        if case == "vectors-build-restart":
            return catalog.build(active=True)
        if case == "vectors-retire-restart":
            previous = request["previous"]
            check(catalog.identity["physical"] != previous["physical"])
            retirement(target, self.roots, previous["physical"], pending=False)
            target.ready()
            return dict(catalog.identity, removed=previous)
        maintenance = catalog.completed()
        if case.startswith("vectors-kms-"):
            key = os.environ["S3CHAOS_VECTOR_KMS_KEY_ARN"]
            count = catalog.verify_files(self.roots, key)
            return dict(objects=len(catalog.info["references"]), encrypted=count, key=key, maintenance=maintenance)
        check(case.startswith("vectors-volume-") and catalog.identity == self.original)
        count = catalog.verify_files(self.roots)
        pending = sum(j["state"] != "SUCCEEDED" for j in catalog.jobs if j["kind"] == "TEXT_BUILD")
        stats = quota(target.endpoints[0], request["index"].split(":")[3], catalog.identity["physical"])
        return dict(version=catalog.version, files=len(catalog.info["references"]), verified_files=count,
                    pending=pending, maintenance=maintenance, **stats)

    def begin(self, target, member, request):
        case = self.case
        details = {}
        if case.startswith("vectors-volume-"):
            self.original = self.catalog(target, member).inspect().identity
            return self.volume.begin(request)
        if case.startswith("vectors-kms-"):
            sources = {target.ips[0]: "maintenance", target.ips[2]: "read", target.ips[3]: "write"}
            result = self.kms("begin", reason=request["reason"], sources=sources)
            check(result["active"] and not result["calls"])
            return result
        if case == "vectors-publication":
            catalog = self.catalog(target, member).inspect()
            self.armed = True
            return dict(instance=catalog.arm(), phase="text-publication")
        if case == "vectors-build-restart":
            details = self.catalog(target, member).inspect().build(active=False)
        elif case == "vectors-retire-restart":
            original = self.catalog(target, member).identity
            check(all(original[k] == request[k] for k in ("instance", "physical")))
            retirement(target, self.roots, original["physical"], pending=True)
            details = dict(original, pending=True)
        target.evict(member, self.image)
        self.evicted = True
        return dict(details, unavailable=target.wait_unavailable(member))

    def rollback(self):
        check(self.case == "vectors-rolling")
        self.source.rollback()

    def finish_restart(self, target, member):
        if self.case == "vectors-publication" and getattr(self, "armed", False):
            try:
                details = self.catalog(target, member).publication()
            finally:
                # Discard even a partially armed native gate with the original process.
                target.evict(member)
                current = target.rejoin(member)
            return dict(current, active=False, **details)
        if not self.evicted:
            target.ready()
            return dict(active=False, ready=True, uid=target.uids[member])
        self.evicted = False
        return dict(target.rejoin(member, self.image), active=False)
