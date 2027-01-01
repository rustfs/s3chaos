"""Bind deployment observations and fault transitions to the vector SDK timeline."""

from contextlib import contextmanager
import re
import sys
import time
from uuid import uuid4

from protocol.vectors.interruptions import save
from protocol.vectors.qualification import defer_interrupt, require
from protocol.vectors.smoke import VectorMismatch, failure, same_value


class CoverageGap(VectorMismatch):
    """The requested fault or its timing could not be established."""


def observed(condition, reason):
    if not condition:
        raise CoverageGap(reason)


def identifier(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}", value))


def positive(value):
    return type(value) is int and value > 0


# Controllers can see deployment credentials and process output. Only retain the observation fields used here.
FIELDS = frozenset("""
    deployment namespace tenant pods endpoint name uid image maintenance ready active unavailable
    phase job instance physical processed version versions destination pending removed samples body_sha256
    volume errno errors required writable files verified_files usage quota key reason calls operation request_id
    cache result objects encrypted kms records managed customer commit digest provider_id method
""".split())


def safe_fields(value):
    if isinstance(value, dict):
        return all(k in FIELDS and safe_fields(v) for k, v in value.items())
    if isinstance(value, list):
        return all(safe_fields(v) for v in value)
    return type(value) in (int, bool) or isinstance(value, str) and len(value) <= 512


def controller():
    from .vector_controller import Controller
    return Controller()


def control(a, action, *, member=0, label=None, **options):
    label = label or action
    spec = dict(case=a.data["case"], bucket=a.name, action=action, member=member,
                endpoints=a.data["endpoints"], **options)
    if action != "describe":
        deployment = a.deployment["deployment"]
        if a.data["case"] == "vectors-restore" and member >= 2:
            deployment = a.deployment["destination"]
        spec.update(deployment=deployment, uid=a.current_uids[member])
    if a.nodes is not None:
        request = dict(spec, nonce=uuid4().hex)
        start = time.time_ns()
        if action == "describe":
            a.controller = controller()
        response = a.controller(request)
        end = time.time_ns()
        event = dict(request=request, start_ns=start, end_ns=end, response=response)
    else:
        event = a.data["checks"][label]["result"]
        request, response = event["request"], event["response"]
        start, end = event["start_ns"], event["end_ns"]
        require(positive(start) and positive(end) and a.trace.end <= start < end, "Misordered controller receipt")
        a.trace.end = end
    nonce = request["nonce"]
    observed(re.fullmatch("[0-9a-f]{32}", nonce) and nonce not in a.nonces
             and same_value(request, dict(spec, nonce=nonce)) and response["nonce"] == nonce
             and set(response) == {"nonce", "observation"}, "Unbound controller observation")
    observed(isinstance(response["observation"], dict) and safe_fields(response["observation"]),
             "Unexpected controller fields")
    a.nonces.add(nonce)
    save(a, label, event)
    return response["observation"]


def describe(a):
    a.nonces = set()
    deployment = control(a, "describe")
    restore = a.data["case"] == "vectors-restore"
    fields = {"deployment", "namespace", "tenant", "pods"}
    if restore:
        fields.add("destination")
        observed(identifier(deployment["destination"]) and deployment["destination"] != deployment["deployment"],
                 "Missing second deployment")
    observed(set(deployment) == fields
             and all(identifier(deployment[k]) for k in ("deployment", "namespace", "tenant")),
             "Missing deployment identity")
    pods = deployment["pods"]
    groups = (pods[:2], pods[2:]) if restore else (pods,)
    observed(len(pods) == len({p["uid"] for p in pods}) == 4
             and all(len({p["name"] for p in group}) == len(group) for group in groups),
             "Expected four distinct Pods")
    for i, p in enumerate(pods):
        observed(set(p) == {"endpoint", "name", "uid", "image", "maintenance", "ready"}
                 and p["endpoint"] == a.endpoints[i] and p["ready"] is True
                 and all(identifier(p[k]) for k in ("name", "uid", "image"))
                 and type(p["maintenance"]) is bool, "Missing Pod identity, image or readiness")
    a.deployment = deployment
    a.current_uids = [p["uid"] for p in pods]


@contextmanager
def restoration(a, label):
    """Report failed cleanup without replacing the original fault or workload error."""
    unwinding = sys.exc_info()[1] is not None
    with defer_interrupt(a.interrupts):
        try:
            yield
        except (KeyboardInterrupt, Exception) as exc:
            if a.nodes is not None:
                a.data.setdefault("cleanup_failure", {})[label] = failure(label, exc)
            if not unwinding:
                raise


@contextmanager
def window(a, index, *, member=0, label="fault", **options):
    """Always disarm, even after a timed out activation or failed workload."""
    args = dict(member=member, index=index["arn"], owner=index["ownership_tag"]["s3chaos-owner"], **options)
    result = {}
    try:
        before = control(a, "begin", label=label+"-begin", **args)
        observed(before["active"] is True and before["uid"] == a.deployment["pods"][member]["uid"],
                 "No active fault on the selected Pod")
        result["before"] = before
        yield result
    finally:
        with restoration(a, label+"-end"):
            after = control(a, "end", label=label+"-end", **args)
            require(after["active"] is False and after["ready"] is True, "Fault restoration not confirmed")
            if a.data["case"].startswith(("vectors-kms-", "vectors-volume-")):
                require(after["uid"] == a.current_uids[member], "Unexpected member replacement during recovery")
            if a.data["case"].startswith("vectors-kms-"):
                require(after["reason"] == "available", "Key access did not recover")
            if a.data["case"].startswith("vectors-volume-"):
                require(after["writable"] == 4 and ("before" not in result or
                        after["volume"] == result["before"]["volume"]), "Volume did not recover")
            result["after"] = after


def replacement(a, result, member=0, *, upgrade=False):
    previous = a.deployment["pods"][member]
    current = result["after"]
    observed(identifier(current["uid"]) and current["uid"] not in {p["uid"] for p in a.deployment["pods"]}
             and current["name"] == previous["name"] and identifier(current["image"])
             and current["uid"] not in a.current_uids and (current["image"] != previous["image"]) == upgrade,
             "Replacement Pod not observed")
    a.current_uids[member] = current["uid"]
