"""Verify saved login, authorization and provider recovery observations."""

import re

from protocol.cross_node import KEY, origins
from protocol.evidence import positive_int
from protocol.tables.smoke import SmokeFailure


OIDC_ACTORS = {
    "sessions": ("first-browser", "second-browser"),
    "refresh": ("direct-grant", "refreshed-grant"),
    "services": ("reader-console", "reader-sts", "writer-console", "writer-sts"),
    "policy": ("before-change", "expanded-claim", "updated-policy", "restored-claim"),
    "switch": ("new-login-after-switch",),
    "providers": ("secondary-provider", "primary-provider"),
    "rotation": ("issued-before-rotation", "issued-after-rotation", "restored-key-provider", "issued-after-restore"),
    "recovery": ("before-keycloak-outage", "unavailable-keycloak", "node-restarted-without-keycloak",
                 "recovered-keycloak", "new-authentication-after-recovery", "new-sts-through-restarted-node"),
    "expiry": ("valid-console-session", "expired", "fresh-after-expiration"),
}
OIDC_WRITERS = {"writer-console", "writer-sts", "expanded-claim", "secondary-provider", "new-sts-through-restarted-node"}


def oidc_ranges(cases, history, *, release=False):
    # Provider discovery precedes the first case. Explicit --case arguments may select a custom order.
    if not isinstance(history, list) or not set(cases) <= OIDC_ACTORS.keys():
        return False
    selected = [cases[k] for k in OIDC_ACTORS if k in cases and cases[k]["status"] != "not_run"]
    if not selected or any(type(c["first_request"]) is not int or not positive_int(c["requests"]) for c in selected):
        return False
    if not release:
        selected.sort(key=lambda c: c["first_request"])
    s3_ids = [r.get("request_id") for r in history
              if r.get("service") == "s3" or r.get("actor") == "fixture-owner"]
    if not all(isinstance(x, str) and x.strip() for x in s3_ids) or len(set(s3_ids)) != len(s3_ids):
        return False
    offset = 4
    for check in selected:
        if check["first_request"] != offset:
            return False
        offset += check["requests"]
    return (offset == len(history) and all(re.fullmatch("[0-9a-f]{32}", r["operation_id"]) for r in history)
            and len({r["operation_id"] for r in history}) == len(history))


def actor_sequence(name, rows):
    """A probe block belongs between the login that issued it and the next session transition."""
    actors = OIDC_ACTORS[name]
    login = ["authorize", "keycloak_login", "callback"]
    grant = "AssumeRoleWithWebIdentity"
    logout = "logout"
    if name in ("sessions", "providers"):
        expected = login * 2 + [actors[0], logout, actors[1], logout]
    elif name == "refresh":
        expected = [grant, actors[0], grant, actors[1]]
    elif name == "services":
        expected = [step for i in (0, 2) for step in (*login, actors[i], logout, grant, actors[i+1])]
    elif name == "policy":
        expected = [step for actor in actors for step in (*login, actor, logout)]
    elif name == "switch":
        expected = login[:2] + ["callback_after_switch", *login, actors[0], logout]
    elif name == "rotation":
        expected = login * 2 + [actors[0], actors[1], logout, actors[2], logout, *login, actors[3], logout]
    elif name == "expiry":
        expected = [*login, actors[0], actors[1], *login, actors[2], logout]
    else:
        return False
    actual = []
    for row in rows:
        actor = row.get("actor")
        if actor is None:
            actual.append(row["operation"])
        elif actor != "fixture-owner" and (not actual or actual[-1] != actor):
            actual.append(actor)
    return actual == expected


def access_targets(block, buckets, writer):
    # Bind SDK paths to both fixtures across all nodes and across policy changes.
    own = block[0]["path"]
    if not re.fullmatch(r"/[^/?#]+", own) or buckets.setdefault(writer, own) != own:
        return False
    if len(block) > 1:
        peer = block[2]["path"]
        if (peer == own or not re.fullmatch(r"/[^/?#]+", peer) or buckets.setdefault(not writer, peer) != peer
                or block[3]["path"] != f"{peer}/{KEY}"
                or any(block[i]["path"] != f"{own}/{KEY}" for i in (1, 4, 5))):
            return False
    if len(block) > 7:
        table = block[8]["path"]
        if (not block[7]["path"].startswith("/buckets/")
                or not all(re.fullmatch(r"/iceberg/v1/[^/]+/namespaces/[^/]+/tables/events", r["path"])
                           for r in block[8:12])
                or table == block[9]["path"] or table != block[10]["path"] or table != block[11]["path"]
                or block[12]["path"] == block[13]["path"]
                or not all(r["path"].endswith(".parquet") for r in block[12:14])):
            return False
    for r in block:
        operation = r["operation"]
        if operation in ("GET table", "POST table", "verify_side_effects"):
            continue
        service = ("s3tables" if operation == "get_table_bucket" else
                   "s3vectors" if "vector" in operation or operation == "get_index" else "s3")
        if (r["service"] != service or not positive_int(r["started_ns"]) or not positive_int(r["finished_ns"])
                or r["finished_ns"] < r["started_ns"] or r["retries"] != 0
                or service == "s3vectors" and r["path"] != "/" + operation.title().replace("_", "")):
            return False
    return True


def oidc_access(name, rows, nodes):
    # Every Actor visits all direct nodes. Only the fixture owner records the subsequent version check.
    offset = 0
    buckets = {}
    versions = {}
    digests = {}
    histories = {}
    include_ids = any("version_ids" in r or "current_version" in r for r in rows)
    for actor in OIDC_ACTORS[name]:
        writable = actor in OIDC_WRITERS
        write_status = 200 if writable else 403
        expected = [("list_objects_v2", "GET", 200), ("get_object", "GET", 200),
                    ("list_objects_v2", "GET", 403), ("get_object", "GET", 403),
                    ("delete_object", "DELETE", 403), ("put_object", "PUT", write_status),
                    ("verify_side_effects", "GET", 200)]
        if actor == "expired":
            expected = [("list_objects_v2", "GET", 400)]
        if name == "services":
            expected.extend([("get_table_bucket", "GET", 200), ("GET table", "GET", 200),
                             ("GET table", "GET", 403), ("POST table", "POST", write_status),
                             ("GET table", "GET", 200), ("get_object", "GET", 200), ("get_object", "GET", 403),
                             ("get_vector_bucket", "POST", 200), ("get_index", "POST", 200),
                             ("get_index", "POST", 403), ("get_vectors", "POST", 403),
                             ("put_vectors", "POST", write_status), ("get_vectors", "POST", 200)])
        for node in nodes:
            block = rows[offset:offset + len(expected)]
            offset += len(expected)
            if ([(r["operation"], r["method"], r["status"]) for r in block] != expected
                    or any(r["node"] != node or r["actor"] != ("fixture-owner" if i == 6 else actor)
                           or r.get("retries", 0) != 0 for i, r in enumerate(block))):
                return False
            writer_fixture = writable and actor != "expanded-claim"
            if not access_targets(block, buckets, writer_fixture):
                return False
            if actor == "expired":
                continue
            effect = block[6]
            digest = effect["verified_sha256"]
            if (not re.fullmatch("[0-9a-f]{64}", digest) or digests.setdefault(writer_fixture, digest) != digest
                    or effect["version_changed"] is not writable or effect["delete_markers"] != 0
                    or not positive_int(effect["versions"]) or effect["versions"] <= int(writable)
                    or digest in versions and effect["versions"] != versions[digest] + int(writable)):
                return False
            if include_ids:
                ids = effect["version_ids"]
                if (not isinstance(ids, list) or not ids or len(ids) != len(set(ids)) or len(ids) != effect["versions"]
                        or not all(isinstance(v, str) and v and v != "null" for v in ids)
                        or effect["current_version"] != ids[-1]
                        or digest in histories and histories[digest] != (ids[:-1] if writable else ids)):
                    return False
                histories[digest] = ids
            versions[digest] = effect["versions"]
    return offset == len(rows) and len(set(digests.values())) == len(digests)


def oidc_recovery(data, rows, by_op, nodes):
    from datetime import datetime
    from protocol.oidc.provider import ROOT

    stats = data["startup_discovery"]
    probes = by_op["discovery_authorize"]
    controls = data["control"]
    inventory = data["requests"][0]["provider_ids"]
    if (data["new_login_during_outage"] != "identity_provider_unavailable"
            or [(c["action"], c["status"]) for c in controls] !=
               [("stop-keycloak", 0), ("restart-node-4", 0), ("start-keycloak", 0)]
            or stats["node"] != nodes[3] or stats["status"] != "recovered"
            or stats["callback"] not in ("public", "direct")
            or not positive_int(stats["recovery_attempts"]) or len(probes) != stats["recovery_attempts"] + 2
            or not 0 <= stats["recovery_seconds"] <= 90
            or [r["node"] for r in by_op["providers"]] != [nodes[3], *nodes]
            or "default" not in inventory or sorted(set(inventory)) != inventory
            or not all(r["default_visible"] is True and r["provider_ids"] == inventory
                       for r in data["requests"][:4] + by_op["providers"])):
        return False
    expected = ["AssumeRoleWithWebIdentity", "discovery_authorize", "authorize", "providers",
                "discovery_authorize"] + ["discovery_authorize"] * stats["recovery_attempts"]
    expected += ["providers"] * 4 + ["authorize", "keycloak_login", "callback", "logout", "AssumeRoleWithWebIdentity"]
    if [r["operation"] for r in rows] != expected:
        return False
    timeline = [probes[0], controls[0], controls[1], probes[1], controls[2], *probes[2:]]
    stamps = [datetime.fromisoformat(row[key]) for row in timeline for key in ("started", "finished")]
    if any(t.tzinfo is None for t in stamps) or stamps != sorted(stamps):
        return False
    observed = (stamps[-1] - datetime.fromisoformat(probes[2]["started"])).total_seconds()
    if observed > 90 or observed > stats["recovery_seconds"] + 0.001 or any(
            row["provider"] != "default" for row in by_op["authorize"]):
        return False
    for i, probe in enumerate(probes):
        phase = "baseline" if i == 0 else "restarted" if i == 1 else "recovery"
        if (probe["node"] != nodes[3] or probe["provider"] != "default" or probe["phase"] != phase
                or probe["path"] != ROOT + "authorize/default"):
            return False
        if i in (0, len(probes) - 1):
            if (probe["status"] != 302 or probe["redirect"] is not True or probe["state_cookie"] is not True
                    or probe["pkce"] != "S256" or probe["callback"] != stats["callback"]):
                return False
        elif (probe["status"] != 400 or probe["redirect"] is not False or probe["state_cookie"] is not False
              or probe["error_code"] != "InvalidRequest" or probe["reason"] != "provider_not_discovered"):
            return False
    return True


def oidc_identity(name, data, rows, nodes, admin_nodes):
    # Keycloak form submissions identify the provider. Console requests carry proxy backend labels.
    by_op = {}
    for row in rows:
        op = row["operation"]
        by_op.setdefault(op, []).append(row)
        if op in ("providers", "AssumeRoleWithWebIdentity"):
            method, status = ("GET" if op == "providers" else "POST"), 200
            if row["node"] not in (admin_nodes if op == "providers" else nodes):
                return False
        elif op == "discovery_authorize" and name == "recovery":
            method, status = "GET", row["status"]  # Phase-specific status is checked by oidc_recovery.
        elif op == "keycloak_login":
            method, status = "POST", 302
            if not row["provider"] or not row["path"] or not row["redirect_path"]:
                return False
        elif op in ("authorize", "callback", "logout", "callback_after_switch"):
            method, status = "GET", (403 if op == "callback_after_switch" else 302)
            if not re.fullmatch("[a-zA-Z0-9_.-]+", row["node"]) or not row["provider"]:
                return False
        else:
            return False
        if (row["method"], row["status"]) != (method, status):
            return False
    sts = {"refresh": [0, 1], "services": [0, 1], "recovery": [0, 3]}.get(name, [])
    if [r["node"] for r in by_op.get("AssumeRoleWithWebIdentity", [])] != [nodes[i] for i in sts]:
        return False
    targets = [r["provider"] for r in rows if r["operation"] in ("callback", "callback_after_switch")]
    initiators = [r["provider"] for r in by_op.get("authorize", [])]
    if (initiators[-len(targets):] != targets
            or [r["provider"] for r in by_op.get("keycloak_login", [])] != targets):
        return False
    if name == "sessions":
        return data["test_browser_sessions"] == [2, 1, 0]
    if name == "refresh":
        return data["refreshed_session"] == {"distinct_access_token": True, "new_provider_sessions_after_logout": 0}
    if name == "policy":
        return data["policy_phase"] == "restored-claim"
    if name == "switch":
        return by_op["authorize"][0]["node"] != by_op["callback_after_switch"][0]["node"]
    if name == "providers":
        return len({r["provider"] for r in by_op["callback"]}) == 2
    if name == "rotation":
        return data["key_provider"]["cleanup"] == "passed"
    if name == "recovery":
        return oidc_recovery(data, rows, by_op, admin_nodes)
    return True


def oidc_complete(name, data, history):
    check = data["cases"][name]
    if (check["status"] != "passed" or data["cleanup"] != "passed" or data["fixtures"] != "cleaned"
            or not oidc_ranges(data["cases"], history)):
        return False
    discovery = history[:4]
    # Older reports recorded a single origin per node in the provider inventory.
    observed = [r["node"] for r in discovery]
    admin_nodes = data.get("admin_endpoints", observed)
    nodes = data.get("data_endpoints", observed)
    if admin_nodes != observed or ("admin_endpoints" in data) != ("data_endpoints" in data):
        return False
    try:
        origins(admin_nodes)
        origins(nodes)
    except (SmokeFailure, ValueError, TypeError):
        return False
    start = check["first_request"]
    rows = history[start:start + check["requests"]]
    if name == "recovery":
        # Count identity requests already completed when each group of resource probes begins.
        groups = {}
        progress = 0
        for row in rows:
            if "actor" not in row:
                progress += 1
            elif row["actor"] != "fixture-owner":
                groups.setdefault(row["actor"], set()).add(progress)
        final = 5 + data["startup_discovery"]["recovery_attempts"]
        if groups != dict(zip(OIDC_ACTORS[name], ({1}, {2}, {5}, {final+4}, {final+7}, {final+9}), strict=True)):
            return False
    elif not actor_sequence(name, rows):
        return False
    return (all(r["operation"] == "providers" and r["method"] == "GET" and r["status"] == 200
                and r["default_visible"] is True for r in discovery)
            and oidc_access(name, [r for r in rows if "actor" in r], nodes)
            and oidc_identity(name, data, [r for r in rows if "actor" not in r], nodes, admin_nodes))
