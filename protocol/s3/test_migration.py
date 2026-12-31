"""Replay a complete migration and reject independent faults in its timeline and S3 receipts."""

from hashlib import sha256
from itertools import count
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from protocol import qualification
from protocol.s3 import migration as m
from protocol.s3.fixture import REQUEST_FIELDS, checksum


def example():
    tick = count(1).__next__
    nodes = [f"http://127.0.0.{i+1}:9000" for i in range(4)]
    bucket = m.PREFIX+uuid4().hex
    data = dict(case=m.CASE, region="us-east-1", endpoints=nodes, bucket=bucket, status="passed",
                private_disks_removed=True, binary_sha256="3"*64, cleanup="passed", checks={}, processes=[], requests=[])
    paths = m.volumes(9000)
    deployment = str(uuid4())
    sets = {}
    for path in paths:
        disks = [str(uuid4()) for _ in range(4)]
        sets[path] = dict(deployment=deployment, erasure_set=disks, disks_in_node_order=disks[:])
    flow = m.Flow(nodes, bucket, {}, calls=[])
    objects = {}

    def sdk(i, op, params, response):
        params = dict(params, Bucket=bucket)
        key = params.get("Key", "")
        row = dict(operation=op, endpoint=nodes[i % 4], host=urlsplit(nodes[i % 4]).netloc, signed=True,
                   path=f"/{bucket}" + ("/"+key if key else ""), method="GET" if op.startswith(("get", "list")) else "PUT",
                   input_sha256=flow.fingerprint(params), params={k: v for k, v in params.items() if k in REQUEST_FIELDS},
                   request_id=uuid4().hex, operation_id=uuid4().hex, code=None, expected_status=[200], retries=0,
                   sent_ns=tick(), finished_ns=tick(), http_status=200, outcome="acknowledged", response=response)
        if "Body" in params:
            row["body_sha256"] = checksum(params["Body"])
        data["requests"].append(row)
        return row

    def write(i, key, revision):
        params = m.put(key, revision)
        reply = dict(VersionId=uuid4().hex, ETag=uuid4().hex)
        objects[key, reply["VersionId"]] = (params, reply)
        return sdk(i, "put_object", params, reply)

    def admin(label, action, pools=None):
        url = nodes[0]+"/rustfs/admin/v3/pools/"+action+("?pool=0&by-id=true" if action != "list" else "")
        result = dict(url=url, method="POST" if action == "decommission" else "GET",
                      start_ns=tick(), sent_ns=tick(), finished_ns=tick(), end_ns=tick(), http=200)
        if pools is not None:
            result.update(pools=pools)
        data["checks"][label] = dict(status="passed", result=result)

    def listing(live):
        latest = {key: dict(Key=key, Size=len(p["Body"]), ETag=r["ETag"]) for (key, _), (p, r) in objects.items()}
        ordered = [latest[key] for key in sorted(latest)]
        args = {"MaxKeys": m.PAGE}
        if live:
            args["Prefix"] = "record-"
        for i, offset in enumerate(range(0, len(ordered), m.PAGE)):
            rows = ordered[offset:offset+m.PAGE]
            reply = dict(Contents=rows, KeyCount=len(rows), IsTruncated=offset+len(rows) < len(ordered))
            page = sdk(i, "list_objects_v2", args, reply)
            if reply["IsTruncated"]:
                args["ContinuationToken"] = reply["cursor_sha256"] = checksum(str(i).encode())
            if live:
                write(i+1, f"live-{i:02}", 2)
                page["finished_ns"] = tick()

    for step, phase in enumerate(m.migration.PHASES):
        names = m.migration.layout(phase)
        ids = [step*4+i+100 for i in range(4)]
        entry = dict(phase=phase, pid=ids[0], pids=ids, start_ns=tick(), ready_ns=tick(),
                     sets={k: dict(sets[k]) for k in names}, volumes=[paths[k] for k in names])
        data["processes"].append(entry)
        admin(phase+"-layout", "list", [dict(id=i, path=k, cmdline=paths[k], status="active", state="none")
                                        for i, k in enumerate(names)])
        if step == 0:
            sdk(0, "create_bucket", {}, {})
            sdk(0, "put_bucket_versioning", dict(VersioningConfiguration={"Status": "Enabled"}), {})
            for i in range(4):
                sdk(i, "get_bucket_versioning", {}, dict(Status="Enabled"))
            for generation in range(2):
                for i in range(m.COUNT):
                    write(i, f"record-{i:02}", generation)
            listing(False)
        elif step == 1:
            admin("evacuate", "decommission")
            active = dict(id=0, path=names[0], cmdline=paths[names[0]], status="decommissioning",
                          state="running", failed=False, canceled=False, errors=0, moved=0, complete=False)
            admin("moving", "status", [active])
            listing(True)
            admin("progress-0", "status", [dict(active, moved=14)])
            admin("progress-1", "status", [dict(active, status="decommissioned", state="complete",
                                                 moved=m.COUNT, complete=True)])
        else:
            listing(False)
            latest = {k: v for k, v in objects}
            versions = [dict(r, Key=k, IsLatest=latest[k] == v, Size=len(p["Body"]))
                        for (k, v), (p, r) in objects.items()]
            sdk(1, "list_object_versions", {}, dict(IsTruncated=False, Versions=versions))
            for i, ((k, v), (p, r)) in enumerate(objects.items()):
                query = dict(Key=k) if v == latest[k] else dict(Key=k, VersionId=v)
                sdk(i+1, "get_object", query, dict(r, ContentLength=len(p["Body"]),
                                                  body_sha256=checksum(p["Body"]), Metadata=p["Metadata"]))
        entry.update(stop_ns=tick(), end_ns=tick(), shutdown=dict(start_ns=tick(), stopped_ns=tick(),
                     members=[dict(member=i, pid=p, returncode=0) for i, p in enumerate(ids)]))
    return data


class MigrationTests(TestCase):
    def test_v5_replay_binds_topology_and_decommission_receipts(self):
        data = example()
        paths = m.volumes(9000)
        hashes = {k: "sha256:" + sha256(v.encode()).hexdigest() for k, v in paths.items()}
        names = {k: "pools/" + str(i)*64 for i, k in enumerate(paths)}
        endpoint = "http://127.0.0.1:9001"
        tag = '"'+"f"*64+'"'
        job = dict(name="decommissions/" + "a"*64, pools=[names[m.migration.PATHS[0]]])
        for label, entry in data["checks"].items():
            row = entry["result"]
            row.update(management=endpoint, hashes=hashes, body=None)
            if label == "evacuate":
                rid = str(uuid4())
                row.update(requestId=rid, url=endpoint+"/rustfs/admin/v5/decommissions?requestId="+rid,
                           body=dict(pools=job["pools"], etag=tag), receipt=job)
                continue
            status = not label.endswith("-layout")
            keys = m.migration.PATHS if status else m.migration.layout(label.removesuffix("-layout"))
            items = [dict(poolIndex=i, name=names[k], endpointSetHash=hashes[k], state="CONFIGURED")
                     for i, k in enumerate(keys)]
            for record in row["pools"]:
                record["name"] = names[record["path"]]
            if status:
                record = row["pools"][0]
                progress = dict(state=record["state"].upper(), objectsDecommissioned=str(record["moved"]),
                                objectsDecommissionedFailed="0")
                items[0].update(state=record["status"].upper(), decommission=job | dict(progress=progress))
            row.update(url=endpoint+"/rustfs/admin/v5/pools?view=OPERATIONS",
                       receipt=dict(pools=items, snapshotEtag=tag, decommissionStatus=dict(state="AVAILABLE")))
        self.assertTrue(m.complete(data, data["requests"]))
        checks = data["checks"]
        for target, change in (
                (checks["moving"]["result"], dict(management=data["endpoints"][0])),
                (checks["evacuate"]["result"]["body"], dict(etag='"'+"e"*64+'"')),
                (checks["evacuate"]["result"]["body"], dict(pools=[names[m.migration.PATHS[1]]])),
                (checks["progress-0"]["result"]["receipt"]["pools"][0], dict(endpointSetHash=hashes[m.migration.PATHS[1]]))):
            with self.subTest(change=change), patch.dict(target, change):
                self.assertFalse(m.complete(data, data["requests"]))

    def test_pages_writes_pools_and_processes_are_bound_to_the_same_move(self):
        case = qualification.catalog()[m.CASE]
        data = example()
        calls, checks = data["requests"], data["checks"]
        self.assertTrue(qualification.complete(case, data, calls))
        active = [i for i, r in enumerate(calls) if "Prefix" in r["params"]]
        first, second = (calls[i] for i in active[:2])
        write = calls[active[0]+1]
        end = checks["progress-1"]["result"]["pools"][0]
        for row, edit in (
                (data, dict(private_disks_removed=False)), (data, dict(emergency_shutdown=[{}])),
                (data["processes"][1]["shutdown"]["members"][3], dict(returncode=1)),
                (data["processes"][2], dict(volumes=data["processes"][0]["volumes"])),
                (checks["progress-0"]["result"], dict(sent_ns=first["sent_ns"])),
                (checks["progress-0"]["result"]["pools"][0], dict(moved=0)),
                (checks["progress-0"]["result"]["pools"][0], dict(moved=999)),
                (end, dict(moved=m.COUNT-1)), (end, dict(cmdline="other")), (end, dict(errors=1)),
                (checks["moving"]["result"]["pools"][0], dict(complete=True)),
                (second, dict(endpoint=first["endpoint"])), (write, dict(sent_ns=first["finished_ns"])),
                (first["response"], dict(cursor_sha256=checksum(b"wrong"))),
                (first["response"]["Contents"][0], dict(Key="missing")),
                (first["response"]["Contents"][1], dict(Size=0)),
                (calls[-1]["response"], dict(body_sha256="wrong")), (calls[-1], dict(signed=False)),
                (calls[-2]["response"], dict(VersionId="wrong")), (calls[-2], dict(outcome="unknown"))):
            with self.subTest(edit=edit), patch.dict(row, edit):
                self.assertFalse(qualification.complete(case, data, calls))
        calls.pop(active[-1]+1)
        self.assertFalse(qualification.complete(case, data, calls))
