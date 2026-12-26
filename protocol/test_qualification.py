"""Offline checks for the shared directory, launcher and release evidence checker."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from fault.evidence import local_quorum_complete
from protocol import qualification as q
from protocol.oidc.evidence import OIDC_ACTORS
from protocol.s3.__main__ import CASES as S3, EXPLICIT as S3_EXPLICIT
from protocol.s3.clients import CLIENTS
from protocol.vectors.qualification import CASES as VECTORS


def request():
    return dict(method="PUT", request_id="receipt", http_status=200, retries=0, outcome="acknowledged",
                expected_status=[200], end_ns=2, node="private-host", path="/PRIVATE-DATA")


def sdk_result():
    return dict(case="s3-presign", status="passed", cleanup="passed", requests=2,
                checks=[dict(name="presign/" + k, status="passed", request_start=i, request_end=i+1)
                        for i, k in enumerate(("url", "post"))])


NODES = [f"http://node{i}:9000" for i in range(1, 5)]


def lifecycle_report(*names):
    from protocol.oidc.lifecycle import CASES
    events = []
    results = {name: {"status": "not_run"} for name in CASES}

    def record(op, node, status=200, method="GET", **values):
        events.append(dict(operation_id=f"{len(events):032x}", operation=op, method=method, status=status, **values))
        if node:
            events[-1]["node"] = node
        if values.get("service") == "s3" or values.get("actor") == "fixture-owner":
            events[-1]["request_id"] = f"s3-{len(events)}"

    def sdk(op, node, actor, service, path, status, method="GET"):
        start = 2 * len(events)
        record(op, node, status, method, actor=actor, service=service, path=path,
               started_ns=start, finished_ns=start+1, retries=0)

    def login(provider):
        record("authorize", "a", 302, provider=provider)
        record("keycloak_login", None, 302, "POST", provider=provider, path="/login", redirect_path="/return")
        record("callback", "a", 302, provider=provider)

    def discovery():
        for node in NODES:
            record("providers", node, default_visible=True, provider_ids=["default", "secondary"])

    def timestamp(t):
        return f"2026-12-01T12:00:{t:02d}Z"

    def probe(phase, t, status):
        fields = (dict(redirect=True, state_cookie=True, pkce="S256", callback="public") if status == 302 else
                  dict(redirect=False, state_cookie=False, reason="provider_not_discovered", error_code="InvalidRequest"))
        record("discovery_authorize", NODES[3], status, path="/rustfs/admin/v3/oidc/authorize/default",
               provider="default", phase=phase, started=timestamp(t), finished=timestamp(t + 1), **fields)

    discovery()
    versions = [1, 1]
    for name in names or CASES:
        start = len(events)
        if name in ("sessions", "providers", "rotation"):
            login("default")
            login("secondary" if name == "providers" else "default")
        for actor in OIDC_ACTORS[name]:
            provider = "secondary" if actor == "secondary-provider" else "default"
            if name == "switch":
                record("authorize", "a", 302, provider="default")
                record("keycloak_login", None, 302, "POST", provider="default", path="/login", redirect_path="/return")
                record("callback_after_switch", "b", 403, provider="default")
            if actor in ("direct-grant", "refreshed-grant", "reader-sts", "writer-sts",
                         "before-keycloak-outage", "new-sts-through-restarted-node"):
                if actor == "new-sts-through-restarted-node":
                    record("logout", "a", 302, provider="default")
                index = {"refreshed-grant": 1, "writer-sts": 1, "new-sts-through-restarted-node": 3}.get(actor, 0)
                record("AssumeRoleWithWebIdentity", NODES[index], 200, "POST")
            elif actor == "unavailable-keycloak":
                probe("baseline", 0, 302)
            elif actor == "node-restarted-without-keycloak":
                record("authorize", "a", 302, provider="default")
                record("providers", NODES[3], default_visible=True, provider_ids=["default", "secondary"])
                probe("restarted", 6, 400)
            elif actor == "recovered-keycloak":
                probe("recovery", 10, 400)
                probe("recovery", 13, 302)
                discovery()
            elif actor not in ("expired", "restored-key-provider", "issued-before-rotation", "issued-after-rotation",
                               "first-browser", "second-browser", "secondary-provider", "primary-provider"):
                login(provider)
            writable = actor in ("expanded-claim", "secondary-provider", "writer-console",
                                 "writer-sts", "new-sts-through-restarted-node")
            owner = int(writable and actor != "expanded-claim")
            write = 200 if writable else 403
            bucket, peer = ("/writer", "/reader") if owner else ("/reader", "/writer")
            for node in NODES:
                if actor == "expired":
                    sdk("list_objects_v2", node, actor, "s3", bucket, 400)
                    continue
                for path, status in ((bucket, 200), (peer, 403)):
                    sdk("list_objects_v2", node, actor, "s3", path, status)
                    sdk("get_object", node, actor, "s3", path + "/event", status)
                sdk("delete_object", node, actor, "s3", bucket + "/event", 403, "DELETE")
                sdk("put_object", node, actor, "s3", bucket + "/event", write, "PUT")
                versions[owner] += int(writable)
                ids = [f"v{i}" for i in range(versions[owner])]
                record("verify_side_effects", node, actor="fixture-owner", delete_markers=0, versions=versions[owner],
                       verified_sha256=str(owner + 1) * 64, version_changed=writable,
                       version_ids=ids, current_version=ids[-1])
                if name == "services":
                    sdk("get_table_bucket", node, actor, "s3tables", "/buckets/test", 200)
                    for path, method, status in [(bucket, "GET", 200), (peer, "GET", 403),
                                                 (bucket, "POST", write), (bucket, "GET", 200)]:
                        record(method + " table", node, status, method, actor=actor,
                               path="/iceberg/v1/test/namespaces" + path + "/tables/events")
                    sdk("get_object", node, actor, "s3", bucket + "/file.parquet", 200)
                    sdk("get_object", node, actor, "s3", peer + "/file.parquet", 403)
                    for op, status in [("get_vector_bucket", 200), ("get_index", 200), ("get_index", 403),
                                       ("get_vectors", 403), ("put_vectors", write), ("get_vectors", 200)]:
                        sdk(op, node, actor, "s3vectors", "/" + op.title().replace("_", ""), status, "POST")
            if actor not in ("valid-console-session", "expired", "issued-before-rotation",
                             "new-authentication-after-recovery") and name != "recovery" and name != "refresh" \
                    and not actor.endswith("-sts"):
                record("logout", "a", 302, provider=provider)
        results[name] = dict(status="passed", first_request=start, requests=len(events) - start)
    return dict(status="passed", requests=events, cleanup="passed", fixtures="cleaned", cases=results,
                test_browser_sessions=[2, 1, 0], policy_phase="restored-claim", key_provider=dict(cleanup="passed"),
                refreshed_session=dict(distinct_access_token=True, new_provider_sessions_after_logout=0),
                new_login_during_outage="identity_provider_unavailable",
                startup_discovery=dict(node=NODES[3], status="recovered", callback="public", recovery_attempts=2,
                                       recovery_seconds=4),
                control=[dict(action=k, status=0, started=timestamp(t), finished=timestamp(t+1))
                         for t, k in [(2, "stop-keycloak"), (4, "restart-node-4"), (8, "start-keycloak")]])


def distributed_report():
    from fault.distributed_recovery import expected_readback, write_digest
    members = {n[7:]: "online" for n in NODES}
    baseline = dict(deployment_id="trial", members=members, drives={k: [k] for k in members})
    report = dict(status="passed", phase="finished", mode="control", endpoints=NODES, fault_node=4,
                  baseline=baseline, during=baseline, restored=baseline, recovery="ready", steps=[],
                  window=dict(node=4, expected="ready", samples=3, first_mismatch=None,
                              started_at="2026-05-01T00:00:04Z", finished_at="2026-05-01T00:00:08Z"))
    writes = [dict(writer_node=1, version_id="v1", snapshot_id=1, vector_keys_written=["left", "right", "excluded"]),
              dict(writer_node=2, version_id="v2", snapshot_id=2, vector_keys_written=["left"])]
    operations = [dict(id=f"{i}-{s}", stage=i, service=s, outcome="acknowledged", node=i+1, elapsed_ns=2,
                       expected_sha256=write_digest({"run_id": "trial"}, s, i), started=f"2026-05-01T00:00:0{4*i}.100Z",
                       finished=f"2026-05-01T00:00:0{4*i}.200Z",
                       status=200, request_id=f"{i}-{s}", retries=0) for i in (0, 1) for s in ("s3", "iceberg", "vectors")]
    journal = dict(endpoints=NODES, run_id="trial", table_uuid="table", index_arn="arn", phase="cleaned",
                   writes=writes, operations=operations,
                   resources=dict.fromkeys(("s3", "namespace", "table", "vectors"), "deleting"))
    for i, action in enumerate(("prepare", "verify", "advance", "verify", "verify", "cleanup")):
        receipts = writes[:1] if i < 2 else writes
        phase = ("prepared" if i < 2 else "advanced") if i < 5 else "cleaned"
        result = dict(action=action, status="passed", run_id="trial", phase=phase)
        if action == "verify":
            observed = expected_readback(dict(journal, writes=receipts))
            result.update(consistent=True, nodes=[dict(node=n, status="passed", endpoint=e, **observed)
                                                  for n, e in enumerate(NODES[:3] if i == 3 else NODES, 1)])
        else:
            result["writes"] = receipts
        report["steps"].append(dict(action=action, exit_code=0, result=result,
                                    started_at=f"2026-05-01T00:00:{i*2:02}Z",
                                    finished_at=f"2026-05-01T00:00:{i*2+1:02}Z"))
    return report, journal


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.cases = q.catalog()

    def test_launcher_waits_for_interrupted_worker_cleanup_and_records_its_exit(self):
        # The worker handles cancellation but exits zero after publishing.
        worker = '''import json, os, signal, time
def stop(*_):
    time.sleep(0.5)
    print(json.dumps({"status": "interrupted", "cleanup": "passed", "isolated": os.getsid(0) == os.getpid()}))
    raise SystemExit(0)
signal.signal(signal.SIGINT, stop)
os.kill(os.getppid(), signal.SIGTERM)
time.sleep(5)
'''
        first = self.cases["s3-vectors-recall"] | {"command": "python -c " + shlex.quote(worker), "env": []}
        previous = signal.signal(signal.SIGTERM, q.interrupt)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            root = Path(folder) / ("a" * 32)
            sentinel = self.cases["s3-bucket"] | {"command": "python -c pass", "env": []}
            self.assertEqual(q.run([first, sentinel], root.parent, root.name), 130)
            manifest = q.read(root / "manifest.json")
            self.assertEqual(manifest["exits"], {first["id"]: 0})
            self.assertNotIn("manual_cleanup", manifest)
            self.assertEqual(manifest["status"], "interrupted")
            self.assertEqual(q.read(root / q.VIEW)["counts"], {"interrupted": 1, "pending": 1})
            evidence = root / first["id"]
            self.assertEqual(q.read(evidence / "result.json")["cleanup"], "passed")
            self.assertTrue(q.read(evidence / "result.json")["isolated"])
            self.assertIn("result.json", manifest["sha256"][first["id"]])
            self.assertEqual(manifest["sha256"][first["id"]], q.evidence_digest(evidence, first))

    def test_background_launcher_forwards_sigterm_when_sigint_is_ignored(self):
        worker = """import os, signal, time
try:
    os.kill(os.getppid(), signal.SIGTERM)
    time.sleep(3)
except KeyboardInterrupt:
    raise SystemExit(130)
"""
        first = self.cases["s3-vectors-recall"] | {"command": "python -c " + shlex.quote(worker), "env": []}
        sentinel = self.cases["s3-bucket"] | {"command": "python -c pass", "env": []}
        for sig, handler in ((signal.SIGINT, signal.SIG_IGN), (signal.SIGTERM, q.interrupt)):
            self.addCleanup(signal.signal, sig, signal.signal(sig, handler))
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            root = Path(folder) / ("a" * 32)
            self.assertEqual(q.run([first, sentinel], root.parent, root.name), 130)
            self.assertEqual(q.read(root / "manifest.json")["exits"], {first["id"]: 130})
            self.assertEqual(q.read(root / q.VIEW)["counts"], {"interrupted": 1, "pending": 1})

    def test_stalled_cleanup_cannot_certify_or_resume_the_plan(self):
        worker = """import os, signal, time
def cleanup(*_):
    os.kill(os.getppid(), signal.SIGTERM)
    time.sleep(5)
signal.signal(signal.SIGINT, cleanup)
os.kill(os.getppid(), signal.SIGTERM)
time.sleep(5)
"""
        first = self.cases["s3-vectors-recall"] | {"command": "python -c " + shlex.quote(worker), "env": []}
        sentinel = self.cases["s3-bucket"] | {"command": "python -c pass", "env": []}
        previous = signal.signal(signal.SIGTERM, q.interrupt)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        with tempfile.TemporaryDirectory() as folder, patch.object(q, "CLEANUP_GRACE_SECONDS", 0.5), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            root = Path(folder) / ("a" * 32)
            self.assertEqual(q.run([first, sentinel], root.parent, root.name), 130)
            manifest = q.read(root / "manifest.json")
            self.assertEqual(manifest["status"], "interrupted")
            self.assertEqual(manifest["exits"], {first["id"]: -signal.SIGKILL})
            self.assertEqual(manifest["manual_cleanup"]["case"], first["id"])
            self.assertIn("Manual cleanup", manifest["manual_cleanup"]["reason"])
            self.assertIn("Manual cleanup", errors.getvalue())
            self.assertEqual(q.read(root / q.VIEW)["counts"], {"interrupted": 1, "pending": 1})
            with self.assertRaises(ValueError):
                q.inspect(root, self.cases)

    def test_final_checkpoint_error_cannot_resume_an_interrupted_plan(self):
        save = q.save
        for name in ("manifest.json", q.VIEW):
            def full(path, data):
                if path.name == name and (data.get("status") == "interrupted" or "interrupted" in data.get("counts", {})):
                    raise OSError(28, "no space")
                save(path, data)

            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder, patch.object(q, "save", full), \
                    patch.object(q, "launch", return_value=143) as launch, redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(q.run([self.cases["s3-vectors-recall"], self.cases["s3-bucket"]], Path(folder)), 130)
                launch.assert_called_once()
                self.assertIn("Cannot save interrupted plan", errors.getvalue())

    def test_native_report_interruption_takes_precedence_over_ordinary_worker_failure(self):
        for worker, report, expected in ((1, 143, 143), (130, 143, 130), (1, 0, 1)):
            with self.subTest(worker=worker, report=report), tempfile.TemporaryDirectory() as folder, \
                    patch.object(q.subprocess, "run", return_value=subprocess.CompletedProcess([], report)):
                case = self.cases["native-smoke"] | {"command": f'''python -c "print('Run: example');exit({worker})"''',
                                                      "env": []}
                self.assertEqual(q.launch(case, Path(folder), lambda: None), expected)

    def test_worker_signal_stops_the_plan_even_without_a_complete_result(self):
        first = self.cases["s3-vectors-recall"]
        for code in (143, 130, -15, -2):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()), \
                    patch.object(q, "launch", return_value=code) as launch:
                root = Path(folder) / ("a" * 32)
                self.assertEqual(q.run([first, self.cases["s3-bucket"]], root.parent, root.name), 130)
                launch.assert_called_once()
                manifest = q.read(root / "manifest.json")
                self.assertEqual(manifest["status"], "interrupted")
                self.assertEqual(manifest["exits"], {first["id"]: code})
                self.assertEqual(q.read(root / q.VIEW)["counts"], {"interrupted": 1, "pending": 1})

    def test_directory_tracks_worker_case_lists_and_profiles(self):
        release = q.selected(self.cases, profile="release")
        ids = {r["id"] for r in release}
        self.assertEqual({s["id"] for s in release if s["domain"] == "s3"},
                         {"s3-" + k for k in S3 if k not in S3_EXPLICIT})
        self.assertTrue({"vectors-" + k for k in VECTORS} <= ids)
        self.assertTrue({"tables-race", "distributed-outage", "distributed-control", "mixed", "data-smoke"} <= ids)
        self.assertEqual(len(q.selected(self.cases, "oidc")), 13)
        for c in self.cases.values():
            self.assertIn(c["profile"], q.PROFILES)
            self.assertTrue(c["goal"] and c["resources"] and c["cleanup"])
            for token in shlex.split(c["command"]):
                if token.startswith("$"):
                    self.assertIn(token[1:], [*c["env"], "WORK_DIR"])

    def test_private_migration_only_needs_an_explicit_binary(self):
        case = self.cases["s3-migration-pages"]
        self.assertNotIn(case, q.selected(self.cases, "s3"))
        self.assertEqual(case["runner"], "stdout")
        self.assertEqual(q.selected(self.cases, case=case["id"]), [case])
        with patch.dict(os.environ, {"RUSTFS_BINARY": sys.executable}, clear=True):
            self.assertEqual(q.prerequisites(case), [])
            self.assertEqual(q.command(case, Path("run")),
                             [sys.executable, "-m", "protocol.s3.migration", "--binary", sys.executable])
        self.assertFalse(q.complete(case, dict(case=case["id"], status="passed"), [request()]))

    def test_browser_and_external_clients_have_isolated_workers(self):
        for key, module, nodes in (("s3-browser-cors", "browser", 1), ("s3-interoperability", "interoperability", 4)):
            case = self.cases[key]
            self.assertNotIn(case, q.selected(self.cases, "s3"))
            self.assertEqual(case["nodes"], nodes)
            self.assertEqual(q.command(case, Path("run")),
                             [sys.executable, "-m", "protocol.s3." + module, "--output", "run"])
            self.assertFalse(q.complete(case, dict(case=key, status="passed", run_id="bad", endpoints=NODES[:nodes]),
                                        [request()], root=Path("bad")))

    def test_four_node_cases_keep_operator_warehouse_explicit_and_isolated(self):
        release = q.selected(self.cases, profile="release")
        operator = self.cases["tables-operators"]
        self.assertNotIn(operator, q.selected(self.cases, "tables"))
        self.assertEqual(q.selected(self.cases, case="tables-operators"), [operator])
        self.assertNotIn(operator, release)
        env = {"AWS_ACCESS_KEY_ID": "sample", "AWS_SECRET_ACCESS_KEY": "sample",
               "S3CHAOS_TABLE_WAREHOUSE": "shared", **{f"NODE_{i}": node for i, node in enumerate(NODES, 1)}}
        with patch.dict(os.environ, env, clear=True), patch.object(q.metadata, "version", return_value="1"):
            self.assertEqual(q.prerequisites(operator), ["S3CHAOS_OPERATOR_WAREHOUSE"])
            os.environ["S3CHAOS_OPERATOR_WAREHOUSE"] = "exclusive"
            for key in ("s3-extensions", "s3-version-lifecycle", "s3-multipart-isolation", "s3-bucket-reuse",
                        "vectors-lifecycle", "tables-operators"):
                case = self.cases[key]
                self.assertEqual(q.prerequisites(case), [])
                args = q.command(case, Path("run"))
                self.assertEqual([args[i+1] for i, arg in enumerate(args) if arg == "--endpoint"], NODES)
                if case == operator:
                    self.assertEqual(args[args.index("--warehouse")+1], "exclusive")
                    self.assertIn("--directory", args)
                else:
                    self.assertIn(case, release)

    def test_bound_engine_and_live_heartbeat_require_explicit_selection(self):
        env = {"AWS_ACCESS_KEY_ID": "sample", "AWS_SECRET_ACCESS_KEY": "sample",
               **{f"NODE_{i}": node for i, node in enumerate(NODES, 1)}}
        with patch.dict(os.environ, env, clear=True), patch.object(q.metadata, "version", return_value="1"):
            for key in ("s3-kv-cache", "tables-heartbeat"):
                case = self.cases[key]
                self.assertEqual(q.selected(self.cases, case=key), [case])
                self.assertNotIn(case, q.selected(self.cases, case["domain"]))
                self.assertNotIn(case, q.selected(self.cases, profile="extended"))
                self.assertNotIn(case, q.selected(self.cases, profile="release"))
                if key == "tables-heartbeat":
                    self.assertEqual(q.prerequisites(case), ["S3CHAOS_TABLE_WAREHOUSE"])
                    os.environ["S3CHAOS_TABLE_WAREHOUSE"] = "dedicated"
                self.assertEqual(q.prerequisites(case), [])
                args = q.command(case, Path("run"))
                self.assertEqual([args[i+1] for i, arg in enumerate(args) if arg == "--endpoint"], NODES)
                if key == "tables-heartbeat":
                    self.assertIn("heartbeat", args)
                    self.assertEqual(args[args.index("--warehouse")+1], "dedicated")
                else:
                    self.assertEqual(args[args.index("--case")+1], "kv-cache")

    def test_specialized_cases_require_direct_selection_and_distinct_resources(self):
        env = {"AWS_ACCESS_KEY_ID": "sample", "AWS_SECRET_ACCESS_KEY": "sample",
               "S3CHAOS_TABLE_WAREHOUSE": "one", "S3CHAOS_OPERATOR_WAREHOUSE": "two",
               "S3CHAOS_CAPACITY_ROOT": "/run/s3chaos-scratch",
               "S3CHAOS_TIER_CONTROL": sys.executable, "S3CHAOS_RESTORE_CONTROL": sys.executable,
               "S3CHAOS_TABLE_WORKER_CONTROL": sys.executable,
               "S3CHAOS_REPLICA_ENDPOINT": "https://destination:9000", "S3CHAOS_ARCHIVE_TIER": "COLD", "S3CHAOS_ARCHIVE_BUCKET": "tier-target",
               "S3CHAOS_REPLICA_ACCESS_KEY_ID": "target", "S3CHAOS_REPLICA_SECRET_ACCESS_KEY": "test",
               "S3CHAOS_REPLICA_CONTROL": sys.executable, "RUSTFS_BINARY": sys.executable, "OLD_RUSTFS_BINARY": sys.executable,
               **{f"NODE_{i}": node for i, node in enumerate(NODES, 1)}}
        keys = ({"s3-" + key for key in S3_EXPLICIT}
                | {"tables-" + key for key in q.TABLE_WORKERS}
                | {"vectors-" + key for key in q.VECTOR_WORKERS if key != "lifecycle"})
        with patch.dict(os.environ, env, clear=True), patch.object(q.metadata, "version", return_value="1"), \
                patch("protocol.s3.capacity.scratch"):
            for key in sorted(keys):
                case = self.cases[key]
                nodes = ["https://node1:9000", *NODES[1:]] if "S3CHAOS_REPLICA_ENDPOINT" in case["env"] else NODES
                os.environ["NODE_1"] = nodes[0]
                with self.subTest(key=key):
                    self.assertEqual(q.selected(self.cases, case=key), [case])
                    self.assertNotIn(case, q.selected(self.cases, case["domain"]))
                    for profile in q.PROFILES:
                        self.assertNotIn(case, q.selected(self.cases, profile=profile))
                    self.assertEqual(q.prerequisites(case), [])
                    args = q.command(case, Path("run"))
                    self.assertEqual([args[i+1] for i, arg in enumerate(args) if arg == "--endpoint"],
                                     nodes if "nodes" in case else [])
                    self.assertFalse(q.complete(case, {"case": key, "status": "passed"}, []))
            os.environ.update(S3CHAOS_OPERATOR_WAREHOUSE="one", S3CHAOS_REPLICA_ENDPOINT=NODES[2],
                              S3CHAOS_ARCHIVE_TIER="STANDARD", S3CHAOS_TIER_CONTROL="relative")
            for key in ("tables-directory", "tables-scope", "tables-discovery"):
                self.assertIn("S3CHAOS_OPERATOR_WAREHOUSE", q.prerequisites(self.cases[key]))
            self.assertTrue(q.prerequisites(self.cases["s3-replication-cycle"]))
            self.assertCountEqual(q.prerequisites(self.cases["s3-archive-cycle"]),
                                  ["S3CHAOS_ARCHIVE_TIER", "S3CHAOS_TIER_CONTROL"])

    def test_table_workers_match_cli_cases(self):
        from protocol.tables import qualification as tables

        available = set(tables.PRIVATE_CASES) | set(tables.PAIRED_CASES) | set(tables.TABLE_CASES) | {"activation"}
        self.assertEqual(available, set(q.TABLE_WORKERS))
        for case in available:
            self.assertIn(f" {case} ", self.cases["tables-" + case]["command"])

    def test_compaction_modes_require_the_selected_report(self):
        from protocol.vectors import compaction
        for selected in compaction.CASES:
            for observed in compaction.CASES:
                data = dict(case=observed, status="passed")
                with self.subTest(selected=selected, observed=observed), patch.object(
                        compaction, "complete", return_value=True) as validate:
                    self.assertEqual(q.complete(self.cases[selected], data, [{}]), selected == observed)
                    self.assertEqual(validate.called, selected == observed)

    def test_table_snapshots_and_http_statuses_are_not_failed_checks(self):
        for field, record in (("checks", {"status": 200}), ("checks", {"task": "queued"}), ("trials", {"pid": 1})):
            self.assertNotIn("failed", q.observations({field: [record]}, []))
        verdicts = [{"status": "passed"}, {"status": "failed"}, {}]
        self.assertEqual(q.observations({"checks": verdicts}, [])["failed"], [2, 3])

    def test_operator_view_links_rest_receipts_to_nodes_without_showing_addresses(self):
        requests = [dict(node=f"node{i}:9000", method="HEAD", status=204) for i in (4, 1, 3, 2)]
        aliases = [NODES[0], "https://node1:9000", *NODES[2:]]
        env = {f"NODE_{i}": origin for i, origin in enumerate(aliases, 1)}
        for worker in ("operators", "heartbeat"):
            view = q.observations(dict(case=worker, endpoints=NODES), requests)
            self.assertEqual([r["node"] for r in view["recent"]], [4, 1, 3, 2])
            self.assertNotIn(":9000", json.dumps(view))
            with patch.dict(os.environ, env, clear=True), patch.object(q.metadata, "version", return_value="1"):
                self.assertIn("NODE_2", q.prerequisites(self.cases["tables-" + worker]))
            view = q.observations(dict(case=worker, endpoints=aliases), requests)
            self.assertIsNone(view["recent"][1]["node"])

    def test_four_node_inspection_rejects_empty_checks_with_successful_http(self):
        with tempfile.TemporaryDirectory() as folder:
            for worker, key in (("operators", "tables-operators"), ("heartbeat", "tables-heartbeat"),
                                ("vectors-lifecycle", "vectors-lifecycle")):
                path = Path(folder) / "result.json"
                path.write_text(json.dumps(dict(case=worker, status="passed", cleanup="passed", phase="finished",
                                                endpoints=NODES, requests=[request()], checks={})))
                row, = q.inspect(path, self.cases)["cases"]
                self.assertEqual(row["id"], key)
                self.assertEqual(row["status"], "incomplete")

    def test_quorum_requires_explicit_selection_and_worker_verification(self):
        case = self.cases["deployment-quorum"]
        for selector in (dict(domain="fault"), dict(profile="fault"), dict(profile="release")):
            self.assertNotIn(case, q.selected(self.cases, **selector))
        self.assertEqual([case], q.selected(self.cases, case=case["id"]))
        env = {f"NODE_{i}": f"https://node{i}" for i in range(1, 5)}
        self.assertIn("S3CHAOS_FAULT_CONTROL", case["env"])
        with patch.dict(os.environ, env):
            args = q.command(case, Path("target"))
            self.assertEqual(args[1:3], ["-m", "fault.deployment_quorum"])
            self.assertEqual(args[4:-2:2], list(env.values()))
            self.assertEqual(args[-2:], ["--output", "target"])
        summary = dict(case=case["id"], status="passed", run_id="quorum")
        summary.update(endpoints=list(env.values()), failures=["recovery"], cleanup="passed")
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "quorum").mkdir()
            q.save(directory / "quorum/summary.json", summary)
            with patch("fault.deployment_quorum.verify") as verify:
                self.assertEqual(q.inspect_case(case, directory, 0)["status"], "passed")
                verify.assert_called_once_with(summary)
            self.assertEqual(q.inspect_case(case, directory, 0)["status"], "incomplete")

    def test_populated_bucket_is_a_separate_explicit_selection(self):
        case = self.cases["tables-catalog"]
        self.assertIn("S3CHAOS_TABLE_WAREHOUSE", case["env"])
        self.assertNotIn("--fresh-bucket", case["command"])
        manual = self.cases["tables-fresh-bucket"]
        self.assertNotIn(manual, q.selected(self.cases, "tables"))
        self.assertIn(manual, q.selected(self.cases, "tables", listing=True))
        self.assertEqual([manual], q.selected(self.cases, case=manual["id"]))
        self.assertNotIn(manual, q.selected(self.cases, profile="release"))

    def test_doctor_rejects_duplicates_and_secrets_in_origins_without_echoing_values(self):
        env = {"AWS_ACCESS_KEY_ID": "sample", "AWS_SECRET_ACCESS_KEY": "PRIVATE-DATA",
               "NODE_1": "https://a", "NODE_2": "https://A:443", "NODE_3": "https://c", "NODE_4": "https://d"}
        case = self.cases["s3-conditional"]
        with patch.dict(os.environ, env, clear=True), patch.object(q.metadata, "version", return_value="1"):
            self.assertIn("NODE_2", q.prerequisites(case))
            os.environ["NODE_2"] = "https://user:PRIVATE-DATA@b"
            dest = io.StringIO()
            with redirect_stdout(dest):
                self.assertEqual(q.main(["doctor", "--case", case["id"]]), 1)
            self.assertNotIn("PRIVATE-DATA", dest.getvalue())
            os.environ["NODE_2"] = "https://b"
            self.assertFalse(q.prerequisites(case))
            cmd = q.command(case, Path("dir"))
            self.assertEqual(cmd[0], sys.executable)
            self.assertEqual(cmd[-10:], ["--endpoint", "https://a", "--endpoint", "https://b", "--endpoint",
                                        "https://c", "--endpoint", "https://d", "--output", "dir"])

    def test_plan_never_launches_a_worker(self):
        with patch.object(q, "launch") as child, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(q.main(["plan", "--domain", "s3", "--profile", "release"]), 0)
            data = json.loads(out.getvalue())
            self.assertEqual(data["estimated_minutes"], sum(c["minutes"] for c in data["cases"]))
            child.assert_not_called()

    def test_separate_tls_and_wildcard_origins_only_apply_to_the_selected_case(self):
        tls, virtual = self.cases["s3-sse-c"], self.cases["s3-virtual"]
        with patch.dict(os.environ, dict(S3CHAOS_ENDPOINT=NODES[0], S3CHAOS_VIRTUAL_ENDPOINT="http://s3.test",
                                         S3CHAOS_SSE_C_ENDPOINT="https://tls.test")):
            self.assertNotIn("S3CHAOS_SSE_C_ENDPOINT", q.prerequisites(tls))
            self.assertIn("https://tls.test", q.command(tls, Path(".")))
            self.assertIn("http://s3.test", q.command(virtual, Path(".")))
            self.assertNotIn("--endpoint", q.command(self.cases["s3-objects"], Path(".")))
            del os.environ["S3CHAOS_ENDPOINT"]
            for case in (tls, virtual):
                self.assertNotIn("S3CHAOS_ENDPOINT", q.prerequisites(case))
            os.environ["S3CHAOS_SSE_C_ENDPOINT"] = "http://tls.test"
            self.assertIn("S3CHAOS_SSE_C_ENDPOINT", q.prerequisites(tls))
            os.environ["S3CHAOS_VIRTUAL_ENDPOINT"] = "https://user@s3.test"
            self.assertIn("S3CHAOS_VIRTUAL_ENDPOINT", q.prerequisites(virtual))
            del os.environ["S3CHAOS_SSE_C_ENDPOINT"]
            self.assertIn("S3CHAOS_ENDPOINT", q.prerequisites(tls))

    def test_run_and_replay_require_matching_immutable_evidence(self):
        case = self.cases["s3-presign"]
        run_id = "1" * 32

        def worker(case, directory, progress):
            root = directory / "worker"
            root.mkdir()
            from protocol.s3.test_evidence import recording
            report = sdk_result() | {"endpoints": NODES[:1]}
            report["checks"][0]["request_end"] = 3
            report["checks"][1].update(request_start=3, request_end=5)
            signed = request() | {"endpoint": NODES[0], "operation": "presigned"}
            read = signed | {"method": "GET", "operation": "get_object", "host": "node1:9000"}
            calls = [signed, signed | {"method": "GET"}, read, signed | {"method": "POST"}, read]
            report, history = recording(report, calls)
            q.save(root / "summary.json", report)
            (root / "requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in history))
            progress()
            return 0

        with tempfile.TemporaryDirectory() as folder, patch.object(q, "launch", worker), redirect_stdout(io.StringIO()):
            parent = Path(folder)
            self.assertEqual(q.run([case], parent, run_id), 0)
            root = parent / run_id
            data = q.inspect(root, self.cases, ["s3-presign"])
            self.assertEqual(data["counts"], {"passed": 1})
            with redirect_stderr(io.StringIO()):
                self.assertEqual(q.main(["inspect", "--case", case["id"], str(root)]), 0)
                self.assertEqual(q.main(["inspect", "--case", "deployment-quorum", str(root)]), 1)
                self.assertEqual(q.main(["inspect", "--domain", "s3", "--profile", "release", str(root)]), 1)
            manifest = q.read(root / "manifest.json")
            for change in ({"run_id": "b" * 32}, {"exits": manifest["exits"] | {"unplanned": 0}},
                           {"sha256": {}}, {"plan": [case["id"], case["id"]]}):
                q.save(root / "manifest.json", manifest | change)
                with self.assertRaises(ValueError):
                    q.inspect(root, self.cases)
            q.save(root / "manifest.json", manifest)
            self.assertNotIn("PRIVATE-DATA", (root / q.VIEW).read_text())
            with self.assertRaises(ValueError):
                q.inspect(root, self.cases, ["s3-presign", "vectors-race"])
            with self.assertRaises(FileExistsError):
                q.run([case], parent, run_id)
            with self.assertRaises(ValueError):
                q.run([case], parent, "../escape")
            log = root / case["id"] / "worker/requests.jsonl"
            log.write_text(json.dumps(request() | {"request_id": "changed"}))
            self.assertEqual(q.inspect(root, self.cases)["counts"], {"incomplete": 1})
            log.unlink()
            self.assertEqual(q.inspect(root, self.cases)["counts"], {"incomplete": 1})
            with redirect_stderr(io.StringIO()):
                self.assertEqual(q.main(["inspect", str(root / q.VIEW)]), 1)

    def test_success_requires_status_requests_cleanup_and_worker_exit(self):
        case = self.cases["s3-presign"]
        with tempfile.TemporaryDirectory() as root:
            result = Path(root) / "summary.json"
            log = result.with_name("requests.jsonl")
            log.write_text(json.dumps(request()))
            for patch_data in ({"checks": []}, {"cleanup": "failed"}, {"requests": 2}, {"status": "skipped"},
                               {"case": "s3-objects"}, {"checks": [{"status": "passed"}]}):
                q.save(result, sdk_result() | patch_data)
                self.assertNotEqual(q.review(case, result, 0)["status"], "passed")
            q.save(result, sdk_result())
            self.assertEqual(q.review(case, result, 1)["status"], "failed")
            log.write_text(json.dumps(request() | {"outcome": "unknown"}))
            self.assertEqual(q.review(case, result, 0)["status"], "incomplete")

    def test_all_external_clients_must_produce_successful_readbacks(self):
        case = self.cases["s3-clients"]
        from protocol.s3.fixture import checksum
        data = sdk_result() | {"case": case["id"], "endpoints": NODES, "bucket": "trial", "checks": []}
        history = []
        for op, method, status in [('head_bucket', 'HEAD', 404), ('create_bucket', 'PUT', 200),
                                   ('put_bucket_tagging', 'PUT', 200)]:
            uid = str(len(history))
            history.append(request() | dict(operation=op, method=method, http_status=status, expected_status=[status],
                                             endpoint=NODES[0], host=NODES[0].split("://")[1], path="/trial",
                                             params=dict(Bucket="trial"), request_id=uid, operation_id=uid,
                                             code="404" if status == 404 else None,
                                             outcome="rejected" if status == 404 else "acknowledged"))
        for name in reversed(CLIENTS):
            payload = f"trial/{name}/payload".encode()
            key = f"interoperability/{name}"
            start = len(history)
            for node in NODES:
                uid = str(len(history))
                history.append(request() | dict(method="GET", operation="get_object", request_id=uid, operation_id=uid,
                                                 endpoint=node, host=node.split("://")[1], path="/trial/" + key,
                                                 params=dict(Bucket="trial", Key=key),
                                                 response=dict(ContentLength=len(payload), ETag="tag")))
            data["checks"].append(dict(name="clients/" + name, client=name, exit_code=0, status="passed",
                                       request_start=start, request_end=len(history), sha256=checksum(payload)))
        operations = [('get_bucket_tagging', 'GET', 200), ('list_multipart_uploads', 'GET', 200),
                      ('list_object_versions', 'GET', 200), ('delete_objects', 'POST', 200),
                      ('list_object_versions', 'GET', 200), ('delete_bucket', 'DELETE', 204),
                      ('head_bucket', 'HEAD', 404)]
        for op, method, status in operations:
            history.append(request() | dict(operation=op, method=method, http_status=status, expected_status=[status],
                                             endpoint=NODES[0], host=NODES[0].split("://")[1],
                                             params=dict(Bucket="trial"), path="/trial", request_id=str(len(history)),
                                             operation_id=str(len(history)), code="404" if status == 404 else None,
                                             outcome="rejected" if status == 404 else "acknowledged"))
        history[-4]["params"]["Delete"] = dict(Objects=[dict(Key=f"interoperability/{name}") for name in CLIENTS])
        for n in (1, 2, 7):
            self.assertFalse(q.complete(case, data | dict(requests=len(history)-n), history[:-n]))
        data.update(requests=len(history))
        self.assertTrue(q.complete(case, data, history))
        for edit in [dict(endpoint=NODES[1]), dict(request_id="1"), dict(operation="head_object"),
                     dict(path="/trial/other"), dict(response=dict(ContentLength=1, ETag="tag")),
                     dict(params=dict(Bucket="trial", Key="wrong"))]:
            with self.subTest(edit=edit), patch.dict(history[3], edit):
                self.assertFalse(q.complete(case, data, history))
        for edit in [dict(sha256="wrong"), dict(request_end=1)]:
            with patch.dict(data["checks"][0], edit):
                self.assertFalse(q.complete(case, data, history))
        data["checks"][0]["exit_code"] = 1
        self.assertFalse(q.complete(case, data, history))
        data["checks"].pop(0)
        self.assertFalse(q.complete(case, data, history))
        with patch.dict(os.environ, S3CHAOS_CLIENTS="rclone,go"):
            self.assertIn("S3CHAOS_CLIENTS", q.prerequisites(case))

    def test_mixed_counts_each_operation_once_and_checks_each_service(self):
        rows = {key: dict(operations=1, failed=0, p99_ms=3.5) for key in ("s3", "iceberg", "vectors", "all")}
        rows["all"]["operations"] = 3
        data = dict(case="mixed", seeds=[1, 2, 3], endpoints=list(range(4)), duration=120,
                    trials=[dict(seed=i, status="passed", statistics=rows) for i in range(1, 4)])
        self.assertTrue(q.mixed_complete(data, True))
        self.assertEqual(q.observations(data, [])["operations"], 9)
        rows["s3"]["failed"] = 1
        self.assertFalse(q.mixed_complete(data, True))
        rows["s3"]["failed"] = 0
        rows.pop("vectors")
        self.assertFalse(q.mixed_complete(data, True))

    def test_mixed_rejects_placeholder_pairs_and_empty_verifications(self):
        services = ("s3", "iceberg", "vectors")
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            folder = root / "17" / "epoch-0"
            folder.mkdir(parents=True)
            epoch = dict(run_id="run", failures=[], cleanup=dict.fromkeys(services, "passed"),
                         verified=[dict(service=k, endpoint="a", status="passed") for k in services])
            q.save(folder / "readback.json", epoch)
            trial = dict(seed=17, status="passed", statistics={k: dict(operations=1) for k in services})
            q.save(folder.parent / "summary.json", dict(trial, elapsed_seconds=10, samples=[{}], epochs=[epoch]))
            data = dict(endpoints=["a"], duration=10, trials=[trial])
            records = [json.dumps(dict(run_id="run", service=k, id=k, outcome=outcome))
                       for k in services for outcome in ("unknown", "acknowledged")]
            journal = folder / "operations.jsonl"
            journal.write_text("\n".join(records))
            self.assertFalse(q.mixed_readback(root, data))
            journal.write_text("\n".join(records[:-1]))
            self.assertFalse(q.mixed_readback(root, data))
            journal.write_text("\n".join(records))
            epoch["cleanup"]["s3"] = "failed"
            q.save(folder / "readback.json", epoch)
            self.assertFalse(q.mixed_readback(root, data))

    def test_outage_rejects_topology_changes_conflicting_errors_and_reordered_readback(self):
        from fault.distributed_recovery import verify_report
        report, journal = distributed_report()
        report["mode"] = "outage"
        report["window"]["expected"] = "refused"
        during = report["during"] = deepcopy(report["baseline"])
        target = NODES[-1][7:]
        del during["drives"][target]
        for state in ("offline", "absent"):
            during["members"][target] = state
            self.assertTrue(verify_report(report, journal))
        for change in ("extra-node", "unknown", "drive", "early-verify", "cleanup_error", "evidence_errors"):
            altered = deepcopy(report)
            if change == "extra-node":
                altered["during"]["members"]["extra"] = "offline"
            elif change == "unknown":
                altered["during"]["members"][target] = "unknown"
            elif change == "drive":
                for view in ("baseline", "during", "restored"):
                    for member in altered[view]["drives"]:
                        altered[view]["drives"][member] = ["duplicate"]
            elif change == "early-verify":
                altered["steps"][4]["started_at"] = altered["steps"][0]["started_at"]
            else:
                altered[change] = "unexpected failure"
            with self.subTest(change=change):
                self.assertFalse(verify_report(altered, journal))

    def test_control_requires_a_matching_journal_and_complete_readback(self):
        data, journal = distributed_report()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.json"
            fixtures = path.with_name("fixtures.json")
            q.save(path, data)
            self.assertEqual(q.inspect(path, self.cases)["counts"], {"incomplete": 1})
            q.save(fixtures, journal)
            self.assertEqual(q.inspect(path, self.cases)["counts"], {"passed": 1})
            for change in ("duplicate", "missing-service", "missing-receipts", "unknown-write", "window", "status", "cleanup", "digest", "outside", "naive"):
                summary, state = deepcopy(data), deepcopy(journal)
                if change == "duplicate":
                    for step in summary["steps"]:
                        for row in step["result"].get("nodes", []):
                            row["node"] = 1
                elif change == "outside":
                    state["operations"][4]["finished"] = data["steps"][0]["started_at"]
                elif change == "naive":
                    state["operations"][0]["started"] = "2026-05-01T00:00:00"
                elif change == "window":
                    summary["window"]["started_at"] = summary["window"]["finished_at"]
                elif change == "status":
                    state["operations"][0]["status"] = 503
                elif change == "cleanup":
                    state["resources"] = {}
                elif change == "digest":
                    state["operations"][0]["expected_sha256"] = "x"
                elif change == "missing-service":
                    del summary["steps"][3]["result"]["nodes"][2]["vectors"]
                elif change == "missing-receipts":
                    del summary["steps"][2]["result"]["writes"]
                else:
                    state["operations"][-1]["outcome"] = "unknown"
                q.save(path, summary)
                q.save(fixtures, state)
                with self.subTest(change=change):
                    self.assertEqual(q.inspect(path, self.cases)["counts"], {"incomplete": 1})

    def test_member_recovery_requires_explicit_selection_and_matching_worker(self):
        from fault.member_recovery import FAULTS
        for fault in FAULTS:
            for healthy in (True, False):
                key = "member-" + fault + ("-control" if healthy else "")
                case = self.cases[key]
                self.assertNotIn(case, q.selected(self.cases, domain="fault"))
                self.assertNotIn(case, q.selected(self.cases, profile="fault"))
                self.assertNotIn(case, q.selected(self.cases, profile="release"))
                self.assertEqual("--healthy" in case["command"], healthy)
                report = dict(case="member-recovery", status="passed", fault=fault, healthy=healthy)
                with patch("fault.member_recovery.validate_evidence", return_value=True) as validate:
                    path = Path("session/summary.json")
                    row = q.review(case, path, document=report)
                    self.assertEqual(row["status"], "passed")
                    validate.assert_called_once_with(path.parent, report)
                    self.assertFalse(q.complete(case, report, [], root=path.parent))
                    report["evidence_version"] = 2
                    self.assertTrue(q.complete(case, report, [], root=path.parent))
                    self.assertFalse(q.complete(case, dict(report, healthy=not healthy), [], root=path.parent))
                    validate.return_value = False
                    self.assertFalse(q.complete(case, report, [], root=path.parent))

    def test_process_status_alone_and_unverified_quorum_are_incomplete(self):
        from fault.local_process_recovery import MODES
        case = self.cases["process-restart-data-recovery"]
        data = dict(case=case["id"], status="passed", trials={m: dict(status="passed") for m in MODES})
        self.assertEqual(q.review(case, Path("result.json"), document=data)["status"], "incomplete")
        quorum = dict(nodes=[dict(endpoint=e) for e in NODES], services=dict(operations=[], observations=[]))
        self.assertFalse(local_quorum_complete(quorum))
        with patch("fault.service_quorum.validate", side_effect=KeyError("missing evidence")) as validate:
            with self.assertRaises(KeyError):
                local_quorum_complete(quorum)
            validate.assert_called_once_with(quorum["services"], NODES)

    def test_upgrade_requires_build_identity_service_readback_and_peer_writes(self):
        data, journal = distributed_report()
        baseline = data["baseline"]
        history = []
        checks, transitions = [], []
        journal["writes"][1]["writer_node"] = 1

        for op in journal["operations"]:
            op.update(node=1)
        versions = {}

        def stamp(second):
            return f"2026-05-01T00:00:{second:02}Z"

        def log(operation, endpoint=NODES[0], key=None, version=None, http_status=200, between=False):
            when = stamp(len(checks)*2-1)
            if operation == "put_object" or between:
                when = when.replace("Z", ".500Z")
            history.append(dict(request(), operation=operation, operation_id=str(len(history)), endpoint=endpoint,
                                run_id="trial", params=dict(Bucket="owned", Key=key),
                                response=dict(VersionId=version, ETag="t", ChecksumSHA256="digest"), sent_ns=2,
                                http_status=http_status, expected_status=[http_status], started_at=when,
                                finished_at=when, finished_ns=3))
            if operation == "put_object":
                versions.setdefault(key, []).append(version)
            return history[-1]["params"]

        def checkpoint(name, number):
            builds = [dict(endpoint=e, machine_id=f"member{i}", version="local", pid=i+(10 if i <= number else 1),
                           commit=("b" if i <= number else "a") * 40,
                           binary_sha256=("2" if i <= number else "1") * 64) for i, e in enumerate(NODES, 1)]
            check = dict(name=name, nodes=builds, status="passed", membership=baseline,
                         versions_per_node=2+number if checks else 0,
                         readback=deepcopy(data["steps"][4 if number else 1]["result"]))
            if name == "baseline":
                check["prepare"] = data["steps"][0]["result"]
            if name == "after-upgrade-1":
                check["advance"] = data["steps"][2]["result"]
            second = len(checks)*2
            check.update(started_at=stamp(second), finished_at=stamp(second+1), access=[])
            checks.append(check)
            for node in NODES:
                for key, ids in versions.items():
                    log("list_object_versions", node)["Prefix"] = key
                    for version in reversed(ids):
                        log("get_object", node, key, version)["VersionId"] = version
                    log("get_object", node, key, ids[-1])

        checkpoint("baseline", 0)
        log("head_bucket", http_status=404)
        for name in ("create_bucket", "put_bucket_tagging", "put_bucket_versioning"):
            log(name)
        for i in (0, 1):
            log("put_object", NODES[i], "baseline", f"original{i}")
        for number in range(1, 5):
            checkpoint(f"before-upgrade-{number}", number-1)
            transitions.append(dict(status="passed", node=number, direction="upgrade", writes=1, overlapping_pairs=1,
                                    command_start_ns=1, command_end_ns=4, exit_code=0))
            for i, operation in enumerate(("put_object", "get_object")):
                log(operation, NODES[(number+i) % 4], f"upgrade/{number}/000000/writes", f"version{number}", between=True)
            checkpoint(f"after-upgrade-{number}", number)
        log("delete_objects")["Delete"] = dict(Objects=[dict(Key=k, VersionId=v) for k, ids in versions.items() for v in ids])
        log("list_object_versions", between=True)
        log("delete_bucket", http_status=204, between=True)
        log("head_bucket", http_status=404, between=True)
        result = dict(case="upgrade", run_id="trial", status="passed", endpoints=NODES, transitions=transitions,
                      bucket="owned", access={},
                      old_sha256="1"*64, new_sha256="2"*64, rollback=False, checks=checks, cleanup="passed",
                      fixture_cleanup="passed", requests=len(history))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.json"
            for change in ("valid", "missing-readback", "wrong-build", "unconfirmed", "single-request",
                           "no-journal", "missing-versions", "no-cleanup"):
                doc, records = deepcopy(result), deepcopy(history)
                q.save(path.with_name("fixture.json"), dict(journal, operations=[]) if change == "no-journal" else journal)
                if change == "missing-versions":
                    records = [r for r in records if "VersionId" not in r["params"]]
                    doc["requests"] = len(records)
                if change == "no-cleanup":
                    records = records[:-4]
                    doc["requests"] = len(records)
                if change == "missing-readback":
                    doc["checks"][-1]["readback"] = dict(consistent=True)
                if change == "wrong-build":
                    doc["checks"][2]["nodes"][0]["binary_sha256"] = doc["old_sha256"]
                if change == "unconfirmed":
                    records[-5]["response"]["VersionId"] = "wrong"
                if change == "single-request":
                    records = [{}]
                    doc["requests"] = 1
                path.with_name("requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
                q.save(path, doc)
                with self.subTest(change=change):
                    self.assertEqual(q.inspect(path, self.cases)["counts"],
                                     {"passed" if change == "valid" else "incomplete": 1})

    def test_oidc_ignores_unselected_cases_but_requires_requested_evidence(self):
        case = self.cases["oidc-sessions"]
        data = lifecycle_report("sessions")
        self.assertTrue(q.complete(case, data, data["requests"]))
        self.assertFalse(q.complete(self.cases["oidc-refresh"], data, data["requests"]))
        self.assertFalse(q.complete(case, data, []))
        self.assertFalse(q.complete(case, data | dict(cleanup="failed"), data["requests"]))

    def test_failed_peer_does_not_overwrite_independent_case_evidence(self):
        data = lifecycle_report("sessions", "refresh")
        data["status"] = "failed"
        data["cases"]["refresh"]["status"] = "failed"
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "report.json"
            q.save(path, data)
            report = q.inspect(path, self.cases)
            self.assertEqual(report["counts"], {"passed": 1, "failed": 1})
            self.assertEqual(report["cases"][0]["requests"], data["cases"]["sessions"]["requests"])
            data["cases"]["refresh"]["status"] = "passed"
            q.save(path, data)
            self.assertNotIn("passed", q.inspect(path, self.cases)["counts"])

    def test_oidc_release_rejects_missing_shared_overlapping_or_reordered_ranges(self):
        data = lifecycle_report()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "report.json"
            q.save(path, data)
            self.assertEqual(q.inspect(path, self.cases, require_oidc=True)["counts"], {"passed": 9})
            for change in ("skipped", "missing", "shared", "overlap", "out-of-order", "duplicate-id"):
                altered = deepcopy(data)
                cases = altered["cases"]
                if change == "skipped":
                    cases["expiry"]["status"] = "not_run"
                elif change == "missing":
                    del cases["expiry"]
                elif change == "shared":
                    altered["requests"] = [{}]
                    for row in cases.values():
                        row.update(first_request=0, requests=1)
                elif change == "overlap":
                    cases["refresh"]["first_request"] -= 1
                elif change == "out-of-order":
                    cases["sessions"], cases["refresh"] = cases["refresh"], cases["sessions"]
                else:
                    altered["requests"][-1]["operation_id"] = altered["requests"][0]["operation_id"]
                q.save(path, altered)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    q.inspect(path, self.cases, require_oidc=True)

    def test_oidc_split_report_binds_discovery_and_sts_to_their_own_origins(self):
        case = self.cases["oidc-recovery"]
        data = lifecycle_report("recovery")
        admin = [f"https://admin{i}:9001" for i in range(1, 5)]
        data.update(admin_endpoints=admin, data_endpoints=NODES)
        data["startup_discovery"]["node"] = admin[3]
        for row in data["requests"]:
            if row["operation"] in ("providers", "discovery_authorize"):
                row["node"] = admin[NODES.index(row["node"])]
        self.assertTrue(q.complete(case, data, data["requests"]))
        for operation, wrong in [("providers", NODES[0]), ("discovery_authorize", NODES[3]),
                                 ("AssumeRoleWithWebIdentity", admin[0]), ("get_object", admin[0])]:
            row = next(r for r in data["requests"] if r["operation"] == operation)
            with self.subTest(operation=operation), patch.dict(row, node=wrong):
                self.assertFalse(q.complete(case, data, data["requests"]))
        del data["data_endpoints"]
        self.assertFalse(q.complete(case, data, data["requests"]))

    def test_oidc_catalog_uses_public_admin_endpoint_without_changing_data_nodes(self):
        case = self.cases["oidc-sessions"]
        target = {f"NODE_{i+1}": node for i, node in enumerate(NODES)}
        for admin in ("", "https://admin.example:9001"):
            with self.subTest(admin=admin), patch.dict(os.environ, **target, S3CHAOS_ADMIN_ENDPOINT=admin,
                                                      S3CHAOS_ENDPOINT="https://s3.example"):
                args = q.command(case, Path("."))
                self.assertEqual(args[args.index("--public-url")+1], admin or "https://s3.example")
                self.assertEqual([args[i+1] for i, item in enumerate(args) if item == "--endpoint"], NODES)
                del os.environ["S3CHAOS_ENDPOINT"]
                self.assertEqual("S3CHAOS_ENDPOINT" in q.prerequisites(case), not admin)

    def test_oidc_recovery_requires_real_node_four_authorization_and_timeline(self):
        case = self.cases["oidc-recovery"]
        data = lifecycle_report("recovery")
        self.assertTrue(q.complete(case, data, data["requests"]))
        probes = [r for r in data["requests"] if r["operation"] == "discovery_authorize"]
        modified = deepcopy(data)
        modified["requests"].sort(key=lambda r: "actor" in r)
        self.assertFalse(q.complete(case, modified, modified["requests"]))
        authorize = next(r for r in data["requests"] if r["operation"] == "authorize")
        for entry, changes in [(authorize, {"provider": "secondary"}),
                               (probes[-1], {"started": "2026-12-01T12:04:00Z", "finished": "2026-12-01T12:04:01Z"}),
                               (probes[0], {"status": 400}), (probes[1], {"node": NODES[0]}),
                               (probes[1], {"status": 302}), (probes[1], {"reason": "unknown_provider"}),
                               (probes[1], {"state_cookie": True}), (probes[2], {"error_code": "BadRequest"}),
                               (probes[3], {"pkce": "plain"}), (probes[3], {"callback": "direct"}),
                               (data["startup_discovery"], {"recovery_attempts": 1}),
                               (data["control"][2], {"started": data["control"][0]["started"]}),
                               (data["requests"][0], {"provider_ids": ["default"]})]:
            with self.subTest(changes=changes), patch.dict(entry, changes):
                self.assertFalse(q.complete(case, data, data["requests"]))

    def test_oidc_access_cannot_precede_login_or_use_the_wrong_bucket(self):
        for name in OIDC_ACTORS:
            data = lifecycle_report(name)
            history = data["requests"]
            history[4:] = sorted(history[4:], key=lambda r: "actor" not in r)
            with self.subTest(name=name):
                self.assertFalse(q.complete(self.cases["oidc-" + name], data, history))
        data = lifecycle_report("sessions")
        own, peer = [r for r in data["requests"] if r["operation"] == "get_object"][:2]
        for changed in ({"path": own["path"]}, {"service": "s3vectors"}, {"finished_ns": peer["started_ns"]-1},
                        {"request_id": None}, {"request_id": own["request_id"]}):
            with self.subTest(changed=changed), patch.dict(peer, changed):
                self.assertFalse(q.complete(self.cases["oidc-sessions"], data, data["requests"]))

    def test_oidc_requires_real_operations_on_each_node_and_verified_effects(self):
        for op, mutation in [("providers", {"node": NODES[1]}), ("get_object", {"node": NODES[1]}),
                             ("delete_object", {"status": 200}), ("get_object", {"method": ""}),
                             ("verify_side_effects", {"request_id": None}),
                             ("verify_side_effects", {"version_changed": True}),
                             ("verify_side_effects", {"delete_markers": 1}),
                             ("verify_side_effects", {"current_version": "extra"}),
                             ("verify_side_effects", {"version_ids": ["v0", "extra"]}),
                             ("verify_side_effects", {"verified_sha256": ""}), ("put_vectors", {"status": 200}),
                             ("POST table", {"method": "GET"}), ("get_vectors", {"node": None}),
                             ("keycloak_login", {"provider": ""})]:
            data = lifecycle_report("services")
            next(r for r in data["requests"] if r["operation"] == op).update(mutation)
            with self.subTest(op=op, mutation=mutation):
                row = q.review(self.cases["oidc-services"], Path("report.json"), document=data)
                self.assertEqual(row["status"], "incomplete")

    def test_inspect_requires_the_same_domain_and_profile_as_launch(self):
        plan = [c["id"] for c in q.selected(self.cases, "vectors", "release")]
        self.assertGreater(len(plan), 1)
        with patch.object(q, "inspect", return_value={"cases": [{"status": "passed"}]}) as checked, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(q.main(["inspect", "--domain", "vectors", "--profile", "release", "run"]), 0)
            checked.assert_called_once_with(Path("run"), self.cases, plan, require_oidc=False)

    def test_native_oidc_checks_the_saved_backend_binding(self):
        case = self.cases["oidc-console-distributed"]
        key = "RUSTFS_PROTOCOL_OIDC_BACKENDS"
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
                "TARGET": "example", "XDG_CONFIG_HOME": folder, key: "one,two"}):
            config = Path(folder) / "s3chaos/targets.json"
            config.parent.mkdir()
            self.assertIn(key, q.prerequisites(case))
            q.save(config, {"targets": {"example": {"protocol": {"oidc": {key: "SAVED_NODES"}}}}})
            for nodes, ok in (("", False), ("one, one", False), ("one,two", True)):
                os.environ["SAVED_NODES"] = nodes
                self.assertEqual(key not in q.prerequisites(case), ok)

    def test_fault_smoke_requires_the_same_plan_and_successful_attempts(self):
        planned = dict(index=1, runId="attempt", scenario="io-eio", repetition=1)
        plan = dict(suite="rustfs-fault-smoke", runId="suite", attempts=[planned])
        suite = plan | dict(status="succeeded", failures=[], attempts=[planned | {"status": "succeeded"}])
        worker = dict(runId="outer", execution="passed", exitCode=0, status="passed",
                      cleanup="cleaned", artifactValidation="passed")
        data = dict(result="passed", artifactResult="passed", kind="fault", summary=worker,
                    record=dict(id="outer", state="finished", kind="fault", result="passed", exitCode=0),
                    cleanup=dict(status="cleaned"), fault=dict(suitePlan=plan, suiteSummary=suite))
        case = self.cases["fault-smoke"]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "stdout.log").write_text("Run: outer\n")
            q.save(root / "result.json", data)
            self.assertEqual(q.inspect_case(case, root, 0)["status"], "passed")
            for target, change in [(data, {"fault": None}), (worker, {"runId": "other"}),
                                   (worker, {"execution": "failed", "exitCode": 1}), (worker, {"cleanup": "retained"}),
                                   (suite, {"suite": "other"}), (suite, {"runId": "other"}),
                                   (suite, {"status": "failed"}), (suite, {"attempts": []}),
                                   (plan, {"attempts": [planned, planned]}),
                                   (suite["attempts"][0], {"status": "failed"})]:
                with self.subTest(change=change), patch.dict(target, change):
                    q.save(root / "result.json", data)
                    self.assertEqual(q.inspect_case(case, root, 0)["status"], "incomplete")

    def test_native_reports_match_the_process_suite_and_certified_cases(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "stdout.log").write_text("Run: original\n")
            for key, suite, profile in [("native-regression", "rustfs-full-regression", "full"),
                                        ("native-smoke", "rustfs-smoke", "smoke"),
                                        ("oidc-console-login", "rustfs-oidc-keycloak", "custom")]:
                case = self.cases[key]
                row = dict(caseId=key, outcome="passed", cleanupSucceeded=True, report="case-report.json")
                data = dict(kind="protocol", result="passed", artifactResult="passed",
                            record=dict(id="original", state="finished", kind="protocol", exitCode=0, result="passed"),
                            summary=dict(suite=suite, runId="inner", profile=profile, status="passed",
                                         caseResults=[row], caseReports=[row["report"]]),
                            cleanup=dict(succeeded=True, leftovers=[]))
                cert = dict(status="PASS", metrics=dict(artifact_validation_valid=True, run_id="inner", suite=suite,
                            profile=profile, cleanup_succeeded=True, cleanup_leftovers=0, expected_divergence_cases=0,
                            not_run_cases=0), summary=dict(total_checks=1, passed=1, skipped=0, failed=0))
                q.save(root / "certification.json", cert)
                self.assertTrue(q.complete(case, data, [], root=root))
                for other in ("native-smoke", "native-regression", "oidc-console-isolation"):
                    if other != key:
                        self.assertFalse(q.complete(self.cases[other], data, [], root=root))
                for changes in ({"outcome": "capability-skipped"}, {"cleanupSucceeded": False}, {"report": "other"}):
                    altered = data | {"summary": data["summary"] | {"caseResults": [row | changes]}}
                    self.assertFalse(q.complete(case, altered, [], root=root))
                altered = data | {"record": data["record"] | {"id": "stale"}}
                self.assertFalse(q.complete(case, altered, [], root=root))
                for change in ({"run_id": "different"}, {"artifact_validation_valid": False}, {"cleanup_leftovers": 1}):
                    q.save(root / "certification.json", cert | {"metrics": cert["metrics"] | change})
                    self.assertFalse(q.complete(case, data, [], root=root))

    def test_quality_requires_the_requested_search_groups(self):
        sample = dict(passed=True, count=8, success=8, samples=[{"recall_at_k": 1.0}] * 8, overlap=True, mean_recall=1)
        groups = [dict(sample, scope=s, concurrency=n, top_k=k) for s in ("all", "half", "tenth", "stable")
                  for n in (1, 4) for k in (1, 10, 100)]
        before = dict(get_count=1024, list_count=1024, list_pages=3)
        nodes = [dict(post_mutation=sample, integrity=dict(get_count=1023, list_count=1023, list_pages=3),
                      endpoint=e, deleted_absent=1) for e in NODES]
        trial = dict(nodes=nodes, rows=1024, before=before, after_queries=before, status="passed",
                     data_status="passed", query_status="passed", queries=groups)
        data = dict(case="s3-vectors-quality", queries_per_scope=8, min_recall=.95,
                    trials=[trial | {"metric": m} for m in ("cosine", "euclidean")])
        self.assertTrue(q.quality_complete(data, True))
        for change in ("before", "integrity", "deleted_absent", "endpoint", "list_count"):
            broken = deepcopy(data)
            first = broken["trials"][0]
            node = first["nodes"][0]
            if change == "before":
                del first[change]
            elif change == "endpoint":
                node[change] = NODES[1]
            elif change == "list_count":
                node["integrity"][change] = 1024
            else:
                del node[change]
            with self.subTest(change=change):
                self.assertFalse(q.quality_complete(broken, True))
        groups[0]["samples"][0]["recall_at_k"] = 0.75
        self.assertFalse(q.quality_complete(data, True))
        groups[0]["samples"][0]["recall_at_k"] = 1.0
        groups[-1]["overlap"] = False
        self.assertFalse(q.quality_complete(data, True))
        groups[-1] = groups[-2]
        self.assertFalse(q.quality_complete(data, True))

    def test_unknown_worker_and_forged_instructions_cannot_launch_commands(self):
        with tempfile.TemporaryDirectory() as root, patch.object(q, "launch") as child:
            q.save(Path(root) / "manifest.json", {"plan": ["../unsafe"], "command": "untrusted"})
            with self.assertRaises(ValueError):
                q.inspect(Path(root), self.cases)
            child.assert_not_called()


class EngineEvidenceTests(unittest.TestCase):
    def test_engine_receipts_bind_all_four_tables_and_final_deletes(self):
        names = ["pyiceberg", "duckdb", "spark", "trino"]
        data = dict(endpoints=NODES[:1], warehouse="demo", namespace="test", history=[dict(writer=n) for n in names])
        root = "/iceberg/v1/demo/namespaces"
        tables = root + "/test/tables"
        events = tables + "/events"
        requests = []

        def call(method, path, status=200):
            uid = str(len(requests))
            requests.append(dict(node="node1:9000", operation_id=uid, request_id=uid, request_sha256="b" * 64,
                                 method=method, path=path, status=status))

        call("POST", root)
        call("GET", root + "/test")
        call("POST", tables)
        for method in ["GET", "POST", "POST", "POST", "GET", "GET", "GET", "GET"]:
            call(method, events)
        for target in [tables + "/" + name + "_created" for name in names[1:]] + [events, root + "/test"]:
            if target == events:
                call("GET", root + "/test")
                call("GET", tables)
            if target != root + "/test":
                call("GET", target)
            call("DELETE", target, 204)
            call("HEAD", target, 404)
        self.assertTrue(q.engine_exchanges(data, requests))
        for i in range(len(requests)):
            with self.subTest(i=i):
                self.assertFalse(q.engine_exchanges(data, requests[:i] + requests[i+1:]))
        for edit in [dict(status=500), dict(path="wrong"), dict(node="other"), dict(request_id="1")]:
            with patch.dict(requests[0], edit):
                self.assertFalse(q.engine_exchanges(data, requests))

    def test_each_sql_client_reads_all_writers_and_creates_a_distinct_table(self):
        names = ['pyiceberg', 'duckdb', 'spark', 'trino']
        checks = [dict(writer=name, rows=i+2) for i, name in enumerate(names)]
        data = dict(table_uuid='original', history=[dict(c, id=i+1) for i, c in enumerate(checks)],
                    engines={name: dict(version='1', created_table_uuid=name, checks=checks.copy(),
                                        initial_snapshots=[10] if name == 'trino' else []) for name in names[1:]})
        self.assertTrue(q.engines_complete(data))
        for name, key, value in [('trino', 'initial_snapshots', [10, 10]), ('spark', 'created_table_uuid', 'original'),
                                 ('duckdb', 'version', ''), ('spark', 'checks', checks[::-1])]:
            with patch.dict(data['engines'][name], {key: value}):
                self.assertFalse(q.engines_complete(data))


if __name__ == "__main__":
    unittest.main()
