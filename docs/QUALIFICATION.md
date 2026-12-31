# Qualification directory and evidence

Run these commands from the checkout with Python 3.12. The Console and the Python command use the same [case directory](../console/qualification.json). Each entry identifies the worker, expected observations, topology, resources, dependencies and cleanup. Times are planning estimates for sequential execution on a dedicated deployment. Use `plan` to review the complete selection before a run.

```bash
python3.12 -m venv target/sdk-clients
source target/sdk-clients/bin/activate
python -m pip install -r protocol/requirements-data.txt
python -m protocol.qualification list
python -m protocol.qualification list --domain tables
python -m protocol.qualification show vectors-pages
python -m protocol.qualification plan --profile release
python -m protocol.qualification doctor --case vectors-pages
python -m unittest protocol.test_qualification
```

`doctor` checks the local environment, installed packages, executable paths and direct node addresses. It lists missing or invalid variable names without printing values. Workers check service behavior with real requests. For `oidc-console-distributed`, map the backend list on the saved target with `--oidc-env RUSTFS_PROTOCOL_OIDC_BACKENDS=LAB_BACKENDS` and export `LAB_BACKENDS` with the distinct comma-separated proxy labels. For native targets, use the existing [saved target workflow](../README.md#daily-workflow), including its deployment fingerprint and capability checks.

```bash
s3chaos list cases --kind protocol
s3chaos list cases --kind fault
s3chaos list suites --kind fault
s3chaos doctor --kind protocol --target "$TARGET" --suite smoke
s3chaos doctor --kind fault --target "$TARGET" --case io-eio
s3chaos run fault --target "$TARGET" --case io-eio
s3chaos run protocol --target "$TARGET" --suite full-regression
make fault-qualify-list
```

## Selection and prerequisites

Choose a single `--case`, a `--domain`, a `--profile` or the intersection of domain and profile. Domains are `s3`, `tables`, `vectors`, `data`, `oidc` and `fault`. Profiles include `smoke`, `regression`, `extended`, `fault`, `performance` and `release`. The release selection covers distributed SDK tests including control, outage and mixed workloads. Run the native protocol, OIDC and Kubernetes release checks separately. Selecting an entire domain can create temporary users, change configuration on a dedicated identity provider or stop a node. Use only isolated test targets with permission for the selected actions.

| Scope | Required preparation |
| --- | --- |
| SDK | Export `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION` and `S3CHAOS_ENDPOINT` for one dedicated deployment. Use HTTP(S) origins with no credentials, query or path. Provide a temporary session token only for clients supporting it. |
| Distributed | Export `NODE_1`, `NODE_2`, `NODE_3`, `NODE_4` as direct origins in cluster membership order. Use a consistent node order throughout. The admin inventory must expose the same names and ports. |
| S3 | Provide wildcard DNS for virtual hosting, an enabled scanner for expiry, permission to use object lock and `S3CHAOS_KMS_KEY_ID` for KMS. Prepare aws, mc, rclone, Go, JBang and Node with the SDK dependencies in `protocol/s3/sdk`. The complete client check requires all six clients and non-session credentials for mc. |
| Data | Provision both `S3CHAOS_TABLE_WAREHOUSE` and `S3CHAOS_VECTOR_BUCKET` as dedicated buckets. The test principal needs temporary bucket, namespace, table, index, policy and tag administration. |
| SQL engines | Install DuckDB CLI and extensions, Java, PySpark with matching Iceberg and AWS dependencies and the Trino Python client. Set `S3CHAOS_TRINO_URL`. Optional overrides include `DUCKDB_BIN` and `S3CHAOS_TRINO_CATALOG`. See [Tables](TABLES.md). |
| Vectors | Enable server maintenance where required. See [Vectors](VECTORS.md) for restart coordination, quality thresholds, datasets and the limits of SDK observations. |
| Outage | Set `S3CHAOS_FAULT_CONTROL` to an absolute path to a trusted executable on the isolated runner. It must handle `stop-node-4` and `start-node-4`, return zero on completion and act only on this deployment. Confirm independent restoration access. |
| Local process faults | Set `RUSTFS_BINARY` to an absolute executable path. The supervisor creates loopback processes and temporary data directories. |
| Native suites | Set `TARGET` to an existing s3chaos target name. Native checks use its configured environment references. |
| OIDC lifecycle | Configure the two data buckets, Keycloak test realm, four backends, a Console session of 120 seconds and `S3CHAOS_ENDPOINT`. See `show oidc-sessions` for the full variable list. The launcher allocates `WORK_DIR` per case. Switch, second issuer, key rotation and recovery have separate selections. `S3CHAOS_FAULT_CONTROL` must be an absolute trusted control program for this isolated deployment. |

The standard `tables-catalog` selection uses the provisioned warehouse. `python -m protocol.qualification run --case tables-fresh-bucket` is an explicit case for a disposable deployment. RustFS can retain snapshot metadata that blocks removal of its generated bucket. Domain and profile runs omit this explicit case. Inspect any cleanup failure as described in [Tables](TABLES.md).

On an isolated four-node deployment, use the four direct origins `NODE_1`
through `NODE_4` and the test principal described in each worker guide.
The [S3](S3.md) extension check needs the deployment owner for the unbound
engine response. [Vectors](VECTORS.md) creates its own temporary vector buckets.
Each command prints a separate run directory for `inspect`.

```bash
python -m protocol.qualification run --case s3-extensions
python -m protocol.qualification run --case s3-version-lifecycle
python -m protocol.qualification run --case s3-multipart-isolation
python -m protocol.qualification run --case s3-bucket-reuse
python -m protocol.qualification run --case vectors-lifecycle
```

Use explicit selection for cases with special resource, process or fault requirements.
The directory records each case's command, dependencies, resource requirements and cleanup.
The S3, Tables and Vectors documentation lists the assertions for each operation.

| Scope | Examples of explicit selectors | Requirements |
| --- | --- | --- |
| [S3 workflows](S3.md#explicit-functional-cycles) | `s3-website-cycle`, `s3-session-cycle`, `s3-quota-cycle` | Direct endpoints and permission to manage disposable resources |
| [Destinations](S3.md#replication-archive-and-delivery-checks) | `s3-replication-cycle`, `s3-archive-cycle` | A second deployment or a provisioned storage tier |
| [Catalog operations](TABLES.md) | `tables-discovery`, `tables-scope`, `tables-directory` | Two distinct warehouses and four endpoints |
| [Maintenance](TABLES.md) | `tables-scheduler`, `tables-heartbeat-ownership` | One test warehouse, four endpoints and maintenance access |
| [Vector operations](VECTORS.md) | `vectors-concurrency`, `vectors-sessions`, `vectors-retirement` | A four-node cluster, disposable resources and access to STS for session tests |
| Private processes | `s3-restart-cycle`, `tables-restart`, `vectors-recovery` | `RUSTFS_BINARY` and temporary directories on the runner |
| [Exhausted storage](S3.md#private-process-cases) | `s3-space-cycle`, `vectors-capacity` | A dedicated small tmpfs inside a private mount namespace |

Use `doctor --case CASE` on the runner before scheduling explicit checks.
A successful report requires the expected business results and cleanup.
A capability advertised by the server, an HTTP response on its own, or a
successful negative case does not establish that the positive path worked.

For [S3](S3.md), enable the kv-cache engine on every node and use the
deployment owner. For [Tables](TABLES.md), provide a dedicated
`S3CHAOS_TABLE_WAREHOUSE` and permission to run metadata maintenance.
The heartbeat check must observe a running lease, renew it and confirm
completion. A run that misses every renewal window fails.

```bash
python -m protocol.qualification run --case s3-kv-cache
python -m protocol.qualification run --case tables-heartbeat
```

For [Tables operator checks](TABLES.md), set `S3CHAOS_OPERATOR_WAREHOUSE`
to an exclusive, empty table bucket on a disposable deployment. Configure
directory indexing and fleet confirmation on every node. Stop other writers
before selecting `python -m protocol.qualification run --case tables-operators`.
This explicit case changes the directory, removes and restores a test data
file, and replays a catalog restore. Saved backups remain with the deployment.
Domain, profile and release runs omit this case.

The disruptive quorum test requires separate authorization and an isolated four-node deployment with one erasure set. Select `python -m protocol.qualification run --case deployment-quorum` explicitly. The control program must also handle `stop-node-3` and `start-node-3`. Both nodes 3 and 4 stop during the test. Confirm independent access to restart both. Domain, profile and release runs omit this test. Inspection repeats `fault.deployment_quorum.verify` against the worker summary.

For an authorized [rolling upgrade](UPGRADE.md), set `OLD_DIGEST`, `NEW_DIGEST` and absolute paths `UPGRADE_IDENTITY` and `UPGRADE_TRANSITION`. Select `--case upgrade` explicitly. This case changes the deployed build and stays outside the release profile.

The launcher runs S3 conditional writes, multipart, versioning, listing, bucket
configuration, bucket competition and external client readback against all
four direct origins. Standalone workers also support smaller topologies as
described in [S3](S3.md).

If the deployment exposes separate TLS and wildcard DNS listeners, set
`S3CHAOS_SSE_C_ENDPOINT` and `S3CHAOS_VIRTUAL_ENDPOINT` to their trusted origins
on the same isolated deployment. Each override applies only to its named
case in the launcher. Both otherwise use `S3CHAOS_ENDPOINT`. The SSE-C origin
must use HTTPS. For private CAs, set `AWS_CA_BUNDLE` to the trusted bundle.
Standalone `protocol.s3` commands accept explicit `--endpoint` arguments.

## Running and replaying

```bash
python -m protocol.qualification run --case vectors-pages
python -m protocol.qualification run --domain tables --profile regression
python -m protocol.qualification run --domain vectors
python -m protocol.qualification run --domain oidc --profile regression
python -m protocol.qualification run --case distributed-control
python -m protocol.qualification run --case distributed-outage
python -m protocol.qualification run --profile performance
python -m fault.mixed --endpoint "$NODE_1" --endpoint "$NODE_2" \
  --endpoint "$NODE_3" --endpoint "$NODE_4" --trials 3 --duration 3600 --contend
```

The first line of `run` prints the new private directory under `target/qualification` or `--output`. The launcher records the ordered case list, process exit codes and SHA-256 digests in `manifest.json`. A case directory holds its worker logs and JSON evidence. The native worker retains its original s3chaos run and a copy of its report. Native protocol runs also execute `protocol-cert-verdict --strict-exit` on the original artifact tree and store the verdict in `certification.json`. Inspection checks the process run ID, suite, profile, individual results and cleanup against these records. Review the native run with `s3chaos report RUN_ID --json`, repeat it with `s3chaos reproduce RUN_ID` and request its recorded cleanup with `s3chaos cleanup RUN_ID`.

On cancellation the launcher sends the worker one SIGINT and allows 180 seconds for cleanup. If the worker remains active, the launcher sends SIGKILL to its process group and records the affected case under `manual_cleanup` in `manifest.json`. The run remains interrupted and cannot pass inspection. Check deployment health and restore any affected members before starting another run.

For a failed SDK case, inspect the failed step number, matching request range and worker log, correct any missing prerequisites and run `python -m protocol.qualification run --case CASE_ID` again. A new directory keeps both attempts. The workers remove owned fixtures on normal completion. After interruption, confirm ownership from the original worker state and inspect cleanup before repeating a case. Retain evidence and use [the data check instructions](../README.md#sdk-checks-for-s3-tables-iceberg-and-s3-vectors) and the worker-specific guides for incomplete cleanup. Never infer ownership from a bucket name alone.

## Rechecking results and using the Console

```bash
python -m protocol.qualification inspect "$RUN_DIR"
python -m protocol.qualification inspect "$RUN_DIR" --output local-view.json
python -m protocol.qualification inspect --domain vectors --profile release "$VECTOR_RUN_DIR"
python -m protocol.qualification inspect --case deployment-quorum "$QUORUM_RUN_DIR"
python -m protocol.qualification inspect "$SDK_SUMMARY" "$VECTOR_RESULT" --output selected-view.json
s3chaos console --root "$RUN_DIR"
```

Expand **Qualification**. Filter cases, review estimates and commands, and choose **Follow artifact root** to read `qualification-view.json` every five seconds. The launcher publishes progress at case boundaries and refreshes running summaries. Workers that emit a single final JSON document show detailed observations after completion. **Open a local qualification-view.json** reads a saved view in the browser. **Evidence & rerun** displays request status counts, recent HTTP methods and codes, failed step numbers, fault phases, membership and drive counts, consistency checks and timing or recall metrics when recorded. The command comes from the case directory. The Console remains read-only.

The view omits raw response bodies, paths, endpoint names, credential values and arbitrary error strings. Keep original artifacts private. For an SDK summary with integer request counts, retain the adjacent `requests.jsonl`. A single worker result can be inspected separately. Only a full launcher directory proves which subprocesses executed. Repeat the selectors used for `run` when inspecting a required selection. Every supplied directory must match that ordered case list exactly. Review requires the original artifacts and rejects the display view as input. File digests detect changes relative to the saved manifest. Preserve the manifest in trusted storage.

## Release SDK gate

The trusted build observer must emit the deployment ID and per-node machine identity, endpoint, version, commit, executable digest and image digest where available. Supply the candidate via `RUSTFS_TARGET_VERSION`, `RUSTFS_TARGET_COMMIT`, `RUSTFS_TARGET_BINARY_SHA256` or `RUSTFS_TARGET_IMAGE_DIGEST`. Use an absolute path for `OBSERVER`. Run the following on the authorized runner after provisioning the required services and dependencies.

```bash
set -eu
run_id=$(python -c 'import uuid; print(uuid.uuid4().hex)')
output=target/qualification
identity() {
  python -m protocol.build_identity --run-id "$run_id" --observe "$OBSERVER" --public-url "$S3CHAOS_ENDPOINT" \
    --endpoint "$NODE_1" --endpoint "$NODE_2" --endpoint "$NODE_3" --endpoint "$NODE_4" "$@"
}
python -m protocol.qualification doctor --profile release
identity --output "$output/$run_id-start.json"
rc=0
python -m protocol.qualification run --profile release --run-id "$run_id" --output "$output" || rc=$?
identity --before "$output/$run_id-start.json" --output "$output/$run_id-end.json"
python -m protocol.qualification inspect --profile release "$output/$run_id"
exit "$rc"
```

A successful release inspection requires the complete ordered release plan, a finished launcher, all worker exits equal to zero, matching case evidence and successful cleanup where reported. Missing results, skipped cases, partial client sets, inconclusive observations, changed evidence and failed verification cause a nonzero exit. Candidate identity checks and the other release jobs must also pass. For the separate OIDC job, run `python -m protocol.qualification inspect --require-oidc "$WORK_DIR/report.json"` to require all nine lifecycle checks.

## Isolated storage checks

Use a local RustFS executable with Tables and Vectors enabled for the default process suite. Six additional checks run only by explicit selection. They create private loopback servers and temporary data on the runner. They require no credentials for an existing deployment. Allow 4 minutes each for replication and prefix usage, 7 minutes for scanner restart and 6 minutes for repair, with at least 1 GiB of available scratch space.

```bash
export RUSTFS_BINARY=/absolute/path/to/rustfs
python -m protocol.qualification run --case replication-outage
python -m protocol.qualification run --case scanner-restart
python -m protocol.qualification run --case prefix-usage
python -m protocol.qualification run --case shard-repair
python -m protocol.qualification run --case shard-corruption
python -m protocol.qualification run --case metadata-corruption
```

Replication checks a prefix rule, an excluded control key, both delete markers, object versions and both histories after restarting a stopped destination. [Shard repair](LOCAL_REPAIR.md) checks two revisions and independent missing data or metadata files on four temporary drives. Success requires complete observations and removal of the temporary directory. Inspect the run directory printed by the launcher with `python -m protocol.qualification inspect <directory>`.

### Concurrent prefix usage after a client disconnect

`prefix-usage` writes a five-byte object, waits for the scanner to report it through a separate query limit, and pauses its own loopback server. It queues signed V5 requests on separate connections, disconnects one caller, then resumes the server. All eight surviving callers and a subsequent read must report the same object and byte counts. An absent prefix must have no usage. The trial repeats on the same process after a six-byte write, when the result must advance to two objects and eleven bytes. Inspection rechecks both batches. These observations cover progress and isolation. Counting internal computations requires a scanner test.

### Scanner restart under continuous writes

`scanner-restart` reproduces [RustFS #10810](https://github.com/rustfs/rustfs/issues/10810) with one temporary disk. It seeds 2,048 small objects with scanning disabled, then appends unique keys inside an existing prefix from the first sweep. A separate bucket holds a four-byte control object.

The trial compares AccountInfo against stable DataUsageInfo snapshots on either side of the request. Progress may change between reads. The worker sends `SIGKILL` to its own process only when the second read still shows a partial scan below the complete estimate. Inspection requires that second progress sample (`progress_after`) in the last pre-crash frame. Older recordings without it need a new run.

Writes resume on the same disk. The first stable sample in the new epoch must retain the pre-crash object count, byte count and original completion time on both APIs. A later estimate must cover post-restart writes. Estimates stay outside certified totals. Once writes stop, both APIs must report certified usage matching the acknowledged PUTs and paginated S3 inventory. AccountInfo must clear `initial_scan` to `false` and omit `observed_usage` if DataUsageInfo has no estimate, or match the remaining estimate if present. The count check relies on this append-only workload. An early certificate, missing progress reset or timeout fails the trial.

The test expects the proposed `accountinfo?view=snapshot` bucket field `observed_usage` with `objects`, `size` and `completed_at` in Unix milliseconds. RustFS 1.1.0 lacks this field and should fail. Run the command separately with the old and candidate binaries. Inspect both results, including the saved `pre_crash`, `restarted` and `quiet` samples. Run `python -m unittest fault.test_local_scanner` to verify that corrupting an otherwise valid history also fails inspection. These checks cover API projections and totals. Browser rendering, quota enforcement and distributed membership changes need separate tests.
