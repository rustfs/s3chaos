# Mixed S3, Iceberg and Vectors trials

Use a disposable RustFS deployment, Python 3.12 and the dependencies in
`protocol/requirements-data.txt`. Provide test credentials through
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optionally `AWS_SESSION_TOKEN`.
Set `AWS_DEFAULT_REGION` (default `us-east-1`), `S3CHAOS_TABLE_WAREHOUSE` and
`S3CHAOS_VECTOR_BUCKET`. Pre-create the table and vector buckets. Grant the
test account permission to manage its own S3 buckets, Iceberg namespaces,
tables and vector indexes. Outage trials also need cluster inventory access.

```sh
python -m fault.mixed --endpoint "$NODE1" --endpoint "$NODE2" \
  --endpoint "$NODE3" --endpoint "$NODE4" --duration 120 --trials 3 \
  --seed 17 --interval 4 --contend --output target/mixed-control
python -m unittest fault.test_mixed
```

Supply one to four direct node origins. Each trial uses fresh resources and
increments the seed. The workload duration excludes setup, readback and
cleanup. The last in-flight cycle may finish after the deadline. Use
`--duration 3600` or longer for a sustained run. In a healthy deployment the
runner rotates resources after 32 cycles, verifies every endpoint, cleans
the identified resources and continues until the supplied workload duration
is met. This bounds per-table inventory and the number of retained large
objects. Each epoch has its own seed and receipts.

Each cycle runs three workers concurrently and rotates their endpoints.

* S3 alternates 1,021 bytes and `--large-mib` MiB plus 7 bytes (default 8 MiB),
  checks write SHA256 and current bytes, and interleaves delete markers.
  Final checks compare ordered versions, markers, every payload and current
  visibility with independent receipts.
* Iceberg appends rows and scans current data. Every final reader checks the
  table UUID, complete parent graph, current rows and first, middle and latest
  historical rows. With `--contend`, two independent catalogs submit competing
  appends after the initial row. Exactly one succeeds and one receives an
  HTTP 409 commit conflict. Subsequent cycles overlap these submissions with
  compaction planning and check the observed base and candidate file count.
* Vectors upserts known coordinates and metadata, removes a temporary key,
  checks all live keys via Get and List, verifies absence and filtered cosine
  ranking. With `--contend`, an independent reader queries the stable metadata
  group while the batch is changing. Operation intervals must overlap.

A trial must exercise S3 deletion. A contended trial must also reach a cycle
with both writers and the planner. Set the duration to allow at least three
cycles on the slowest target. For independent larger-scale recall experiments
and evidence of the physical index implementation see [Vectors](VECTORS.md).
For committed maintenance and metadata history see [Tables](TABLES.md).

## Externally controlled outage

Repeat the healthy command with a distinct output directory and
`--fault-node 4` only when an external controller can stop and restore that
single member. Set `S3CHAOS_FAULT_CONTROL` to an absolute, reviewed executable
to automate transitions. It receives `stop-node-4` and `start-node-4` for that
selection. The process prints the run directory immediately. For manual
control leave this variable unset. For **each**
seed, monitor `RUN/SEED/summary.json`. Stop the indicated node only during
`awaiting-outage` and restart it on `awaiting-recovery`, including when a
workload fails. The runner observes a refused connection, verifies membership
and drive IDs, samples the outage throughout the workload, waits for a healthy
four-node inventory and reads all data through the restored node too. Each
transition check uses `--transition-timeout` (180 seconds by default).
Responsibility for restoring a stopped node remains with the controller after
any interruption.

The outage uses one epoch per trial. The effective minimum interval is the
larger of the requested value and duration divided by 32. Use the same interval,
seed range, binary, node order, object size and contention settings in the
healthy control. Compare independent trials and disclose differing operation
counts. `membership_recovery_seconds` starts when recovery is requested.
`recovery_to_readback_seconds` also includes verification time. Backend repair
completion needs separate healing evidence. These times include controller
and polling delays.

## Measurements and failure handling

The root `summary.json` records arguments, endpoints, SDK versions, individual
trials, failed-trial frequency and a two-sided 95% Wilson interval. Small
samples yield wide intervals. The statistical unit is an independent trial.
Per-seed reports contain nearest-rank empirical p50, p95 and p99, success
throughput, error rate, timeout rate and sample counts by service. These are
logical operations including client checks. An append competition, a scan or
a vector inventory may issue several requests. A conflict expected by the
competition is part of a successful logical operation. Interpret small-sample
tail estimates as descriptive only. `--max-p99-ms` applies an explicit upper
bound to each service. Omit it for measurement without a latency threshold.

Client samples include cumulative CPU time, peak resident memory and open
descriptors. Optionally repeat `--metrics-url URL` for available Prometheus
text endpoints. Use only trusted, credential-free URLs reachable during the
whole trial. The sampler retains available CPU, memory, descriptor, disk and
queue metrics by name, aggregating across labels. Compare timestamped samples
for growth and correlate persistent queues with server maintenance records.
Unsupported and uncollected metrics remain unknown. The report distinguishes
whether server sampling was requested.

Inspect `RUN/SEED/epoch-N/operations.jsonl` for intent and completion events
joined by operation ID, `fixtures.json` for the version and snapshot model,
and `readback.json` for each endpoint and cleanup status. A missing terminal
event leaves an unknown outcome. Verification and ownership-checked cleanup
are attempted even after operation failures. Retain the failed run and inspect
remaining resources before any manual action. The CLI exits zero only after
every requested trial passes.

Before competing append requests, the runner records each staged snapshot ID,
its parent, writer, row and idempotency key in `append-INDEX.json`. The terminal
operation retains every available HTTP receipt, including a 503 alongside a
successful peer. On failure, check `pending_append` in `fixtures.json` and
each Iceberg reader's `reconciliation` in `readback.json`. Every node checks
the observed head against the acknowledged writer or the exact submitted IDs,
then compares all rows, parents and every historical snapshot. A visible
unacknowledged append is reported separately. A rejected writer becoming
visible, a missing acknowledged write or different heads across nodes fails
readback. The original operation and trial still fail on any unexpected HTTP
response, including when every readback succeeds.

The vector writer records an acknowledged PutVectors response immediately
in `vectors-INDEX.json`, independently of the overlapping query. The combined
operation retains the two outcomes separately. When a query fails before
deletion, each node must still contain the new coordinates and the temporary
key. A confirmed deletion requires absence. An unknown delete is reconciled
by retrieving the temporary key and checking both GetVectors and ListVectors
against the observed state. The operation remains failed.
