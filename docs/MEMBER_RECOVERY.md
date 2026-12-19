# Recovery from one controlled member fault

Run on an approved four-node RustFS test deployment with a trusted external
controller. Node order is significant. Node 4 is the only fault target.
Use Python 3.12 with the dependencies in `protocol/requirements-data.txt`.
Provision the [cross-service test environment](MIXED.md) and use its dedicated
credentials, table warehouse and vector bucket. The account needs cluster
inventory and fixture administration. Record per-node build identities and
the machine, drive and network inventory before and after every trial.

```sh
python -m fault.member_recovery --endpoint "$NODE1" --endpoint "$NODE2" \
  --endpoint "$NODE3" --endpoint "$NODE4" --fault pause --healthy \
  --control /path/to/isolated-test-controller --seed 17 --output target/members
python -m fault.member_recovery --endpoint "$NODE1" --endpoint "$NODE2" \
  --endpoint "$NODE3" --endpoint "$NODE4" --fault pause \
  --control /path/to/isolated-test-controller --seed 17 --output target/members
python -m unittest fault.test_member_recovery
```

Use `--healthy` to collect the same workload with only inactive observations.
Repeat the pair with independent seeds for each selected fault. The helper
must provide a fresh measurement for every invocation and refuse any target
outside the approved inventory. It receives exactly two arguments, the
operation `begin`, `probe` or `end`, then the selected fault name. It exits zero
on success and prints a single JSON document. Example of an active pause
observation with illustrative values follows.

```json
{
  "fault": "pause",
  "target": 4,
  "endpoint": "http://node4:9000",
  "machine_id": "test-host-4",
  "pid": 12345,
  "active": true,
  "observed_ns": 1797699960441077000,
  "details": {"state": "T"}
}
```

Use the actual host ID and RustFS process ID. Both must remain stable throughout
the trial. Supply a normalized endpoint including its port and a Unix timestamp
in nanoseconds. Each observation must be newer than the previous one. Use
synchronized clocks. The helper must verify scope immediately before acting
and implement idempotent restoration even after an incomplete begin.

| Fault | Active details | Inactive details |
| --- | --- | --- |
| `pause` | `{"state":"T"}` from the selected process | Running or sleeping state R, S or I. Local macOS observations can also see U during I/O. |
| `disk-offline` | `{"drive_id":"uuid","path":"/data1","online":false}` with the actual UUID confirmed in node 4's baseline | Same drive and absolute test mount, `online` true |
| `partition` | `{"peers":[1,2,3],"rules":2,"packets":12}` for the isolated, bidirectional service rules | Same peers and zero rules |
| `delay` | `{"interface":"eth0","delay_ms":100,"packets":12}` from the affected traffic class | Same interface and zero delay |

For both network cases use dedicated counters for traffic matching the
selected fault. The counter must advance during the workload and remain
monotonic throughout the active window. Include only the selected test
service and peers. Preserve management and recovery access independently.
Monitor and restore the host externally if the controller itself is lost.

The runner verifies every member's deployment and drive inventory. It
prepares an S3 version, Iceberg snapshot and vector index, then reads through
all four members. On node 4 it creates separate versioned objects for the
conditional and multipart checks and uploads the first multipart part.

After the controller confirms the selected state, nodes 1 and 2 send different
`PutObject` bodies for `fault/if-match` with the same original ETag in
`If-Match`. The two requests must overlap between SDK send and response
inside the measured window. Exactly one must return HTTP 200. The other must
return HTTP 412 with `PreconditionFailed` or HTTP 409 with
`ConditionalRequestConflict`. Each of nodes 1–3 must list exactly the new
and original versions in that order, with no delete marker. Each node reads
both versions by ID and reads the current object without a version ID.
The runner checks version IDs, ETags, sizes, SHA-256 checksums and all bytes.
The same checks run under `--healthy`.

The runner writes the next S3, Iceberg and vector revision through node 2,
uploads a second part, completes on node 3 using the original multipart
object's ETag as a precondition and checks versions, checksums and all bytes
through the three peers. Periodic probes must complete during this work. An
unexpected state, missing sample, helper timeout or failed assertion fails the trial.
Default settings are `--probe-interval 1`, `--transition-timeout 60` and
`--phase-timeout 180`, in seconds. The latter bounds each cross-service
subprocess. Individual S3 operations use bounded SDK timeouts.

The runner requests restoration even when begin returned an unknown outcome.
It checks inactive state independently, waits for readiness and the original
drive membership, then repeats the history and content checks through all
four readers, including the recovered node. A failed conditional write test
leaves the trial failed. The runner retains confirmed receipts even if the
other client timed out, continues the multipart and cross-service checks and
records the versions observed after recovery in `conditional.observations`.
On failure inspect the reconciled write history and both cleanup outcomes.
Membership and application readback durations exclude independent proof of
physical shard repair. Collect that proof from the deployment's healing
records before drawing redundancy conclusions.

The first output line identifies the run directory. Preserve `summary.json`,
`fixtures.json`, `observations.jsonl`, `requests.jsonl` and `events.jsonl`.
Reports with `evidence_version` 2 include `conditional` and
`membership_restored_ns`. The evidence checker verifies the request timing,
the two mutation intents, response codes, version identities and checksum
headers for every reader. It reconstructs both upload parts from the seed,
checks the original ETag against the completion precondition, and requires
exactly the four acknowledged versions in cleanup followed by successful
bucket deletion and a 404 on the final HEAD. Scheduled runs require version
2. Historical reports without these fields remain reviewable for their
original coverage only.
The trial exits zero only on complete evidence, recovered membership,
successful data validation and successful cleanup.
