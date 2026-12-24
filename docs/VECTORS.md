# S3 Vectors qualification

Use Python 3.12 with the packages in `protocol/requirements-data.txt`. Supply the AWS SDK credentials for a dedicated RustFS deployment, `AWS_DEFAULT_REGION`, `S3CHAOS_ENDPOINT` and an existing `S3CHAOS_VECTOR_BUCKET`. Grant the test account access to its temporary indexes and their tags. The smoke case also creates a separate temporary bucket, edits its policy and removes it. Charges, capacity and node management stay with the deployment operator.

From the project root, with the SDK environment active, run the following commands. Each invocation prints one JSON result on stdout and the temporary resource names and ownership tags on stderr.

```bash
python -m protocol.vectors.smoke > smoke.json
python -m protocol.vectors.recall > recall.json
python -m protocol.vectors.qualification --case bounds --case race > bounds-race.json
python -m protocol.vectors.qualification --case text > text.json
python -m protocol.vectors.qualification --case pages \
  --endpoint "$NODE_1" --endpoint "$NODE_2" --endpoint "$NODE_3" --endpoint "$NODE_4" > pages.json
python -m protocol.vectors.lifecycle \
  --endpoint "$NODE_1" --endpoint "$NODE_2" --endpoint "$NODE_3" --endpoint "$NODE_4" > lifecycle.json
python -m unittest protocol.vectors.test_smoke protocol.vectors.test_recall protocol.vectors.test_lifecycle \
  protocol.vectors.test_qualification protocol.vectors.test_quality protocol.vectors.test_lance_evidence
```

| Selection | Operation and pass criteria | Capacity and time to allow |
| --- | --- | --- |
| smoke | Cosine and Euclidean searches, tagged indexes, policy denial, batch rejection and idempotent deletes. Verify the requested top K against more matching rows, typed metadata and all three read paths after deletion. | Two indexes in sequence, 503 rows each, several minutes. |
| recall | Check all acknowledged coordinates and metadata with batched Get and paged List, then compare filtered and unfiltered neighbors with exact distances. Both metrics and both scopes must meet the mean threshold. | 1,024 rows at 16 dimensions by default, several minutes. |
| bounds | Send an unsupported data type, invalid dimensions and batch sizes to the service and require HTTP 400 ValidationException. Exercise dimensions 1 and 4,096 and top K of 1 and 10,000. Check that rejected mutations leave data unchanged and equal distances follow UTF-8 key order before truncation. | Two small indexes, several minutes. |
| race | Start two same-key writes together. Verify overlapping calls and the same complete winning value on every endpoint, including after replay. | One row, two clients or threads, usually under a minute. |
| pages | Verify an empty prefix result and list a shared index prefix across deletion of the page anchor. Open 205-row Query and List sessions, change three rows through a peer and verify both the original and current results. Verify four disjoint List segments, distances and a changed top K rejection. | Up to three indexes. Allow several minutes. |
| lifecycle | Exercise all 22 supported operations across four nodes. Check bucket pagination, scoped policy changes, index tags, rejection of nonempty deletion, and isolation after index and bucket name reuse. | Up to two temporary buckets and two indexes at once. Allow several minutes. |
| text | Observe BUILDING around a vector query, insert, update and delete. Check ACTIVE, filtering, previous keywords, BM25 ordering and reciprocal rank fusion. Remove the field, verify preservation of metadata, rebuild it and query through each endpoint. | 8,198 rows across several backfill batches. Two 600-second build deadlines plus readback. |
| quality | Check all rows before and after measured searches, verify updates and deletes on every endpoint, and score independent exact neighbors at K of 1, 10 and 100. | Plan before running. Small trials take minutes. Large matrices can take hours. |

The qualification command runs all four cases when `--case` is omitted. A single endpoint exercises the protocol locally. Supply distinct direct node origins for cross-node testing and retain deployment topology evidence separately. One hostname per input does not establish physical isolation. Reuse the same CLI selection and random seeds to repeat a failed experiment with fresh resources.

Successful requests include HTTP methods, paths, timestamps, retry counts and request IDs. A missing response, missing ID, incorrect value or failed cleanup prevents a successful result. Read `checks`, `requests` and the per-case `resources` entries. Each case's request range starts at `request_start` and excludes `request_end`. A build that completes before the mutations can be observed or two writes that fail to overlap are inconclusive. A nonzero exit requires inspection of the saved result. Preserve evidence before investigating cleanup. For an interrupted process, use the logged resource name and its exact `s3chaos-owner` tag to verify ownership before deleting an index. The preconfigured bucket belongs to the deployment.

## Four-node vector lifecycle

Use `python -m protocol.qualification run --case vectors-lifecycle` with `NODE_1` through `NODE_4`
or run the standalone command above. The lifecycle worker uses four distinct origins and SDK credentials with access to create and delete vector buckets,
manage their policies, modes, indexes and tags, and read and write vector data. It generates its own bucket names under
a unique `s3chaos-vl-` prefix and leaves `S3CHAOS_VECTOR_BUCKET` untouched. Each creation receives a fresh
`s3chaos-owner` tag, including when the test reuses a name.

- Continue a one-bucket page on a peer after deleting the preceding bucket and inserting a new one.
  Recreating the bucket at the next page boundary must invalidate the old continuation. A fresh listing must succeed.
- Create identically named indexes with distinct contents in two buckets. Verify the inherited mode, activate a text field,
  reapply the mode to a populated index and require a conflict when deleting its bucket. Replace and remove index tags
  twice while checking that the bucket and peer index keep their own tags.
- Deny writes to one index. Attempt a batch replacement and a deletion, then compare the original rows on every node.
  Replace the policy with a read denial and verify Get, List and Query fail on that index while the peer remains readable.
  Remove the policy, update and delete rows, query a group with no remaining matches, and empty and refill the index.
- Start a 101-row query. After revoking query access, a peer must reject the continuation. Once access is restored,
  the same request must return the final ranked row. After index recreation the same token must fail validation.
- Delete a populated index and require all three data read paths to report its absence. Reuse the index name and then
  the bucket name. Check for stale rows, policies, tags and text configuration before writing new data. Each readback
  checks coordinates, metadata, key sets, ranking and Euclidean distances on all four nodes.

Inspect `checks`, `requests` and `resources` in `lifecycle.json`. The worker verifies the ordered requests, including
the node and error code for each expected rejection, and requires a successful cleanup for every resource.
It confirms the ownership tag immediately before cleanup and verifies that each deleted name returns HTTP 404.
Physical storage reclamation runs asynchronously in RustFS.

## Search quality and index evidence

```bash
python -m protocol.vectors.quality --matrix thresholds --plan
python -m protocol.vectors.quality --matrix thresholds --require-index-evidence > thresholds.json
python -m protocol.vectors.quality --matrix dimensions --metric cosine > dimensions.json
python -m protocol.vectors.quality --matrix scale --metric euclidean > scale.json
python -m protocol.vectors.quality --seed 1729 2917 --distribution uniform clustered similar duplicates \
  --queries 1000 --concurrency 1 4 --metric cosine --churn > load.json
```

Each matrix selects separate temporary indexes. Thresholds use 1,023/1,024/1,025, 9,999/10,000/10,001 and 24,999/25,000/25,001 rows at 16 dimensions. Dimensions use 1,024 rows and 2, 16, 128, 384, 768, 1,024, 1,536, 3,072 and 4,096 coordinates. Scale selects 100,000 and 1,000,000 rows at 16 dimensions. The client packs float32 values in memory. Limit a trial to 32 million coordinates and reserve additional memory for the key sets, exact distances, responses and evidence. The exhaustive reference work grows with rows, dimensions and query count.

The quality workload sends independent probes for each metric, concurrency, K and filter scope. Filters select all rows, one half and one tenth. Optional concurrent inserts, replacements and deletes use a separate metadata group. The query group retains a known reference set while the index changes. Request times must overlap. The exact search runs outside the timing window. Each scope requires zero query errors and mean recall at least `--min-recall` (default 0.95). Errors, timeouts, per-query recall, the minimum, mean and successful queries per second are recorded separately. Equal distances at the cutoff receive credit without displacing closer keys. The workload suppresses nearest-rank P50/P95/P99 for fewer than 30/200/1,000 successful samples per group. Repeated probes in a single trial do not establish independent deployment reliability. The small standalone recall workload exposes raw order statistics for debugging. Use the larger workload for tail estimates.

Set `RUSTFS_S3VECTORS_MAINTENANCE_ENABLE=on` before starting the test deployment to enable periodic ANN builds and compaction. At [RustFS e3fffceae](https://github.com/rustfs/rustfs/blob/e3fffceae60d9c1babcf5c984c0e6180be1dc930/crates/vector-lance/src/lance/dataset.rs#L930-L948), the row thresholds for the adaptive plan are 1,024 for IVF_FLAT, 10,000 for the key B-tree and 25,000 for IVF_SQ. The engine also checks eligibility and refresh conditions. [Query execution](https://github.com/rustfs/rustfs/blob/e3fffceae60d9c1babcf5c984c0e6180be1dc930/crates/vector-lance/src/lance/dataset.rs#L632-L640) can perform a full scan.

The SDK exposes logical configuration and text status. It does not expose physical index creation, query plans, compaction or the actual build duration. These fields remain unverified. `--require-index-evidence` makes the result inconclusive when the data checks succeed without the required internal evidence. Local CPU, peak RSS and block I/O refer to the client. Collect corresponding server metrics, committed index metadata, maintenance records and query traces independently before making deployment-level performance claims. The [RustFS maintenance tests](https://github.com/rustfs/rustfs/blob/e3fffceae60d9c1babcf5c984c0e6180be1dc930/crates/vector-lance/src/lance/tests.rs#L3364-L3493) exercise internal ANN paths on their own fixtures.

### Large, stable datasets

For a dedicated index with no concurrent mutations during each readback,
run the SDK quality worker with these options. Configure the same endpoint
and vector bucket as above. Use the restart driver described below when
restart evidence is required.

```bash
python -m protocol.vectors.quality --rows 1000000 --dimension 16 --metric euclidean \
  --queries 4 --seed 17 --get-workers 4 --list-page-size 1000 --list-segments 1 > quality.json
```

The default is one Get worker, one list segment and a maximum of 500
results per page. Get workers (1–8) read disjoint batches of at most
100 keys. All workers finish before listing. Each page is limited to
1,000 records and the worker reduces the cap for large dimensions.
Each list segment (1–16) uses its own continuation sequence. For example,
`--list-segments 8` runs eight consecutive scans of disjoint parts of a
stable index. Check the service's pagination lifetime and allow hours for
a million-row run. An expired token fails that run. A separate run may
use more segments. Duplicate or missing keys across segments fail the
whole readback. Segments can observe different snapshots if writers
are active. Use one segment to examine a single snapshot.
The offline Lance reader requires a single Get worker and nonoverlapping
requests. Use independent serial trials for execution plan analysis.

## Offline Lance plan observations

Use a dedicated RustFS process, one direct endpoint and one SDK client on the same host. Keep a separate server log for each experiment. For the RustFS build above, enable maintenance and set both `RUST_LOG` and `RUSTFS_OBS_LOGGER_LEVEL` to `error,lance::execution=info,lance::io_events=info` on the server before startup. Capture timestamped JSON logs for the whole run. Keep other clients off the server. Background work can still emit events.

Run a serial quality trial. `--maintenance-wait SECONDS` accepts 0 through 3,600 seconds per trial. The default of zero disables the wait. A positive value pauses once after all initial GetVectors and ListVectors checks and before the timed probes. Each trial records `maintenance_wait` with the requested duration, status and, when waiting, the wall-clock bounds and elapsed monotonic seconds. The pause performs no polling or retries and gives no build completion guarantee.

```bash
python -m protocol.vectors.quality --rows 25000 --dimension 16 --metric euclidean \
  --queries 4 --seed 17 --concurrency 1 --maintenance-wait 180 > quality.json
```

After the run, extract the Lance fields from newline-delimited JSON with jq. Preserve all plan events, including scans. The offline reader accepts a JSON array with RFC 3339 timestamps, explicit time zones and up to nine fractional digits.

```bash
jq -s '[.[] | . + (.fields // {}) | select(.target == "lance::execution" or .target == "lance::io_events")
  | {timestamp, target, type: (.type // .["r#type"]), plan_summary, output_rows,
     indices_loaded, parts_loaded, index_comparisons, index_uuid, index_type}]' server.jsonl > quality.events
python -m protocol.vectors.lance_evidence --isolated-same-host quality.json quality.events > plans.json
```

The flag confirms the capture conditions. The reader hashes both files and compares event times with `requests[].start_ns` and `end_ns` from the SDK wall clock. Query sample timings use a separate monotonic clock. Only events strictly inside a request interval are associated with that request. Mixed endpoints, overlapping calls, retries, duplicate IDs and mismatched query samples invalidate the input. Boundary and out-of-window plans are counted separately. The reader ignores events without a `plan_run` type when attributing operators.

For each concurrency setting the quality inspector checks the ordered groups `all`, `half`, `tenth` and optional `stable`, each at K of 1, 10 and 100. It allows request IDs to arrive out of order only within the same concurrent group. The serial reader matches every sample to its SDK request ID in order, including the probes after mutation. A recall miss requires complete `exact_top_k` and `returned_keys` lists with distinct keys. Their intersection cannot exceed the credited hit count. Tied distances can give credit for a key outside the saved exact list.

The reader rejects invalid UTC offsets and incomplete plan expressions. Both the quality inspector and the reader check each positive maintenance wait between the final initial ListVectors response and the first QueryVectors request. The elapsed time must reach the requested duration and agree with the wall-clock interval within 10 ms. A disabled wait records zero duration. Older reports without a wait field or a wait option remain readable.

Each entry in `queries` gives zero-based request and event positions. `ann_operator` is `observed` for an ANN operator, `not_observed` for captured plans without one and `unverified` when no typed plan matched. Inspect every plan in the window for possible fallback scans. Scalar operators on GetVectors and index opening events are reported separately. Opening an index or running an ANN plan cannot establish which index version served the final result. Build completion, physical type in use, final query path, compaction and persistence remain unverified. These traces cannot satisfy `--require-index-evidence`.

The offline command exits 1 with `inconclusive` for valid observations or `failed` when the original quality trial failed. Invalid evidence exits 2. Retain the original quality report, server identity and restart receipts alongside the observations.

### Optional four-disk restart observations

Retain the checkpoint's original 32-character hexadecimal ID. For captures with a reader process, the checker requires at least 20 seconds between the two startup timestamps and 15 seconds from the first GetVectors request to the intermediate query. These intervals bound the observation window. They do not establish that maintenance finished. Older captures with no reader process are identified by `reader_interval_recorded=false` and cannot establish either wait.

Use a disposable, isolated Linux server with four device directories, a single 16-dimensional quality trial and the restart driver described below. Retain the JSON logs from every process. Add the lowercase SHA-256 of the tested executable to the quality report as `sha256`. Record wall times with `time.time_ns()`. Keep all calls serial.

1. At the quality checkpoint, stop the original process. Start a reader on the same files, wait 20 seconds, stop it and start the intermediate process. In `quality.cold`, record `original_pid`, `reader`, `reader_start`, `pid` and `startup_ns`. Record both start times immediately before launching the corresponding process.
2. On the intermediate process, use the checkpoint ARN to get `row-0000000` and list all surviving rows. Save the GetVectors send time and request ID as `get_sent` and `get_id`, and the total listed as `loaded`. Wait 15 seconds, then query ten neighbors of 16 ones. In the same JSON object save `query_start_ns`, `query_end_ns`, `request_id` and the ordered `keys`. The two query timestamps must directly bracket the SDK call. Save only successful, unretried probes. This receipt lacks a GetVectors end time and individual listing receipts, so the reader assigns no plans to those calls.
3. After terminating the intermediate process with SIGKILL and waiting for exit, record `stopped_ns`. Inventory the stopped files before launching the final process. The following driver fragment assumes a private `root` containing `disk0` through `disk3`, the stopped `process` and the executable digest `sha256`.

```python
import hashlib, json, time

files = []
for i in range(4):
    for path in (root / f"disk{i}").glob("*/.rustfs-table/*/dataset/_indices/**/*"):
        if path.is_file():
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            files.append(dict(path=path.relative_to(root).as_posix(), size=path.stat().st_size, sha256=digest))
inventory = dict(executable=sha256, before_pid=process.pid, status=process.returncode, files=files,
                 stopped_ns=stopped_ns, starting_ns=time.time_ns(), recovery_maintenance="off")
inventory_path.write_text(json.dumps(inventory))
```

4. Start the same executable on those devices with `RUSTFS_S3VECTORS_MAINTENANCE_ENABLE=off`. Record the actual requested value in `recovery_maintenance` (`on` for a maintenance-enabled control). Resume the checkpoint using the intermediate and final PIDs. The SDK verifies the surviving rows by GetVectors and ListVectors, checks the deletion, and queries the updated and removed vectors. Run the offline reader with both optional files.

```bash
python -m protocol.vectors.lance_evidence --isolated-same-host quality.json quality.events \
  --inventory quality.inventory --restart-probe quality.cold > plans.json
```

`restart_observation.same_uuid_with_four_disk_metadata` is `observed` only when one UUID links the intermediate and first final query to nonempty `index.idx/xl.meta` and `auxiliary.idx/xl.meta` entries on all four disks. Each window needs one vector opening (IVF_FLAT or IVF_SQ) before one typed ANN plan with one loaded index and a positive partition count. A later cached query can have no opening. The output retains file sizes and digests by device and UUID, omitting host paths and process IDs. Missing matches remain `unverified`. The inventory records the driver's file hashes and requested maintenance setting. Offline checks cannot rehash the server bytes, verify the running configuration, identify the committed manifest or establish the source of the final keys.

## Restart coordination

`--restart-dir DIR` coordinates with a separate, trusted fault driver. Use a new private directory shared with that driver. The protocol process writes `<id>.ready` after the pagination updates, after the second text build, or after the quality trial's mutations. The driver records the process ID, restarts the process for the first endpoint, verifies readiness, copies the exact `id`, `checkpoint`, `index_arn` and `endpoint` from the request, adds distinct positive integer `before_pid` and `after_pid` values and publishes `<id>.restarted` atomically within 600 seconds. Keep its independent process and health observations. The SDK then rechecks the original and current results. Without the option, restart is recorded as `not_run`.

References include [AWS QueryVectors](https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_QueryVectors.html), [AWS text configuration](https://docs.aws.amazon.com/botocore/latest/reference/services/s3vectors/client/update_metadata_configuration.html), [AWS ListVectors](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-list.html), [RustFS operation inventory](https://github.com/rustfs/rustfs/blob/e3fffceae60d9c1babcf5c984c0e6180be1dc930/crates/s3vectors-protocol/src/lib.rs#L62-L85) and [RustFS supported behaviors](https://github.com/rustfs/rustfs/blob/e3fffceae60d9c1babcf5c984c0e6180be1dc930/docs/architecture/s3-vectors-support-matrix.md).
