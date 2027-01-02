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
  protocol.vectors.test_qualification protocol.vectors.test_quality protocol.vectors.test_lance_evidence \
  protocol.vectors.test_activity protocol.vectors.test_faults protocol.vectors.test_recovery protocol.vectors.test_storage \
  protocol.vectors.test_interruptions protocol.vectors.test_quota_rankings protocol.vectors.test_accounts \
  protocol.vectors.test_cluster protocol.vectors.test_compaction protocol.vectors.test_rebuild protocol.vectors.test_index_release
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

## Four-node concurrency, access, retirement and rankings

These independent workers create only run-owned temporary vector buckets and indexes. Use the same four
direct node origins as for `vectors-lifecycle`. Each invocation writes a JSON report to stdout.

```bash
for name in concurrency controls sessions retirement rankings
do
  python -m "protocol.vectors.$name" \
    --endpoint "$NODE_1" --endpoint "$NODE_2" --endpoint "$NODE_3" --endpoint "$NODE_4" > "vectors-$name.json"
done
```

| Qualification case | Prerequisites and checks |
| --- | --- |
| `vectors-concurrency` | Use one authorized account. Create the same bucket and index concurrently on different nodes. Each race requires one HTTP 200 and one 409. Compare both overlapping batches, a replay, and every legal state of a concurrent read, write and deletion. Reapply ENHANCED during writes and queries. Compute Euclidean rankings independently on each node, including equal distances and an empty filter result. |
| `vectors-controls` | Configure the same SSE-S3 wrapping key on each node or use a working KMS. Check AES256 inheritance, two independently searchable text fields, selective field removal and a sibling index. Replace a tag-conditioned policy during a read. Check the complete document, effective permissions, untouched tags and original coordinates after each change. |
| `vectors-sessions` | Use long-term credentials permitted to call STS AssumeRole. Six 900-second sessions exercise query-only, read-only, write-only, sibling index and tag-based grants. Check denied text and hybrid queries, configuration reads and mutations, a cursor transferred to a second reader, and revocation and restoration in the same session. Credentials expire automatically. The report uses a per-run digest of each temporary access key ID and excludes session tokens and secrets. |
| `vectors-rankings` | Shuffle 195 rows in three clusters with repeated coordinates and three outliers. At each of four stages, compare every row and eight exact Euclidean searches on all four nodes. Compare distances at float32 precision, check UTF-8 key ordering across tied cutoffs and continue a 137-neighbor query and an independent listing from the original snapshot after updates and deletions. |
| `vectors-retirement` | Exercise bucket and index paging during creation and deletion. Add a text field to 4,097 rows, observe BUILDING, race a write with index deletion, then recreate the index and check for old rows, tags and text configuration. Race a fresh index creation with bucket deletion. Check either a usable index in the surviving bucket or rejection of the create, then reuse the bucket name and verify its new creation time. |

Inspect the captured HTTP operation, request ID, origin, body digest and time interval in `requests`.
The `checks` entries link to those IDs and preserve the SDK result fields used for ranking, authorization and
inventory checks. The offline inspector repeats the same business assertions. It checks that racing requests
overlap, that each expected rejection has its precise service error and that the cleanup sequence confirms
ownership and absence. Continuation tokens stay in memory. The digest of the next request binds each
continuation to its page. A missing required overlap or a text build that has already finished fails the case.
Logical deletion alone does not prove physical reclamation.

## Kubernetes fault and recovery cases

Use the [built-in controller](../fault/vector_controller.py) from the SDK environment above.
Select one case at a time. Domain, profile and release runs omit these explicit cases.
The client needs `kubectl`, access to the cluster DNS and Pod ports, and storage for evidence
outside the tenant. Set `RUSTFS_FAULT_TEST_EXPECTED_CONTEXT`, `RUSTFS_FAULT_TEST_NAMESPACE` and
`RUSTFS_FAULT_TEST_TENANT`. Set `NODE_1` through `NODE_4` to direct origins such as
`http://pod-0.headless.lab.svc.cluster.local:9000`.

Use four isolated StatefulSet-managed Pods in one tenant. The namespace must have the label
`app.kubernetes.io/managed-by=s3chaos` and the annotation `rustfs.com/fault-test-tenant` naming the Tenant.
The controller checks the Tenant UID, `rustfs.tenant` label, Pod names, subdomains, readiness, images and
the literal `RUSTFS_S3VECTORS_MAINTENANCE_ENABLE` setting on each `rustfs` container. Give the client read
access to namespaces, Tenants and Pods, and allow Pod evictions for restart cases. Evictions use UID
preconditions and respect the disruption budget.

```bash
CASE=vectors-pod-restart
python -m protocol.qualification doctor --case "$CASE"
python -m protocol.qualification run --case "$CASE"
python -m protocol.qualification inspect --case "$CASE" "$RUN_DIR"
```

Use the run directory printed by `run` as `RUN_DIR`. The worker creates tagged buckets and indexes and
verifies ownership before removal. The two disconnect cases require HTTP 100 Continue. HTTPS uses
the default trust store or `AWS_CA_BUNDLE`.

| Case | Workload and verification |
| --- | --- |
| `vectors-pod-restart` | Evict the receiving Pod after acknowledged writes. Overwrite, insert and delete on peers, sample the outage again and check the winner of concurrent writes after replacement. |
| `vectors-page-restart` | Save query and list cursors, evict their source, change unread rows and check revocation. Compare resumed snapshots and a fresh 137-neighbor search. |
| `vectors-commit-loss`, `vectors-delete-loss` | Close the connection after sending a signed batch. Allow each key to advance to its proposed revision during peer reads. Retry the identical request and verify all final revisions. |
| `vectors-build-restart` | Evict during a BUILDING field over 8,193 rows. Check the retained field, 409 on a second update, concurrent mutations, the build checkpoint and batch progress, ACTIVE, search terms and field removal. |
| `vectors-publication` | Interrupt a text-enabled PutVectors at `SdkCandidatePrepared`. Match the actual failed SDK request ID to the candidate and commit, replace the Pod and check rows, text and hybrid scores before retrying. |
| `vectors-retire-restart` | Observe pending retirement and old files, restart the owner, reuse the names and reject the old cursor. Verify physical reclamation and the new data and tags. |
| `vectors-volume-full`, `vectors-volume-io` | Inject ENOSPC or EIO. Measure writable drives around PutVectors and verify readback, retry, backfill, manifest references, shard sizes and quota usage after recovery. |
| `vectors-kms-outage`, `vectors-kms-revocation` | Force cold key calls for reads, writes and maintenance. Check 503 or 403, successful backfill, failed-write isolation, retry and the key on stored objects. |
| `vectors-rolling` | Upgrade one member at a time. Compare catalog versions and check the original sessions, policies, encryption and data through names and ARNs. |
| `vectors-restore` | Export and reload the fixture schema, policy and complete row sets through the SDK. Verify an independent tenant, fresh sessions, key access and destination versions. |

### Native Catalog test images

The last nine cases need `pods/exec` and RustFS's Unix-only native Catalog test worker. The
[protocol used here](https://github.com/rustfs/rustfs/blob/d56eac3e4161f27d8b77a5b4325328048f126e94/rustfs/src/startup_entrypoint/catalog_worker.rs)
is part of the RustFS library test binary. Use compatible Linux builds for the cluster architecture.
The [image recipe](../fault/images/vector-test.Dockerfile) expects the worker in a separate build
context. Both stages use a pinned Python image and require wheel hashes for every dependency.
To update dependencies, edit the matching `.in` file in `fault/images` and run the command at the top
of its `.txt` file from that directory. With `RUSTFS_SOURCE` pointing to the RustFS checkout, run these
commands from s3chaos.

```bash
worker_dir=$(mktemp -d)
(
  cd "$RUSTFS_SOURCE"
  python3 scripts/e2e_catalog_worker.py build --profile release
  cp "$(jq -r .worker_path "${CARGO_TARGET_DIR:-target}/release/rustfs-catalog-worker.json")" "$worker_dir/catalog-worker"
)
docker buildx build --load --target worker --build-context catalog="$worker_dir" \
  -f fault/images/vector-test.Dockerfile -t vector-worker:test .
docker buildx build --load --target kms -f fault/images/vector-test.Dockerfile -t vector-kms:test .
```

Use the worker entrypoint with the regular RustFS server environment, including `RUSTFS_VOLUMES`,
`RUSTFS_TABLE_CATALOG_BACKING=object` and `RUSTFS_S3VECTORS_ENABLE=true`. Give UID 10001 access to the data
volume. Provide `RUSTFS_CATALOG_WORKER_NODE_ID` through `valueFrom.fieldRef.fieldPath: metadata.uid`
and `RUSTFS_CATALOG_WORKER_NONCE` from a Kubernetes Secret containing 32 to 256 random printable
characters. The worker uses a private socket. The [Pod helper](../fault/vector_probe.py) reads its nonce
inside the container. Use a fresh worker deployment for independent trials when its native request or
session budget is exhausted.

Enable maintenance only on the first Pod for build and KMS tests so the selected Pod owns the work.
Retirement also requires maintenance on the first Pod. Allow up to 1,260 one-second
polls for a lease and subsequent scan. Retirement can take 45 minutes. Use a single four-drive
erasure set with one dedicated mount per Pod, for example `/data0`, for retirement, volume and KMS
trials. Match the direct DNS hosts in the server's volume list. The retirement controller checks
pending records and remaining XL metadata on all four drives. The build controller checks the
persisted build ID, manifest versions and completed batches, including the final ACTIVE publication.

### Volume faults

Use Chaos Mesh with IOChaos in the tenant namespace. Grant create, get and delete on IOChaos,
enable `RUSTFS_QUOTA_V2=true` and set `RUSTFS_STORAGE_CLASS_STANDARD=EC:2`. Use the same mount path
on every Pod. Allow quota administration and a short scanner cycle on the test tenant.
Set `S3CHAOS_VECTOR_FAILED_DRIVES=1` for three writable drives or `2` for two. Run each case with
both settings. The controller brackets the SDK operation with independent write and fsync probes.
The error count measures failed probes. The IOChaos expires after 120 seconds and cleanup checks
its run label and UID. After recovery, the worker checks the retained manifest references, reads
XL2 metadata and shard lengths, verifies text backfill, measures usage under a temporary 64 MiB
hard quota and removes the quota.

### KMS faults

Use the [disposable Moto endpoint](../fault/vector_kms.py) in an isolated Pod named `vector-kms`
with container `kms`, labels `app.kubernetes.io/managed-by=s3chaos` and `app.kubernetes.io/name=vector-kms`,
and a same-namespace ClusterIP service on port 5000. Preserve Pod source IPs. Give the service
and RustFS Pods disposable test credentials for the emulator only. Keep its endpoint private.
Create an enabled test key with `aws --endpoint-url "$TEST_KMS_URL" kms create-key --query KeyMetadata.Arn --output text`
in the test region and set `S3CHAOS_VECTOR_KMS_KEY_ARN` to the returned ARN.

Set `RUSTFS_KMS_ENABLE=true`, `RUSTFS_KMS_BACKEND=aws`, `RUSTFS_KMS_AWS_REGION`,
`RUSTFS_KMS_AWS_ENDPOINT_URL=http://vector-kms:5000`, `RUSTFS_KMS_ALLOW_INSECURE_DEV_DEFAULTS=true`
and `RUSTFS_KMS_ENABLE_CACHE=false` on these isolated workers. Keep the test key and endpoint
exclusive to one run. Enable maintenance only on the first Pod. For example, use one singleton
StatefulSet and one three-member StatefulSet with the same four RustFS volume endpoints. The third
and fourth Pods issue the read and write. The controller samples actual provider calls between requests, associates
them by source Pod and stores the provider request IDs separately from the SDK IDs.
Faults expire after 180 seconds. Recovery requires a successful DescribeKey and SDK readback.
The second Pod starts the backfill while key calls from the other three are blocked.

### Rolling upgrade and logical restore

Grant STS AssumeRole and configure `S3CHAOS_VECTOR_KMS_KEY_ARN` on the client. Provide a working
default key for AES256 and access to the explicit test key. Each deployment needs a dedicated
mount per member. The cases exercise plain, AES256 and explicit KMS indexes, policy denial and
a 900-second scoped session.

* Rolling upgrade requires permission to read and patch the four-replica StatefulSet. Set
  `S3CHAOS_VECTOR_UPGRADE_IMAGE` to a compatible native worker image pinned by SHA-256 digest.
  Use `OnDelete` and suspend any external reconciliation of the image. The controller changes
  the template once, then evicts each member and waits for readiness. A successful upgrade keeps
  the new template. On abort, the controller restores the original template image if the tenant,
  StatefulSet and upgrade image still match. With `OnDelete`, already replaced Pods keep their
  running images. Check their versions before another run.
* Restore uses two direct origins in the source followed by two in another namespace in the same
  context, region and account. Set `S3CHAOS_VECTOR_DEST_NAMESPACE` and `S3CHAOS_VECTOR_DEST_TENANT`.
  Both tenants must be managed by s3chaos and use independent storage. The export covers the
  known fixture definitions and rows. Source cursors remain valid only at the source.

Inspect `configuration`, `resources`, `requests`, `mutations` and `checks` in `result.json`.
[Offline replay](../protocol/vectors/faults.py) rebuilds the request bodies and expected values
and checks controller timing against SDK receipts. A missed window is `inconclusive`, an absent
capability is `not_covered` and incorrect data or unconfirmed cleanup fails the case. Check
`cleanup_failure` for failed fault recovery or template rollback, including when SDK cleanup passed.
Run `python -m unittest fault.test_vector_controller protocol.vectors.test_faults` for offline tests.

## Isolated restart and KMS recovery

```bash
python -m protocol.vectors.recovery --binary "$RUSTFS_BINARY" > vectors-recovery.json
```

`vectors-recovery` starts its own RustFS executable on loopback, using a temporary directory containing four
disks, random credentials and a private static KMS. It needs the packages in `protocol/requirements-data.txt`.
It uses no deployment endpoint. The command kills only the worker's initial process after observing a text
build in progress. Each later process reuses the same four directories.

1. With Vectors enabled, write an encrypted index, an ordinary S3 object and an Iceberg row. Verify that an
   actual managed Lance object and its bucket listing are forbidden through S3. Store two distinct bucket policies.
2. With Vectors disabled, require HTTP 503 for bucket lookup and listing. Read the S3 object, list the table
   bucket and reload the same Iceberg table, snapshot and rows.
3. With Vectors enabled and KMS unavailable, require HTTP 503 for encrypted reads, queries, batch replacement
   and index creation. Verify that the failed index was never published.
4. Restore KMS. Verify both policies, modes, creation times and inventories, inspect the original encrypted rows,
   retry the failed creation and check inheritance. Wait for ACTIVE, query old and new text and exclude deleted rows.

The report records the executable SHA-256, process IDs, stop results, request boundaries, control reads and
temporary directory removal. `requests` counts Vectors calls. Separate S3, Tables and Iceberg receipts are stored
with the corresponding control check. For each process, the inspector requires `signal` and
`stop_requested_ns`. Every request must start after readiness and finish by the stop request.
The initial process must exit from SIGKILL. Each later process must exit cleanly after SIGTERM.

## Named IAM users and bucket policy grants

```bash
python -m protocol.vectors.accounts --binary "$RUSTFS_BINARY" > vectors-accounts.json
```

`vectors-accounts` starts a private loopback server, creates two IAM users and attaches a separate
policy to each user. Both race to create a tagged bucket. Exactly one request succeeds, the other returns
HTTP 409 and a retry must preserve the winning ownership tag. One user has service-level listing
permission and must see exactly the public names and ARNs. The other receives HTTP 403. Each user can
look up its assigned bucket and receives HTTP 403 on the other bucket.

The owner grants QueryVectors on a different index to each user through the bucket policy. Cross-index
queries, writes and point reads remain forbidden. Deleting the policy removes both named grants.
An independent IAM grant on a third index must work before, during and after the policy change.
Finally, the worker verifies all three indexes and removes the test users, policies and data. The report
retains ten signed administration receipts under `checks.iam` and Vectors SDK receipts under `requests`.

## Interrupted requests and a lost success response

```bash
python -m protocol.vectors.interruptions --binary "$RUSTFS_BINARY" > vectors-interruptions.json
```

`vectors-interruptions` starts five private RustFS processes in sequence over the same four directories.
Each of the first four processes receives a signed HTTP request on loopback. The worker waits for a
specific storage transition, pauses the child with SIGSTOP, verifies that no response is readable,
records the marker size and SHA-256, sends SIGKILL and checks for a disconnected HTTP connection.
An early response, missing marker or timeout fails the run.

| Operation | Storage transition | Recovery check |
| --- | --- | --- |
| CreateVectorBucket | New physical bucket with the requested directory record | Match the published name to its listing or retry a discarded reservation. Check ownership, policy and writes. |
| DeleteVectorBucket | New pending retirement record for the original physical bucket | If the bucket survived, verify its identity, policy and ownership. Retry deletion and check an empty replacement. |
| CreateIndex | First version manifest under a previously empty control bucket | Retry creation and verify a single published index, its schema, ownership, initial contents and successful writes. |
| DeleteVectors | New deletion file under the dataset containing the seed fragment | Accept only complete pre-delete or post-delete data. Repeat the deletion and compare point reads, listing and search results, including unaffected rows. |

The four interrupted exchanges have no server response IDs. The offline inspector checks each operation
in `checks` against the request digest, marker path, process ID, timestamps and exit status. SDK calls in
`requests` verify recovery and cleanup. All restarts use one private server.

A separate request creates a new tagged bucket. A socket observer peeks at the HTTP 200 status and the
client closes without consuming the response. The worker adds an index, rows and a policy, retries
creation and requires HTTP 409 with the original bucket and contents intact. The discarded response is
recorded under `checks.lost-reply`.

## Four-process restart and loss of write quorum

```bash
python -m protocol.vectors.cluster --binary "$RUSTFS_BINARY" > vectors-cluster.json
```

`vectors-cluster` creates four loopback processes with a single erasure set under a temporary directory.
It compares the deployment ID, disk IDs, ordering and process IDs across member replacements. A restart
must replace exactly the selected members. Only these child processes receive signals.

- Interrupt DeleteVectorBucket and DeleteVectors when their storage markers appear. Restart the receiving
  member, inspect the result through peers and retry through a different member. Compare point reads,
  listings and searches on all four nodes. A pre-delete list continuation must retain the original rows.
- Race the two IAM users on distinct endpoints. Verify public bucket identity, the default mode, tags
  and the complete index inventory on every node before and after member restarts.
- Enable Vectors and maintenance on every member. Populate a control index with the same dataset.
  Require ACTIVE and a successful text search through each member before injecting the fault.
- Save a ListVectors page, start a text backfill and require BUILDING. Stop the receiving member and one
  peer. Verify that an unfinished field is unavailable for text queries and a write receives HTTP 503.
  Restore both members, require ACTIVE and compare old, inserted, rejected and deleted records on every
  node. Resume the original listing across nodes and compare every saved row to the original snapshot.
- Remove all test resources, require empty listings on each endpoint and verify normal shutdown. The
  offline inspector checks the order of process events, SDK requests, in-flight storage markers and
  disconnected HTTP exchanges. An initial HTTP 503 on final DeleteVectorBucket fails the run. For cleanup
  only, the worker checks the bucket identity, ownership tag and empty index list on a peer before retrying.
  A successful retry preserves the original failure and request ID. The request receipt records an
  error category derived from known RustFS messages and excludes the original message.

The control build allows 120 one-second waits. After recovery the worker checks all four nodes in rotation
for up to 390 one-second waits. Set `S3CHAOS_VECTOR_EXTENDED_LEASE=1` to allow up to 1,260 polls after
recovery, covering a 900-second worker lease and one discovery interval with jitter. The worker reads the
original continuation before entering this extended window. Each wait ends as soon as ACTIVE is observed.

## Scored query recovery across a member restart

```bash
python -m protocol.vectors.query_recovery --binary "$RUSTFS_BINARY" > vectors-query-recovery.json
```

`vectors-query-recovery` starts four private RustFS processes on loopback. Each document contains
one occurrence of the search term. Field length and Euclidean distance increase together, giving
both full-text and hybrid searches a known order. A control traversal records 100 results followed
by 28 results for each mode, including their metadata, BM25 scores and applicable distances and
fusion scores.

- Obtain both first pages on member 0, then terminate that process with SIGKILL. Two peers submit
  overlapping requests to overwrite one pending row, insert two matches and delete another pending
  row. Both writes must succeed. The remaining peer checks every key and the complete listing.
- Restart the same member and verify the deployment, disks and process IDs. Deny QueryVectors by
  bucket policy and require HTTP 403 on both continuations. Restore access, resume on a peer and
  repeat on the restarted member. Each response must match the original second page exactly.
- Check the acknowledged updates on every member and search the current snapshot. Recreate the
  bucket and index under their original names with new ownership tags and different metadata.
  Fresh traversals must succeed and both original continuations must return HTTP 400. The worker
  checks that the test finished within the 900-second token lifetime.

The offline inspector replays the SDK request digests, process transitions and result checks.
Reports omit the opaque tokens. This case covers one process failure while retaining write quorum.

## Reads and writes during compaction

```bash
python -m protocol.vectors.compaction --binary "$RUSTFS_BINARY" > vectors-compaction.json
```

`vectors-compaction` writes eight batches of 100 rows on a private four-member cluster. With the dataset
below the ANN threshold, it restarts one member with maintenance enabled and waits up to 390 seconds
for a new Lance data file. The other members keep optimization disabled. No client writes occur during
discovery. When the new file appears, it pauses the worker and verifies the original manifest inventory.
Two point reads, a search, a batch insert and overwrite, and a deletion must start before the worker resumes.

A 900-second STS session scoped to GetVectors and QueryVectors on this index reads all 800 source rows and
opens a 137-neighbor query before maintenance starts. The member serves 100 results and a continuation.
The remaining 37 must preserve the original coordinates' distances, order and metadata after publication.
This page includes the overwritten key and the two removed keys. A fresh search by the same session must
match current data. The report binds request IDs to the session digest and omits the credentials and token.

The worker checks the retained listing and all four members' current contents, including exact coordinates,
metadata and nearest-neighbor results. A successful run also requires the original dataset, the reserve
and rewrite versions in addition to both mutations, and a reference to the merged file in the newest
manifest. The inspector records only names, hashes and disk numbers for matched manifest fragments.
A missing physical observation fails the run. Pass `--case vectors-compaction-control` for an
independent read-only control. This mode starts the same initial rewrite and the same three reads
with no concurrent mutations. The report records the chosen mode in `control`. Candidate versions,
the newest manifest references and all member exit codes remain available for diagnosis.

Concurrent commits can invalidate a pending rewrite. The worker takes a second four-disk inventory after
both client mutations and waits up to 390 seconds for publication with no further writes. A replacement
rewrite must add a new file after this inventory, advance the highest version by at least two and leave
a reference to that file in the latest manifest. The control requires the original observed file.
The report records publication and shutdown separately. A continuation error is retained while the
worker checks the other cursor and current data. After successful fixture cleanup the worker requests
a normal shutdown, preserving member exit codes alongside the original error.

## Searches during a physical index rebuild

```bash
python -m protocol.vectors.compaction --case vectors-rebuild --binary "$RUSTFS_BINARY" > vectors-rebuild.json
```

The report records `observe_build` under `vectors-rebuild`. A four-member cluster builds and refreshes
IVF_FLAT at 1,024 and 2,048 rows, then IVF_SQ and BTree at 25,000 and 32,000 rows. Each increase also
overwrites, inserts and deletes keys. Allow up to 390 seconds for each discovery window.

The observer pauses the maintenance member on a new vector index object and again on a new BTree page
during each large build. Each of the six windows needs its own UUID, matching inventories on four disks,
four peer point reads and four peer searches completed before resuming the worker. A concurrent
compaction may add one or two consecutive manifest versions while training. This requires new data files
and an unfinished index at the pause, with `index.idx` or `page_lookup.lance` still absent for that UUID.
The unique latest manifest must advance beyond every paused version. After publication the worker checks
all index files, every row and the complete listing.
The restarted member must open the observed UUID and execute a matching ANN or scalar plan within the
corresponding cold request. The before- and after-restart means each include one query per member.
The inspector checks distances, ordering and metadata against the current rows.
Mean recall@10 must reach 0.95 separately before each build, during discovery, while paused, after resume
and after restart. Each phase keeps its score even when another phase misses the threshold.
If no new index file appears by the deadline, the failed observation identifies the index kind and the
number of searches completed during discovery.

## Session lifetime and physical cleanup

```bash
python -m protocol.vectors.session_retention --binary "$RUSTFS_BINARY" > vectors-session-retention.json
python -m protocol.vectors.expiration --binary "$RUSTFS_BINARY" > vectors-expiration.json
```

Run both checks on private drives using normal server time. Allow about 16 minutes for
`vectors-session-retention` and 80 minutes for `vectors-expiration`. The first leaves
maintenance enabled throughout so that early deletion is observable. The second defers
maintenance until the collection phase to identify the merge and its new files.
Each opens a snapshot over 4,000 rows, deletes
those rows in batches and writes 20 revisions plus eight surviving keys. The original continuation must
return all 4,000 rows before expiry. At least 890 seconds after the opening response, the worker
reuses the first token. The same 1,000 rows, metadata and next token must return before 900 seconds
have elapsed since the opening request started. At 902 seconds the same first token must return
HTTP 400 while all original data and session files remain present on four disks. New reads must
return the live records. Reports without the pre-expiry read lack the evidence required to pass.

At least 3,665 seconds after the final revision, `vectors-expiration` opens another snapshot, updates an unread row
and enables maintenance on restart. Each poll verifies the retained listing and current rows while writing
and reading a separate index. The worker refreshes the live listing before its token expires. Evidence
must show a new merged file referenced in the latest manifest, at least two new versions, retired manifest
history and removal of the original data and session objects including any remaining parts on all disks.
The inspector verifies the snapshot start time against the final revision. The last poll and the final
four-disk inventory must both show that the original fragments are absent. A successful merge alone
cannot satisfy `checks.retirement`.
After collection the old token must still fail. Reports exclude raw session contents and tokens.

## Moving a dataset between storage pools

`python -m protocol.vectors.migration --binary "$RUSTFS_BINARY"` starts
an isolated process with one pool of four temporary drives. It adds
another pool of four drives, starts decommissioning the first pool and
checks that the migration remains active across S3 writes, paged listing,
vector updates and searches. The case requires an error-free completion.
It restarts with only the remaining pool and compares the index ARN,
bucket policy, query results, S3 versions, object metadata and access
checks. The administrative requests target the worker's own process.

## Hard quotas and storage capacity

```bash
python -m protocol.vectors.quota --binary "$RUSTFS_BINARY" > vectors-quota.json
S3CHAOS_VECTOR_OBSERVE_RELEASE=1 python -m protocol.vectors.quota --binary "$RUSTFS_BINARY" > vectors-release.json
python -m protocol.vectors.index_release --binary "$RUSTFS_BINARY" > vectors-index-release.json
```

`vectors-quota` identifies the two physical buckets created on its private disks. The worker signs V5 requests to the separate management listener and reads each bucket’s current revision before setting its hard quota with reservation protocol 2. The first bucket has existing data when the
worker reduces its limit to one byte. A batch containing a replacement and an insertion must fail with
HTTP 402 and ServiceQuotaExceededException. The same batch must succeed in the control bucket under its
8 MiB limit. After clearing the first limit, the worker retries the original batch and checks both buckets'
contents and quota settings. An initial HTTP 503 during ledger initialization has a bounded retry window.
A 503 cannot satisfy the required 402. The report separates signed quota calls in `checks` from SDK calls.

The optional release observation takes about 80 minutes. It sets an 8 MiB limit, writes 400 rows, records
quota statistics, deletes the rows and advances 20 revisions. After the retention window, it requires
physical file reclamation, lower measured usage under the same limit and a successful refill. Check
`observe_release` before including this observation in a run report.

`vectors-index-release` runs independently of `vectors-quota` on fresh private storage. It writes
and verifies 4,000 rows and records the dataset, the current quota usage and a
500-row control bucket. After DeleteIndex, the deleted index must be inaccessible. The worker allows the
900-second safety window to expire, restarts with maintenance enabled and requires all four disks to
release the deleted dataset. Measured usage must fall and a second index must remain readable.
After deleting the loaded bucket, the original physical directory and pending retirement records must
disappear from every disk. The control bucket must retain its exact rows and measured usage. Each cleanup
window allows up to 390 seconds after the initial 905-second wait. The inspector checks that both the
collection process and its first live read started after that wait. Quota statistics can require extra time.
Both selectors require a zero exit status for each private process. A nonzero exit after SIGTERM records
the failed process phase, PID and return code alongside the data checks and cleanup evidence.
Private shutdown diagnostics retain only recognized RustFS error categories in `shutdown_errors`.
An empty list means the failure could not be classified. The temporary log files are removed with
the disks. A nonzero exit still fails the case even if every read and reclamation check succeeds.

`vectors-capacity` requires an empty, dedicated Linux tmpfs named `s3chaos-scratch` in a private mount
namespace. Set `S3CHAOS_CAPACITY_ROOT` to that absolute mount point and `RUSTFS_BINARY` to the executable.
The worker checks that the mount is private and between 32 and 256 MiB. It reserves the remaining bytes,
requires HTTP 503 on a batch replacement, releases the reservation, verifies the prior contents and retries.

## Isolated adaptive indexes and retirement

```bash
python -m protocol.vectors.storage --binary "$RUSTFS_BINARY" > vectors-storage.json
```

`vectors-storage` uses the same loopback launcher and four private directories as `vectors-recovery`.
Both commands accept the `RUSTFS_BINARY` environment variable. The worker samples allocated bytes under
its temporary directory during loading, optimization and retirement and fails at 6 GiB. Allow space between
samples. The report retains point reads for 25,000 rows at 16 dimensions.

1. Write 1,024 rows with periodic optimization disabled. Save the first ListVectors page. Enable optimization
   on restart and poll with point reads and nearest-neighbor queries until all four disks contain nonempty
   `xl.meta` for both `index.idx` and `auxiliary.idx` under one UUID. Restart with optimization disabled.
2. Grow the same dataset to 25,000 rows, including an overwrite, insertion and deletion. Delete and reuse
   one key before the next optimization starts. Verify the new coordinates, metadata and search results.
   Require a new vector index UUID, key index pages and lookup metadata on all disks. Restart with
   optimization disabled. The observed index file sizes and SHA-256 digests must survive both cold restarts.
3. At each size, run four top-ten searches before optimization, at startup, after index files appear and
   after a cold restart. At 25,000 rows also record a baseline after the key is reused. Compare each result
   to a full Euclidean search. Each group requires ordered distances, correct metadata and mean recall
   of at least 0.95. Scores include the request IDs, query keys and, for misses, exact and returned keys.
   After restart, compare every row in GetVectors batches and the complete paginated key set. Continue
   the original snapshot and verify its exact contents, including previous row versions.
4. Delete the index and bucket and immediately reuse both names. Require an empty index, write a new row,
   restart with maintenance enabled and poll for the original directory to disappear on all four disks.
   Check the new row during cleanup and verify the final contents. Each optimization and retirement
   window allows 210 polls spaced two seconds apart.

Set `S3CHAOS_VECTOR_EXTENDED_RETIREMENT=1` to allow up to 1,350 two-second retirement polls after the
two optimization windows. This mode records the 210- and 660-poll outcomes, per-disk file counts by
object type and pending retirement records under `checks.retirement-progress` and its source checks.
It ends when both the old bucket directories and pending records are gone. Incomplete reclamation
fails both `retirement-progress` and `physical-reclamation`. The report distinguishes pending records
from retained directories.

`checks.trace` retains selected Lance events during GetVectors and QueryVectors. Each required cold read
must match an index opening and a corresponding execution plan within one request. Every warm and cold
recall sample must have one ANN plan, positive index comparisons and at least ten output rows.
The UUID must match the metadata on all four disks. The first cold search must show IVF_FLAT. The second must show a new
IVF_SQ index and the corresponding point read must show BTree. Each opening must match the request,
file type and execution plan, including a positive count of loaded index parts. These observations alone cannot identify
the committed catalog version or exclude every fallback. `checks.physical-reclamation` records whether
the old bucket was removed before teardown. Low recall, missing index evidence, abnormal process exits
and a retained old bucket fail the run after independent checks have collected their evidence.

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
