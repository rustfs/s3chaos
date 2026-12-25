# S3 Tables and Iceberg qualification

Run against a dedicated RustFS deployment with an existing, test-only table
bucket. Install `protocol/requirements-data.txt` with Python 3.12. Set
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optionally `AWS_SESSION_TOKEN`,
`AWS_DEFAULT_REGION`, `S3CHAOS_ENDPOINT` and `S3CHAOS_TABLE_WAREHOUSE`.
The principal needs S3 Tables bucket management, catalog administration and
S3 access to test data. Use a fresh working directory for each set of JSON
outputs. All examples below run from the repository root.

```sh
python -m unittest protocol.tables.test_buckets protocol.tables.test_smoke \
  protocol.tables.test_duckdb_readback protocol.tables.test_qualification \
  protocol.tables.test_operators protocol.tables.test_heartbeat \
  protocol.tables.test_worker_lifecycle protocol.tables.test_catalog_cases \
  protocol.tables.test_engine_mutations \
  protocol.tables.test_discovery protocol.tables.test_workflows protocol.tables.test_restart
python -m protocol.tables.qualification catalog > catalog.json
python -m protocol.tables.qualification maintenance > maintenance.json
```

The catalog case compares the complete ARN and account, walks one-entry
pages, races bucket creation and deletion and verifies a namespace and a
regular object each prevent deletion. It recreates a deleted empty bucket.
A separate generated namespace in the supplied warehouse exercises register
and rename, namespaces, views, reference changes, partition evolution,
catalog pointers, scheduler settings and Iceberg credentials. The catalog
case disables and re-enables its own empty bucket. It checks stale metadata
version rejection, export and diagnostics, queues a dry-run maintenance job,
inspects it and verifies the worker removed zero objects. Run on a deployment
where no external scheduler claims the generated table's job. Retained
snapshots must preserve their files and exact rows.

### Table import and metadata publication

The catalog case also exercises the RustFS table-level import, rollback and
metadata-location operations. It requires `RegisterTable`, `CommitTable`
and `SetTableMetadataLocation` permissions for its generated table. To
run the case on a direct endpoint with credential vending enabled, use

```sh
python -B -m protocol.tables.qualification catalog --endpoint "$NODE_1" \
  --warehouse "$S3CHAOS_TABLE_WAREHOUSE" --require-vended > catalog.json
```

The runner reuses only metadata read from its own `events` table. It checks
the generated namespace, owner, table UUID, data location and metadata
directory before dropping the registration. After confirming that the
namespace is empty, the runner imports the same metadata twice. Both
responses must match the original Iceberg metadata and an independent load.
The second call must preserve the catalog identity, generation and version.
The result records both observations under `table_import.reads`.

After partition evolution and the maintenance dry run, a property-only
commit creates a second metadata revision with the same snapshot history.
The runner rolls back to the first revision. The original version token
must now fail with HTTP 409 `CommitFailedException` even though the original
location is current again. A PUT with the new token must publish the second
revision. Each transition must advance the generation once and issue a
distinct token. The runner checks both the returned metadata and a new
catalog load, then verifies every historical row and file inventory.
`metadata_publication.revisions` records four observations. Their metadata
locations alternate between the two generated revisions, and the current
snapshot ID remains unchanged. The report omits version tokens.

The runner uses public requests scoped to its table. It does not modify
warehouse directory settings, backup state or external catalog connections.
Use the four-node `heartbeat` case to renew a lease during a maintenance run.

### Catalog options and committed compaction

* `catalog --require-vended` requires credentials with table-specific scopes
  and verifies reads of a Parquet file and the exact metadata URI, writes
  and deletes an owned probe and verifies denial on a control object. With
  vending disabled, the default run checks the advertised client credential
  mode. Vending tests use `RUSTFS_TABLE_CATALOG_CREDENTIAL_VENDING=true`.
* `catalog --check-denied` adds a dedicated, signed principal without table
  or administrative grants. Supply `S3CHAOS_TABLE_DENIED_ACCESS_KEY_ID`,
  `S3CHAOS_TABLE_DENIED_SECRET_ACCESS_KEY` and optionally
  `S3CHAOS_TABLE_DENIED_SESSION_TOKEN`. The case checks access denials for
  bucket management and RustFS extension routes on the generated bucket.
  A denial exercises authorization only.
* `catalog --fresh-bucket` runs the entire namespace, populated table,
  conflict, history verification and deletion sequence in a disposable
  bucket. Use an isolated, replaceable deployment. Retained private catalog
  objects can prevent final deletion. This leaves a failed cleanup result
  and the generated bucket name for investigation. The test never deletes
  RustFS internal metadata directly. A successful create with the expected
  ARN establishes ownership even if another creator also succeeds. Cleanup
  records any deletion failure separately from the original race failure.
* `maintenance` expires the older snapshot and reads the shared files through
  the retained snapshot. Committed compaction must produce fewer files with
  unchanged contents, usable manifest URIs and preserved history. This case,
  `compaction` and `mixed-commits` accept absolute S3 manifest locations in
  the table's metadata directory or the catalog metadata directory for that
  table. Relative object keys fail before PyIceberg can open a local file.

## Four-node catalog administration

Use four distinct direct endpoints on a single deployment. Set
`S3CHAOS_OPERATOR_WAREHOUSE` to an empty table bucket reserved exclusively
for this run. Keep other clients and periodic workers
out until cleanup finishes. The principal needs catalog migration, registration,
metadata publication, maintenance and S3 read, write, delete and
`ListBucket` permissions. The run principal verifies HTTP 404 for absent
files. A table-scoped session cannot reliably distinguish a missing object
from denied access.
Use four distinct host and port pairs so each REST receipt identifies one
node. The case refuses to start if any node lists a namespace or an active directory.
Enable both `RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX=true` and
`RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX_FLEET_CONFIRMED=true` on every node
before running the directory checks.

```sh
python -B -m protocol.tables.qualification operators --directory \
  --warehouse "$S3CHAOS_OPERATOR_WAREHOUSE" \
  --endpoint "$NODE_1" --endpoint "$NODE_2" \
  --endpoint "$NODE_3" --endpoint "$NODE_4" > operators.json
```

The scheduled `tables-operators` case requires the directory checks. A direct
run without `--directory` omits directory activation, advancement and rollback.
Both modes backfill the warehouse index twice and compare the metadata pointer,
table inventory, snapshot ancestry, manifest files and exact rows across nodes.
The directory checks cancel an in-progress build, complete a second build and
disable it. After the build and again after disabling it, the case compares
the table listing with HEAD on every node and reads both snapshots.

The case creates two snapshots, a tag, a branch and a second namespace. It
checks the v2 backup against the original metadata, manifests and Parquet
bytes. RustFS restricts S3 reads of reserved metadata to the current
revision. The case captures each revision's size and SHA-256 while it is
current and compares all four records with the exported inventory. It
drops the second namespace, rejects a truncated import, imports the
same saved bytes twice and compares a new export byte for byte. It checks
that an unlisted Parquet key in the table data directory is absent before
and after its rejected preparation, temporarily removes one generated
Parquet file, prepares it twice and verifies the bytes after both requests.
The missing namespace must stay absent until restore. Restore uses
`allow-replace=false` and a run-specific ID, then repeats that request and
checks both namespaces, references and data through all four nodes.

External catalog checks use an operator-supplied metadata location from the
generated table. They register the same association twice, publish a property
revision, reject a stale sync and read back the bridge and table. No external
service credentials are needed. A synchronous dry run supplies a completed
job for a late heartbeat. The request must return HTTP 409 and leave the
job unchanged.

Cleanup checks ownership before removing each generated namespace and the
table. It removes object versions under the run-specific data prefix and
verifies absence. The report tracks directory rollback and the second
namespace separately under `operator_cleanup`. A failure in either step
fails cleanup. A timed-out mutation can finish after an absence check, so
an uncertain outcome leaves cleanup `pending`. The supplied bucket,
server-managed metadata and saved backup remain under RustFS administration.
Use a disposable deployment for
this workload. Reports contain request digests and receipts, snapshot and
file observations, directory scan counts and backup identifiers. Backup
bytes, version tokens and worker leases stay out of the report.

## Renew a running maintenance lease

Run `tables-heartbeat` explicitly on a dedicated test warehouse. Use four
distinct direct host and port pairs on the same deployment, synchronized
node clocks and a low-latency client. The principal needs permission to run
maintenance and read job reports. Keep other maintenance clients off the
generated table.

```sh
python -B -m protocol.tables.qualification heartbeat \
  --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
  --endpoint "$NODE_1" --endpoint "$NODE_2" \
  --endpoint "$NODE_3" --endpoint "$NODE_4" > heartbeat.json
```

If jobs finish too quickly for the polling client, an isolated test
deployment can add a small delay to requests from node 2 to its peers.
For example, delay outbound TCP traffic from node 2 to the other three
nodes on destination port 9000 by 4 ms. Remove the delay after testing.
The runner leaves network settings unchanged.

The case creates two snapshots and checks that an initial maintenance dry
run completes without deletions. Node 2 then plans snapshot expiration
with both snapshots retained.
Node 1 polls `jobs/latest` during the maintenance request. On observing a
new `RUNNING` job it posts the current worker and lease IDs to that job's
`/heartbeat` endpoint. A successful renewal requires HTTP 200, the same
running job, a new `WORKER_HEARTBEAT` audit event and a strictly increasing
heartbeat time. The event must record the worker, the new timestamp and a
`RUNNING` to `RUNNING` transition.

A published job can briefly report `RUNNING` after the worker has recorded
its finish time. The case compares server timestamps at nanosecond precision
and requires `started_at < heartbeat_at < finished_at`. The client also
checks that the maintenance request was still pending when it sent the
heartbeat. Offline verification reconstructs the overlap from HTTP request
durations and completion times. The case records attempts in `heartbeat_jobs`,
including HTTP 200 replies outside that interval
(`in_window=false`). After a missed window or a concurrent HTTP 409, the
case starts a fresh job. It fails after 32 attempts without an in-flight
renewal. The report contains request digests and omits lease values.

For every attempt, both the named job and `jobs/current` must match the
worker's `SUCCESSFUL` response, with zero deletions. The heartbeat response
provides the audit event. The worker can publish its own completion report
without that event. `heartbeat_retained` records whether the same action,
actor, timestamp and status transition appear in `terminal_heartbeats`.
Node 3 repeats every accepted heartbeat after completion and must receive
HTTP 409. Node 4 compares the named job before and after the rejection.
All four nodes verify the original snapshots, files and rows before cleanup
removes the generated table and namespace. On cancellation, the runner
waits for requests in progress and stops issuing polls and renewals.

## Additional four-node catalog cases

The cases in this section require four distinct direct node origins. Each case creates
a run-specific namespace and verifies the generated table's snapshot
ancestry, files and exact rows. Use a dedicated deployment without other
writers or periodic maintenance workers. The `tables-*` selectors in the
qualification catalog use the same case names as the module commands,
with a `tables-` prefix.

```sh
set -- --endpoint "$NODE_1" --endpoint "$NODE_2" \
       --endpoint "$NODE_3" --endpoint "$NODE_4"
for case_name in catalog-conflicts compaction namespace-races namespace-churn revisions scheduler heartbeat-ownership boundaries
do
  python -B -m protocol.tables.qualification "$case_name" "$@" \
    --warehouse "$S3CHAOS_TABLE_WAREHOUSE" > "$case_name.json" || exit 1
done
```

* `catalog-conflicts` races namespace and view creation and independent
  namespace property updates. It checks paged namespace listings,
  a tag that stays on its original snapshot as main advances, two conditional
  branch changes competing for the same parent and snapshot retention. It moves a populated table between namespaces, creates a
  distinct replacement at the former name and verifies that a conflicting
  rename keeps both tables intact. Overlap a rename with an actual
  append and retry any rejected write at the new name. A delayed commit
  must fail against the replacement UUID. Compare signed and anonymous
  data access on the surviving table before and after dropping its sibling.
* `compaction` exercises three independent namespaces. Run a committed
  compaction over files with position deletes, read files from different
  partition specifications, and race a rewrite against an append. Check
  each resulting manifest path, retained snapshots and visible rows from
  independent clients. A successful maintenance response alone cannot pass.
  When PyIceberg 0.12 rejects an absent Avro codec, a separate read uses
  Avro's default `null` codec for missing declarations only. For a rewritten
  snapshot with position deletes, the report compares all visible rows,
  records missing or changed IDs and extra row counts, and checks the
  untouched file and its delete file. The diagnostic leaves stored bytes
  unchanged and the native reader failure still fails the case.
* `namespace-races` stages a table without committing it. Other clients
  must see only the original table. Two concurrent creates then compete for
  that name. The test writes to the winning table, checks failed attempts
  to use occupied storage or missing metadata and recreates the table with
  a new identity. Four nodes read pages of two identifiers from eight
  tables and seven views. Concurrent view replacements use one expected
  metadata location while a third reader checks existence. The final
  delete and replace race must leave the view absent and its base table
  readable.
* `namespace-churn` pauses a paginated scan between responses, then
  creates and deletes namespaces while two other clients check existence.
  Stable names must appear once. A new scan must agree with all four
  nodes. A concurrent parent removal and child creation must leave both
  visible or both absent. A separate table deletion overlaps an append
  and a reader. The test reuses its name and requires the old commit to
  be rejected without changing the replacement's rows.
* `revisions` compares catalog exports with committed generations during
  property updates, checks repeated rollbacks and rejects a rollback that
  would reuse a sequence number. It switches external source metadata,
  tests missing and foreign files, and prevents an outdated sync from
  replacing a local change. A rollback and a metadata pointer update
  compete using the same version token. Exactly one must publish. The
  winner must remain readable after diagnostics and repeated recovery.
  Export a revision to a generated object and compare the stored bytes on
  another node after four rounds of writes. Publish two successive row
  changes from the same external source. Compare snapshots and all rows
  across four endpoints after each sync and again after duplicate requests.
* `scheduler` pauses and resumes the table worker, races two schedulers,
  and waits for a three-second queue lease to expire. A fresh job must
  replace the failed one. Its first claim is conditional on job ID and
  attempt. Two workers compete and the winning request is replayed across
  nodes. The report requires one successful attempt, zero deletions and
  the original expiry audit event. Both pairs of competing requests must
  overlap in the recorded HTTP timings. This exercises a queued lease.
  Expiry during execution requires a separate worker interruption.
  Compare the reported scheduler action while paused, queued and ready.
  Dry runs retaining zero and sixteen previous files must identify different
  cleanup candidates without deleting any files. Republish the detached
  metadata and read the original data.
* `heartbeat-ownership` uses the same in-flight polling and optional lab
  delay as `heartbeat`. Separate runs change only the worker ID or only
  the lease ID. Each requires HTTP 409 with the exact ownership error
  while the maintenance request is outstanding. A completed or replaced
  job counts as a missed window. Up to 32 jobs are allowed for each
  rejection. The named and current reports must preserve the real
  worker's lease and finish successfully with no deletion. Receipts omit
  lease values.

* `boundaries` uses a restricted STS session that may list the bucket and
  read one ordinary object. An administrator first verifies two protected
  Parquet files and two pending uploads, one ordinary and one inside the
  table. The session must read the ordinary object and receive HTTP 403
  for the protected files and current metadata. The test compares
  ListObjects, ListObjectsV2, ListObjectVersions, ListMultipartUploads
  and both RustFS metadata listings under mixed and protected prefixes.
  The XML and delimiter groups must hide the protected keys and uploads.
  Both uploads are aborted by their original IDs.

### Enable and retire an ordinary bucket

Enable `RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED=true` on
all test nodes before using explicit catalog cleanup. Use the four
`--endpoint` arguments above. This case creates its own bucket.

```sh
python -B -m protocol.tables.qualification activation "$@" > activation.json
```

The case writes an ordinary object, confirms that a native table bucket
cannot take over its name, and overlaps enablement and disablement with
a peer query. It compares the native bucket listing and catalog state on
all nodes. A namespace, an empty table and retained metadata must each
prevent ordinary disablement. Explicit cleanup must reject a bucket with
a remaining ordinary object. After the object is removed, the case
cleans up the empty table history, deletes the bucket and recreates it
through S3 Tables. It checks that the old tag and key are absent and that
the replacement table has a new UUID, metadata file and location.
The first table has an uncommitted append. Keep the generated Parquet file
and both Avro files while checking the nonempty-bucket conflict. Check
their digests before removing them. A temporary bucket policy grants public
read access to the generated control object only. The recreated bucket must
contain neither that policy nor any of the staged files, and an anonymous
reader must be denied access to a new control object.

### Two-warehouse checks

Use two distinct test buckets. For `directory` and `scope`, both buckets
must be empty with directory indexing inactive at the start. Run
`directory` on a fleet with the two directory settings described above.
Enable `RUSTFS_TABLE_CATALOG_CREDENTIAL_VENDING=true` for `scope`. Use
the node arguments in the preceding shell example.

```sh
for case_name in discovery directory scope
do
  python -B -m protocol.tables.qualification "$case_name" "$@" \
    --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
    --peer-warehouse "$S3CHAOS_OPERATOR_WAREHOUSE" > "$case_name.json" || exit 1
done
```

* `discovery` records all eight client initialization requests to
  `GET /iceberg/v1/config`. Each independent PyIceberg session obtains
  its prefix from the server. The result must select its requested
  warehouse, expose the standard REST routes and preserve the selected
  endpoint. Both catalogs use identical namespace, table and view names
  with different UUIDs. The test exercises all advertised operations,
  checks view history and replacement, and reads both snapshots after
  registration and rename. The primary table then adds, renames and removes
  a column with an append after each change. The case reads every snapshot
  at each step, builds 22 snapshots in total and registers the table again
  through a different node. UUID, schema and field IDs, rows and data file
  inventories must match the expected history before and after registration.
* `directory` starts both index builds, advances pages in parallel,
  changes a table name during position-index backfill and creates and
  removes a second table during the build. It checks configuration and
  job isolation between tables and backup isolation between warehouses.
  The first directory is disabled, the table renamed again and the
  directory rebuilt while the other catalog remains available. Both
  directories must be disabled and all generated tables removed.
* `scope` obtains separate temporary storage credentials for two tables
  in one warehouse and a third in the other. Each table has distinct rows.
  The setup principal records the length and SHA-256 of both Parquet files
  and the active metadata for each table. Every session must read exactly
  its own files, match the recorded lengths and digests, and receive S3
  access denials for the other two tables. The test checks scoped catalog requests,
  including namespace updates, maintenance configuration and view
  deletion, then verifies the resources with the original principal.
  Reports contain paths, hashes and observations of allowed and denied
  requests. Credentials remain in memory.

### Backup integrity and replay

Run `backup-integrity` in an empty, exclusive warehouse on a disposable
deployment. It has the same permissions and retention requirements as
`operators` and does not activate directory indexing.

```sh
python -B -m protocol.tables.qualification backup-integrity "$@" \
  --warehouse "$S3CHAOS_OPERATOR_WAREHOUSE" > backup-integrity.json
```

The test exports three independent backups. The first contains the empty
catalog. Import it and restore it into the still-empty warehouse. Check
the fingerprint and the empty inventory across all four nodes before
creating anything. The second backup covers the table, tagged history and branch.
The third adds a namespace, a view and a finished maintenance report.
New backups must leave prior exports byte-identical. Restoring an older
snapshot over newer catalog entries must fail with HTTP 409.

Only the first Parquet file created for this run is eligible for the
conflict check. After comparing its path, length and checksum with the
backup inventory, the test changes one byte. Preparation and restore
must both reject it without replacing the changed file or publishing
the missing namespace. The test then removes the file, proves a backup
import leaves it missing and prepares its original bytes. After restore
it verifies the namespace, view, job, references and table data across
all four nodes. Repeating the restore must preserve a later namespace
edit. Every restore uses `allow-replace=false`. The generated namespaces
and data prefix are cleaned up. The saved backups remain under server
administration.

## Private process restart

Run `tables-restart` with a local RustFS executable. The runner creates a
temporary four-drive deployment on a loopback port, generates fresh
credentials and controls only its own child processes. It rejects
`--endpoint` and `--warehouse`. The binary must support the object-backed
table catalog and directory indexing.

```sh
RUSTFS_BINARY=/path/to/rustfs python -B -m protocol.tables.qualification restart > restart.json
```

The test creates two snapshots, rolls back a property update, then appends
a third row using an idempotency key. It replaces a view twice, configures
an external catalog bridge and sets a table maintenance policy for dry runs.
Another 130 namespaces provide enough entries for a multi-page directory
scan. After one full 128-entry page and a queued job, the test kills the
private server with SIGKILL and starts another process on the same drives.

A new PyIceberg client must rediscover the warehouse, read all three
snapshots, retain the view history, and recover the same bridge, policy
and queued job. The original commit must replay without creating another
snapshot or generation. The next directory page must finish the build and
a conditional worker must finish the original queued job on its first
attempt with zero deletions. The report includes process lifetimes, the
executable checksum, the request boundary and confirmation that the
temporary drives were removed.

### Lifecycle and recovery on private drives

These cases use the same loopback-only process controls as `restart`.
The runner removes its temporary data when each case exits.

```sh
export RUSTFS_BINARY=/path/to/rustfs
for case_name in auto-quarantine backup-files catalog-retirement index-recovery \
                 write-interruption expiry disaster-recovery records quarantine worker-recovery \
                 publication catalog-restart unpublished expired-heartbeat \
                 bucket-races bucket-access permissions parallel-queues \
                 imports missing-files file-cleanup staged-cleanup
do
  python -B -m protocol.tables.qualification "$case_name" > "$case_name.json" || exit 1
done
```

* `bucket-races` interrupts table bucket creation, deletion, activation and
  deactivation. It also overlaps deletion with child creation. Recovery
  checks the catalog, ordinary objects, ownership and the native API.
* `bucket-access` requires both Tables and Vectors. It races authorized and
  unauthorized callers, changes bucket membership between pages, revokes
  access and compares the visible table buckets with direct lookups.
* `permissions` creates two temporary IAM users in the private server.
  It tests owner and peer listings, denied registration, read-only catalog
  access, scoped file reads and the actual expiry of a 60-second credential.
  The worker refreshes the credential and revokes issuance while retaining
  catalog access. It stores hashes of session identifiers.
* `parallel-queues` schedules two tables, compares external associations and
  diagnostics, then withdraws delete permission on one table before running
  the workers. The other table's queued work must finish independently.
* `imports` tests occupied names, unavailable files and foreign warehouses.
  It restarts a server during an import, retries and verifies the complete
  history. A corrupted Parquet file must fail import or fail an actual scan.
* `missing-files` temporarily moves a staged manifest list, a new Parquet file
  and a previously published Parquet file while the server is stopped.
  Each publication referencing a missing file must fail
  without advancing the pointer. The worker restores each file and checks
  the retry against the original request body and the new process lifetime.
  The metadata-only update retains the existing snapshot. Check its planned
  files and the missing object's absence independently of the failed scan.
  RustFS 23bb12f validates changed snapshots and can publish this update
  while an unchanged snapshot has an unreadable data file.
* `file-cleanup` and `staged-cleanup` wait for the server's actual safety
  interval before running a delete worker. Allow at least 16 minutes each
  with a 900-second interval. The cases verify files that became referenced
  after planning, a new file still inside the interval, detached metadata
  and the Parquet file left by a rejected append. Recheck retained rows,
  tags and branches and require a missing object response for deleted data.
* `rolling` also requires `OLD_RUSTFS_BINARY` and a distinct `RUSTFS_BINARY`.
  Use a Linux host with four loopback listeners available. The case replaces
  one process at a time, checks the deployment ID and disk membership,
  compares snapshots, views, an unfinished directory build and a queued
  job, and completes an upload started on the old build. It verifies
  historical versions and anonymous access after each replacement.

* `expiry` installs matching past-date rules in a table bucket and a
  control bucket. It restarts the scanner, waits for the ordinary copies
  to expire and checks that the unrelated control key still exists.
  Both table snapshots remain readable with the same Parquet versions,
  file digests and active metadata.
* `records` captures a keyed commit and a backup. With the child stopped,
  it moves individual generated object directories on all four drives.
  RustFS must repair a missing idempotency index once, request manual
  review for an incomplete log, reject a load without current metadata
  and report a missing Parquet file during a real scan. A second table
  remains readable during each loss. A separate fault swaps the two
  warehouse index records. Two backfill attempts must reject the
  conflict and preserve the original bytes. After restoration the
  original backup must match and a new commit must advance one generation.
* `publication` interrupts one append before the table pointer changes,
  a second append after publication, and a rollback before finalization.
  It checks the recovery classification, repeated recovery and replay,
  historical scans and the ability to back up the repaired catalog.
* `catalog-restart` interrupts creation of a namespace, creation of its
  table and a cross-namespace rename at the catalog writes. A rename
  retry can finish pending recovery or report that its source is gone
  after startup recovery. Only the destination may expose the original
  UUID, metadata and two snapshots. A new table at the original name
  receives a separate row and is deleted before the last historical scan.
* `quarantine` triggers a failed maintenance DELETE with deletion disabled.
  This job has no quarantined objects and must reject RELEASE, RETRY and
  ABANDON. To exercise these actions on an active quarantine, the test
  creates a separate v2 backup fixture from that job. It sets the count
  to one in the named record and both aliases and updates their audit
  metadata. This tests administrative decisions on an imported fixture.
  The test checks decision history, competing sessions, conditional worker
  replay and snapshot integrity. The last step queues a real DELETE job,
  stops the server and moves its active metadata off all four drives.
  The worker must report the missing file and publish a failed attempt.
  After the file is restored and retry backoff expires, the same job must
  succeed on attempt two and retain the failure audit. Replaying either
  claim must leave the report unchanged. Only private recovery cases use
  `allow-replace=true` to restore a generated test catalog.

### Catalog recovery and file verification

| Worker | Required environment | Evidence |
|---|---|---|
| `tables-catalog-retirement` | Private RustFS binary | Populate a default warehouse with 33 tables. Read all ten snapshots across eight appends and an overwrite. Require nonempty-bucket conflicts. Replace the table, wait out the server's retention period and run a real DELETE worker. Check the ten retired metadata files, compare every unregistered data and manifest object with its original SHA-256, then remove only those files. Retire the empty catalog, delete and recreate the bucket, reject the old job ID and read the original control table in a separate bucket. |
| `tables-unpublished` | Private RustFS binary | Interrupt view creation, view replacement and table creation after metadata is written. Confirm no partial publication. Create the candidate, write a row, drop it and recreate it immediately with the same name and location. Reclaim three retired metadata files and three data/manifest files after the safety window. Check all four drives and verify the replacement and control table. |
| `tables-index-recovery` | Private RustFS binary | With the server stopped, remove a single warehouse index entry on all four drives. Backfill twice and compare the replacement with a fresh backup. Check the same files under S3-only and table-scoped access. Start a directory page, observe the first durable candidate, disable the directory before consuming the older response, then check that the disabled state persists across a restart. |
| `tables-backup-files` | Private RustFS binary | Compare 12 references by kind, size and SHA-256 against four metadata revisions, two manifest lists, two manifests, one data file, one position delete, one Puffin statistics file and one partition statistics Parquet file. Check rows before and after the delete and repeat the export. |
| `tables-disaster-recovery` | Separate source and target processes with private drives | Interrupt a real restore after exactly one of two table entries is durable. Require 503 for both table reads and a competing restore ID. Resume the original operation, verify the first entry's four digests are unchanged, then check both tables, views, references and replay. |
| `tables-write-interruption` | Private RustFS binary | Interrupt an in-flight Parquet PUT, an Avro manifest-list PUT and publication of generated metadata. Verify partial writes are invisible and the prior catalog pointer is unchanged. Retry the exact bytes and submit each commit twice. Require one new snapshot and one commit record per phase. Use alongside `tables-publication` and `tables-records` for catalog and commit-record interruption. |
| `tables-mixed-commits` | Four direct endpoints and an isolated table bucket | Overlap four independent append, overwrite, delete and schema commits with a fifth HTTP request for a real rewrite. Rebase conflicts, verify snapshot ancestry and file inventories, and scan current and historical rows from every member. An unreadable rewrite or a failed retry fails the case. |

Allow at least 1,200 seconds each for `tables-catalog-retirement` and `tables-unpublished`. Each waits for the safety window reported by the server (900 seconds on 23bb12f). All drive manipulation is restricted to owned temporary processes.

Use a disposable deployment for `tables-fresh-bucket`. It checks 204 and
404 responses from competing deletes on a separate empty bucket. While a
custom warehouse still has protected table and view metadata, both deletes
must return nonempty conflicts. After removing registrations, the worker
requests `cleanup=true`, records recognized refusal reasons and checks the
bucket identity and enabled state on successful disablement and re-enablement.
Final cleanup requires native deletion (204) and confirmed absence (404).

[RustFS 23bb12f catalog cleanup](https://github.com/rustfs/rustfs/blob/23bb12f5ab4af57800b001cf167566be94ef99a9/docs/operations/s3-tables-catalog-lifecycle.md#clean-up-deleted-empty-tables)
requires publication fences across the deployment and only accepts metadata
from empty tables in the default warehouse. The custom location, snapshots
and views in this case exceed that scope. A retained bucket fails cleanup.
`tables-catalog-retirement` verifies successful removal in a default warehouse
after reclaiming retired metadata and removing the owned data files.

### Maintenance across dedicated hosts

Run `worker-takeover` on a disposable four-host deployment, with a test-only
warehouse in `S3CHAOS_TABLE_WAREHOUSE` and no competing scheduler. Use
four distinct private IP addresses
in endpoint order. Allow at least 25 minutes for both file eligibility and
service recovery. This case interrupts the service on the first host.

```sh
S3CHAOS_TABLE_WORKER_CONTROL=/absolute/path/to/isolated-controller \
  python -B -m protocol.tables.qualification worker-takeover \
    --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
    --endpoint "$NODE_1" --endpoint "$NODE_2" \
    --endpoint "$NODE_3" --endpoint "$NODE_4" > worker-takeover.json
```

Supply an executable controller restricted to the first host's dedicated
RustFS test service. The controller must verify service ownership and the
current PID before interruption. Each command writes one JSON object.
The controller has 15 seconds for status or interruption and 90 seconds
for recovery. Configure the service to restart automatically if the
controller becomes unavailable.

| Command | Required response |
| --- | --- |
| `status` | `endpoint` matching the first origin and the running service's integer `pid` |
| `interrupt <pid>` | `stopped_pid` confirming the assigned process exited abruptly |
| `recover <old_pid>` | The same `endpoint` and a new `pid` after readiness, including after an automatic restart |

The case creates 96 detached Parquet copies and waits for the safety window
reported by RustFS. Host 2 compares all 96 files with the original.
Host 1 claims a DELETE. The controller interrupts the outstanding request
after 3.5 seconds and restores host 1. The test requires a lost response,
a persisted `RUNNING` job and an independent check of all 96 files from
host 2. Some files must return `NoSuchKey` and the others must still contain
the original bytes. If the worker finishes before interruption or every
file has the same result, the case fails. After lease expiry, host 2 explicitly
queues and claims only the surviving candidates.
Host 1 must reject stale work and a stale heartbeat with HTTP 409. Replaying
the replacement must preserve its single success and exact deletion list.
Host 4 verifies all detached objects are gone and the retained file's digest
is unchanged. All four hosts read the original snapshots and rows.

### Private maintenance cases

* `worker-recovery` interrupts a private conditional worker once all four
  drives publish its running job. The original worker and lease renew with
  HTTP 200 and a `WORKER_HEARTBEAT` event. Between the original deadline
  and the extended deadline, another scheduler must report `BACKPRESSURED`
  and a conditional claim for the observed attempt must return HTTP 409.
  Named and current reports must remain unchanged. After the extended
  deadline a distinct job must complete once despite replay.
* `expired-heartbeat` requires HTTP 409 after the scheduler reports
  `READY` and before takeover. If renewal succeeds, it records both
  timestamps and scheduler state, waits for the new deadline and checks
  stale requests after replacement. The post-expiry renewal still fails
  the case.
* `quarantine` tests operator decisions on an isolated imported failure
  with one quarantined object. Two generated IAM users receive
  `admin:RunTableMaintenance` on that table. Their signed RELEASE and
  ABANDON requests must overlap, with one HTTP 200, one HTTP 409 and one
  matching operator audit event. The report keeps signer hashes, policy
  hashes and cleanup receipts. A separate real storage failure exercises a
  successful retry of the same job after repairing its metadata.
* `auto-quarantine` uses a private RustFS binary and the actual file safety
  window. Allow at least 25 minutes. It ages one detached Parquet file,
  queues a DELETE and temporarily moves the table's current metadata off
  the four stopped private drives. Two conditional attempts must fail on
  the same job. Each attempt must have matching `WORKER_STARTED` and
  `WORKER_FAILED` audit events. If the observer reads `RUNNING`, the worker
  and start event must match the final report. If the worker has already
  failed, the observer must read the same `FAILED` report as the worker
  endpoint. Replay checks the observed summary digest, state transitions
  and timestamps. The case also checks retry backoff and the scheduler's
  quarantine count. After restoring
  the metadata it checks the candidate bytes, pre-decision rejection and
  the operator's RETRY. The original job must enter quarantine, retain its
  audit history and reject a third claim even after release. The scheduler
  must queue a new job for the same Parquet file. Its first claim deletes
  only that file. Replaying the claim must leave both job reports unchanged.
  RustFS `23bb12f` supports [operator actions on an existing quarantine](https://github.com/rustfs/rustfs/blob/23bb12f5ab4af57800b001cf167566be94ef99a9/docs/architecture/s3-tables-support-matrix.md#L157-L159).
  [Exhausting a retry budget](https://github.com/rustfs/rustfs/blob/23bb12f5ab4af57800b001cf167566be94ef99a9/crates/table-catalog/src/maintenance/worker.rs#L207-L225)
  clears the next retry time and leaves the quarantine count at zero.
  This case tests a requested capability beyond that support and fails
  when the job does not enter quarantine.

## Concurrent and interrupted commits

Set N1, N2 and N3 to three distinct direct node origins from the same
deployment, with an optional fourth `--endpoint`. Do not point them at a
load balancer. Verify the physical mapping using the deployment inventory.

```sh
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" > race.json
```

Each round stages real PyIceberg updates at a common UUID, head and schema.
The clients synchronize their POSTs, require overlapping calls, one success
and a 409 CommitFailedException for each loser. Retries use newly loaded
state. The case includes two and multiple appends, overwrite, delete,
schema reorder and concurrent compaction **planning** during an append.
The maintenance case separately verifies committed compaction. After each
accepted change, every node checks UUID, field IDs, snapshot ancestry,
current and historical rows, manifest paths, lengths and data files.
For an unexpected HTTP result the race records each writer's status,
request ID when available, error type, node and idempotency key. A 503
fails the round even if the other writer's snapshot can be read back.
Retry failures identify whether the client was preparing files or
submitting the catalog POST. Each race retains its staged requests and
receipts. If several writers receive success or the recorded head differs
from the staged snapshot, `reconciliation` reports each node's visible
head, missing snapshots, ancestry and row checks before cleanup.

Use a controller-managed restart between these two commands to verify the
idempotency record survives a restart. Use the same trusted, private state
file and endpoints in order. The file contains replayable generated requests.

```sh
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" \
  --stage prepare --state "$STATE" > prepared.json
# After restarting the committing node and checking readiness
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" \
  --stage resume --state "$STATE" > resumed.json
```

For an isolated idempotency check, add `--scenario replay` to the prepare
command. Resume uses the saved workload. The full run performs compaction
planning during another append after replay.

The prepare phase records the request before sending, discards the successful
reply before the caller receives it and leaves the namespace intact.
A controller can interrupt the committing node while the checkpoint reports
`phase=sending`. Record independent fault timing to establish overlap.
Resume reconciles a pending operation with catalog history, retries the
original payload and key through node two and checks HTTP 422 on changed
content through node three. Replays must preserve the metadata pointer and
history. A fresh append verifies continued operation. A prepared result is
intermediate. For a cancelled staged run, use the same command with
`--stage cleanup`. Cleanup validates namespace ownership, location and UUID
before mutating tables. The supplied warehouse is preserved.

## Interoperability

```sh
python -m protocol.tables.qualification engines --engines duckdb > duckdb.json
python -m protocol.tables.qualification engines --engines duckdb spark trino > engines.json
python -m protocol.tables.qualification engine-mutations > engine-mutations.json
```

The following packages match the RustFS engine compatibility profiles.
Install them on the client host in the same environment as the worker.

```sh
python -m pip install duckdb-cli==1.5.5 pyspark==3.5.4 trino==0.340.0
duckdb -batch -bail -c 'INSTALL httpfs; INSTALL avro; INSTALL iceberg;'
export PYSPARK_SUBMIT_ARGS='--packages org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.7.1,org.apache.iceberg:iceberg-aws-bundle:1.7.1 pyspark-shell'
```

Use Java 17 for the Spark 3.5.4 client. A standalone
[Trino 477 server](https://trinodb.github.io/docs.trino.io/477/installation/deployment.html)
requires Java 24.0.1 or a later patch release of Java 24. In a RustFS source
checkout, generate the write-enabled catalog file as follows. Supply
`RUSTFS_ACCESS_KEY` and `RUSTFS_SECRET_KEY` to the Trino process through
its protected environment. The generated file contains variable references.

```sh
python scripts/table-catalog/engine_compatibility.py --print-trino-config \
  --endpoint "$S3CHAOS_ENDPOINT" --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
  --region "$AWS_DEFAULT_REGION" --rest-path /iceberg --trino-profile write > rustfs.properties
```

* Provide DuckDB CLI v1.5.5 in `DUCKDB_BIN` or on PATH with matching
  [httpfs, avro and iceberg](https://duckdb.org/docs/stable/core_extensions/iceberg/iceberg_rest_catalogs)
  extensions installed in advance.
* Install PySpark and a compatible JDK. Set `PYSPARK_SUBMIT_ARGS` with
  matching [Iceberg Spark runtime](https://iceberg.apache.org/docs/latest/spark-configuration/)
  and iceberg-aws-bundle artifacts and a trailing `pyspark-shell`. Spark
  uses local mode and UTC. The Iceberg REST and S3 endpoints are explicit.
* Install the Python `trino` package and configure a dedicated
  [Trino Iceberg REST catalog](https://trino.io/docs/current/connector/iceberg.html)
  with the same warehouse, prefix, SigV4 signing service `s3`, region and
  path-style S3 endpoint. Supply `S3CHAOS_TRINO_URL`, optionally
  `S3CHAOS_TRINO_CATALOG` (default `rustfs`) and `S3CHAOS_TRINO_USER`
  (default `s3chaos`).

Each selected SQL engine creates a separate empty table visible to all
readers, appends to the same PyIceberg-created table and reads every writer's
result. The checks compare integers, doubles, decimals, dates, microsecond
timestamps, nulls, Unicode and nested fields after rename and partition
changes. PyIceberg checks the first snapshot again after each append.
Missing clients, extensions or results fail the selected run. Record the
exact selected engines when reporting a subset.

Use `tables-engine-mutations` for row changes and import. All four clients
must access the same generated namespace. PyIceberg creates the table and
writes two rows. Trino appends a third row, Spark updates the second and
Trino deletes the third. Each change must advance the snapshot, preserve its
parent and return the expected ordered rows in all four clients.

The case exports the owned table, drops its registration, verifies absence
and imports the original metadata location. PyIceberg compares the UUID,
schema, metadata and the rows of every snapshot. Spark and Trino read each
snapshot by ID. DuckDB, Spark and Trino repeat the current read after import.
The request log records the instrumented REST calls. The SQL results are
checked separately in `engines`.

The [AWS S3 Tables API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_s3Buckets_CreateTableBucket.html)
and the [Iceberg REST specification](https://iceberg.apache.org/rest-catalog-spec/)
define the public operations. RustFS registers additional administrative
routes in `rustfs/src/admin/handlers/table_catalog/routes.rs`. Evidence for
those routes is separate from Iceberg compatibility.
