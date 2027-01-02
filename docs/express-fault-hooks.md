# S3 Express fault hooks

The [Express suites](../suites/express/) use `ssh_spot` for live execution.
Use a dedicated, disposable RustFS deployment with approved ephemeral drives.
These tests can stop services, isolate nodes and alter disk contents. Kubernetes
live injection is unavailable. Suite validation checks the YAML only.

Set `RUSTFS_SSH_SPOT_CLUSTER_CONFIG` to a JSON file matching
[`SshSpotClusterConfig`](../src/fault/backends/ssh_spot.rs). Its `runId` must
validate, then the runner substitutes the planned attempt ID. Set
`RUSTFS_EXPRESS_TRANSPORT_ENDPOINT`, `RUSTFS_EXPRESS_ACCESS_KEY` and
`RUSTFS_EXPRESS_SECRET_KEY`. The optional session token is
`RUSTFS_EXPRESS_SESSION_TOKEN`. For CHAOS-01 and CHAOS-02 set `RUSTFS_EXPRESS_KMS_KEY_ID`
to a customer-managed key ID or key ARN. Directory buckets reject aliases.
The runner sets the temporary bucket's default encryption before each variant
and obtains a fresh session. Grant the test identity permission to configure
bucket encryption and use the same KMS key throughout the run.

## Command contract

Supply trusted, deployment-specific commands for the selected scenario.
The [runner](../src/fault/express_scenarios.rs) executes each command locally
with `sh -c`, the inherited environment and the extra variables listed below.
`S3CHAOS_NODE` is the configured node ID. Standard input reads EOF and stderr
is discarded. Exit zero on success. Unless marked exit-only, write a single
JSON object to stdout, using the exact field names below. Keep credentials,
session tokens and raw encryption material out of output.

Each invocation has a 120-second timeout and a 1 MiB stdout limit, including
exit-only commands. A shorter run deadline may interrupt execution. On Unix,
cancellation targets the local process group. Remote work or detached processes
may survive. Make cleanup idempotent and retain independent server traces.
Some commands run after the fault starts. Check availability before a live run.

## CHAOS-01 · Append reset

`RUSTFS_EXPRESS_APPEND_OBSERVE_CMD` reads the server trace for
`S3CHAOS_BUCKET`, `S3CHAOS_KEY` and `S3CHAOS_NODE` after each encryption run.
Return `bucket`, `key`, `rawEtag` (preserve quotes), `bucketInstanceId`,
`objectId`, `healOverlay` (boolean), `stagingShardsRemaining` (count) and
`encryptionAttempts` (array). Report the initial commit, interrupted append,
retry at the same offset and committed response drop in order. If the server
trace explicitly shows the incomplete body was rejected before encryption,
set `resetBeforeEncryption` to true and return only the three committed attempts.
A missing log record alone cannot establish this condition. Each entry has
`attemptId`, `encryptionVariant` (`sse-s3` or `sse-kms`), `offsetBytes`,
`committed` (boolean) and a server-derived `nonceOrKeyFingerprint` (64 lowercase
hex digits). Both runs must show the same bucket instance, heal coverage, no
staging residue and unique attempt IDs and fingerprints.

## CHAOS-02 · Rename and coordinator restart

`RUSTFS_EXPRESS_RENAME_OBSERVE_CMD` receives `S3CHAOS_BUCKET`, `S3CHAOS_NODE`,
`S3CHAOS_SOURCE`, `S3CHAOS_DESTINATION`, `S3CHAOS_CLIENT_TOKEN` and
`S3CHAOS_PHASE`. The server needs a request barrier and a durable trace.

| Phase | Required behavior and JSON output |
| --- | --- |
| `wait` | Also receives `S3CHAOS_KILL_POINT` (`post-prepare-pre-commit` or `post-commit-before-response`). Wait until this token reaches that barrier. Return `clientToken`, `nodeId` and `killPoint` while the request remains blocked. An early response fails the run. The runner stops the coordinator. |
| `read` | After restart and same-token replay, return `clientToken`, `coordinatorPid` (original numeric PID), `placement`, `killPoint`, `decisionCommitted` (original decision), `sourceObjectIdBefore`, `destinationObjectIdAfter` and `payloadBytesCopied`. The IDs must match and the byte count must be zero. |

Report the observed placement as `existing-target-same-set`,
`existing-target-cross-set`, `existing-target-cross-pool-a1-a2`,
`missing-target-same-index-shard` or `missing-target-cross-index-shard`.

## CHAOS-03 · Session storm

Use at least two nodes. The transport host must match the first node's host.
`RUSTFS_EXPRESS_POLICY_SYNC_PORT` defaults to `9000`. Budget the isolation
lease for the storm and all three probes. These four commands are exit-only
and receive `S3CHAOS_BUCKET` and `S3CHAOS_NODE`.

| Event | Command |
| --- | --- |
| `revoke-user` | `RUSTFS_EXPRESS_REVOKE_USER_CMD` |
| `explicit-deny` | `RUSTFS_EXPRESS_DENY_POLICY_CMD` |
| `rotate-signing-key` | `RUSTFS_EXPRESS_ROTATE_KEY_CMD` |

Each event must affect the test identity's freshly verified session. Before
the session and lease expire, the next GET must return HTTP 403 with
`AccessDenied` or `InvalidAccessKeyId`, or HTTP 400 with `InvalidToken`.
`RUSTFS_EXPRESS_RESTORE_SESSION_CMD` also receives `S3CHAOS_EVENT` from the
table. Restore access for the next session and cleanup. Teardown retries a
pending restore even if the original command failed or timed out.

## CHAOS-04 · Zone expansion

`RUSTFS_EXPRESS_ZONE_ADMIN_VERIFY_CMD` receives `S3CHAOS_BUCKET` after the
two isolation checks. Use the A1/A2 and B1 topology to run maintenance and
report booleans `scannerTriggered`, `healTriggered`, `decommissionTriggered`,
`azAQuorumLossRefusedB1Fallback` and `lastPoolDecommissionRefused`. All must be
true. Report nonnegative counts `crossAzDataRpcs`, `crossAzLockRpcs` and
`crossAzIndexOrLogOrMetadataObjects`. All must be zero.

## CHAOS-05 · Rolling upgrade

`RUSTFS_EXPRESS_UPGRADE_STAGE_CMD` receives no extra variables. Configure
its targets independently. Its timeout is the smaller of 120 seconds and
the remaining fault lease. Stage old, compatibility-read and candidate
versions on at least two nodes. Return the following observations.

- Supply `oldVersionDigest` and `compatReadVersionDigest`. The candidate digest
  comes from SSH preflight and must differ from the old digest.
- Report positive counts for `mixedVersionWriteAttempts` and
  `generalPurposeControlObjectsVerified`, and zero for
  `mixedVersionWritesAcceptedBeforeQuorum`.
- Report booleans `activationPersistedMinReadVersion`, `rollingRestartPassed`,
  `fullRestartPassed`, `oldNodeRejoinAttempted`, `oldNodeRejoinRejected` and
  `generalPurposeControlGroupIntact`. All must be true.
- Optional `readCapabilityName` and `writeCapabilityName` default to
  `CAP_S3_EXPRESS_DIRECTORY_READ_V1` and `CAP_S3_EXPRESS_DIRECTORY_WRITE_V1`.

Provide independent rollout recovery. The SSH rollback checks service
liveness and cannot undo a partially staged deployment.

## CHAOS-06 · Unversioned bitrot

`RUSTFS_EXPRESS_LOCATE_CMD` receives `S3CHAOS_BUCKET`, `S3CHAOS_KEY` and
`S3CHAOS_NODE`. Resolve the committed directory index read-only. Return
`rawEtag`, `segmentAttemptIds` (two UUIDs in commit order) and `drives`
(exactly parity plus one entries on the first node, in the bucket's zone).
Each drive must map uniquely to a configured `driveUuid`.

- Each entry contains `bucket`, `objectKey`, `bucketInstanceId`, `objectId`,
  `contentGen`, `driveUuid` and `shardProof`.
- Each proof contains `deploymentId`, `poolUuid`, `availabilityZone`, `setIndex`,
  `erasureDataShards`, `erasureParityShards`, `erasureIndex`, `segmentCount`,
  `logicalLength`, `manifestSha256`, `expectedObjectSha256` and
  `expectedCrc64nvme` (base64). Use lowercase hex for SHA-256 and the
  [inspector's manifest encoding](../src/fault/express_inspector.rs).

Only drive UUID, erasure index and manifest may vary. Each drive needs a
distinct UUID and erasure position. Never infer identity from the number of
segment files. Missing or inconsistent proof stops injection.

## CHAOS-07 · Multipart pressure

`RUSTFS_SPOT_DM_NAME` must identify the first allowlisted device on the first
node as `/dev/mapper/<name>`. `RUSTFS_EXPRESS_MPU_SWEEP_CMD` receives
`S3CHAOS_BUCKET`, `S3CHAOS_KEY`, `S3CHAOS_UPLOAD_ID` and `S3CHAOS_FAULT`
(`enospc` or `eio`). Expire only that upload. Return `bucket`, `key`,
`expiredUploadId`, `startedAtMs` and `finishedAtMs` for the observed sweep.
Synchronize clocks to the controller and report Unix milliseconds.

Each phase requires a positive interval shared by the sweep and a competing
Complete/Abort pair on a separate upload. The runner checks for a single
winner, verifies the live two-part control and reads back completed objects.
Retain the original sweep receipts for review. The resulting scenario evidence
records aggregate counts.
