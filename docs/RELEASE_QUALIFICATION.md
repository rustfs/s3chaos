# Qualifying a RustFS release

## Select the release scope

Record the supported APIs, configurations, client versions, upgrade paths and service objectives for the candidate. Map each promised behavior to a case, a target and an observable pass condition. Use `s3chaos list cases --kind protocol`, `s3chaos list cases --kind fault` and `make fault-qualify-list` to find executors. Record a missing executor or an unmet prerequisite as an open qualification item.

| Area | Existing evidence to collect | Additional evidence for broader claims |
| --- | --- | --- |
| S3 | Native smoke, full and slow suites, configured OIDC cases and the selected Mint inventory. Inspect individual case outcomes and resource cleanup. | For each supported feature such as replication, lifecycle, encryption and Object Lock, verify its observable effect on data, object versions and access. Bind results from other harnesses to the same build and topology. |
| S3 Tables and Iceberg | SDK table bucket identity, pagination and deletion. PyIceberg checks current and historical reads and rejects a stale snapshot precondition. | Exercise concurrent independent writers, ambiguous commit responses, schema evolution, cross-engine reads and recovery of confirmed snapshots. |
| S3 Vectors | SDK checks for both distance metrics, upserts, filters, pagination and deletes. | Measure recall against an independent exact search on seeded larger datasets. Exercise maintenance, resource limits, persistence and updates during faults. Record tie handling and retrieval latency. |
| Recovery | Fault catalog, backend activation proof, workload history, restoration and post-recovery checker. | Exercise each supported failure boundary on the intended erasure layout. Include process, host, disk, network, quorum, repair and rolling upgrade as applicable. Repeat domain-specific reads after the recovered member rejoins. |

### Compare SDK checks with the candidate API

At RustFS revision `343ae5ccd71e`, the S3 Tables bucket gateway declares four operations. The table-bucket SDK case calls all four, including paginated listing and a read after deletion. Qualifying the full table service also requires evidence for the Iceberg catalog, data files and access boundaries. [Candidate table-bucket operations](https://github.com/rustfs/rustfs/blob/343ae5ccd71e7645a8b5eb0265d00a4c74f62ae9/crates/s3tables-protocol/src/s3tables.rs)

The same candidate declares 21 S3 Vectors operations. The SDK case calls all 21. It creates a temporary bucket with a unique ownership tag and verifies inventory, tags, a scoped deny policy with loss and restoration of access, and the bucket's supported default index mode. It creates two temporary indexes in the pre-provisioned bucket, sets and reads their supported mode, checks index listing and verifies data and filtered queries. A read after deletion must confirm the temporary bucket and indexes are absent. Cross-account policy boundaries, additional datasets and fault recovery need separate evidence. Recompute the operation inventory for each candidate. [Candidate vector operations](https://github.com/rustfs/rustfs/blob/343ae5ccd71e7645a8b5eb0265d00a4c74f62ae9/crates/s3vectors-protocol/src/lib.rs)

## Bind results to the running product

Record the candidate commit, package SHA-256 or image digest, s3chaos revision, per-node build identity, deployment fingerprint, erasure set layout and storage class. Verify the running package or image on every participating node. A deployment fingerprint can remain the same across a rolling upgrade. Preserve build observations before and after the run alongside the dispatch metadata.

## Run paired recovery experiments

1. Use independent fixtures for a healthy control and a fault run. Keep build, topology, request schedule, seed, client and expected contents the same. Record the initial state and the operation used to establish it.
2. Record requests outside the affected member. Keep invocation and completion times, unique operation IDs, acknowledged versions or snapshots and expected contents. A timed-out write has an unknown outcome until reconciliation.
3. Prove the fault is active before the target operation and still active when it completes. For a process stop, check the process and read through a surviving node. For a disk fault, prove the affected device, mount and observed I/O failure. Record the actual fault duration.
4. Restore the affected member. Re-read confirmed object versions and hashes, vector data and filtered results, or snapshot ancestry and exact rows through both a surviving and a recovered node. Check all expected drives, outstanding repairs and fixture cleanup separately.
5. Repeat with independent seeds. Report how many independent experiments completed and failed. Requests within one outage share a failure event. For performance, compare paired runs on the same hardware and report error counts, timeouts and latency distributions against thresholds agreed before the run.

## Publish the decision

Export native and fault verdicts using the exact artifact roots from their runners. Supply the independently observed candidate identity. For example:

```bash
s3chaos protocol-cert-verdict "$protocol_artifacts" --strict-exit \
  --candidate-source-sha "$commit" --candidate-package-sha256 "$package_sha256" \
  --output "$report_dir/protocol.json"
s3chaos fault-cert-verdict "$fault_artifacts" --strict-exit \
  --candidate-source-sha "$commit" --candidate-package-sha256 "$package_sha256" \
  --output "$report_dir/fault.json"
```

Retain the SDK runner's exit status, `summary.json` and per-case logs. Link each required release condition to its evidence. A failure, missing result, unresolved outcome or candidate mismatch keeps that condition open. For a discrepancy, record the exact request and expected behavior, SDK version, response status and request ID when available, reproduction frequency and remaining fixtures. Remove credentials from material shared outside the test environment. Record which build and product scope the release decision covers.

For the dispatched protocol workflow, require the **Required live protocol checks** job. Its `protocol-gate.json` links a GitHub run and attempt to the requested candidate and the six job results. Missing, failed, skipped and cancelled required jobs prevent a pass. Each required native profile must execute every selected case successfully and complete cleanup. An unconfigured OIDC provider prevents the external profile from qualifying. The protocol decision covers the workflows named in that file. Collect fault results and independent observations of the running build for the wider release decision.
