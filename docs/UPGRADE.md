# Rolling upgrade and persisted data

Use only a four-machine, disposable RustFS deployment approved for a rolling
upgrade. The test runs supplied executables with the caller's environment.
Review both helpers and restrict their access to the designated deployment.
Install `protocol/requirements-data.txt` in Python 3.12. Supply explicit test
credentials through `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
`AWS_SESSION_TOKEN`, and set `AWS_DEFAULT_REGION` (default `us-east-1`),
`S3CHAOS_TABLE_WAREHOUSE` and `S3CHAOS_VECTOR_BUCKET`. The warehouse and vector
bucket must exist. Credentials must permit cluster inventory and fixture setup.

```sh
python -m fault.upgrade --endpoint "$NODE1" --endpoint "$NODE2" \
  --endpoint "$NODE3" --endpoint "$NODE4" \
  --old-sha256 "$OLD_DIGEST" --new-sha256 "$NEW_DIGEST" \
  --identity /path/to/read-builds --transition /path/to/roll-node \
  --output target/upgrade
python -m unittest fault.test_upgrade
```

Use independent, verified SHA256 digests of the extracted RustFS executables.
The inventory command receives no arguments. It must read current process
and machine identities, hash the actual running executables and associate them
with known releases and full Git revisions. Its standard output contains one
JSON document. The structure below shows one entry. Supply four in endpoint
order. Use lowercase hexadecimal for hashes and full Git revisions.

```json
{
  "deployment_id": "<deployment ID from the server>",
  "nodes": [{
    "endpoint": "http://node1:9000",
    "binary_sha256": "<64 hex digits>",
    "commit": "<40 hex digits>",
    "version": "<observed RustFS version>",
    "machine_id": "<stable host identity>",
    "pid": 12345
  }]
}
```

The transition command receives `upgrade N`, in order 1 through 4. It must
switch exactly node N, preserve its drives, wait for the new process to start
and exit zero. Add `--rollback` only for a documented, supported reverse
transition. The helper will then also receive `rollback N` in reverse order.
The default `--timeout 180` applies separately to command and membership
checks. Arrange external supervision for long-running remote actions. A helper
timeout can leave its remote action unfinished. No automatic rollback occurs.

The baseline requires four old binaries. Every checkpoint checks deployment
membership and drives, a distinct stable identity for each host, the exact
expected binary per node, consistent revision and version per binary, and
a changed process ID only on the selected machine. The controller creates
versioned S3, Iceberg and Vectors data on the old release. After the first
change the new node writes another version, appends to the table and updates
the vector ranking. Before and after each switch all four readers verify
versions, snapshot ancestry and historical rows, table UUID, index ARN,
vector values, metadata, filters and distances. An additional bucket receives
continuous checksummed writes and peer reads through surviving nodes.
A complete pair must overlap each helper invocation. Its timing measures
command overlap. Correlate with process logs for the exact outage window.

## Optional persisted access checks

Request `--access iam`, `--access sts` and/or `--access oidc`. Provide a dedicated
policy fixture in `S3CHAOS_UPGRADE_ACCESS_BUCKET`. Set `S3CHAOS_UPGRADE_READ_KEY`
to a readable object of at most 1 MiB, `S3CHAOS_UPGRADE_READ_SHA256` to its
lowercase hexadecimal SHA256, and `S3CHAOS_UPGRADE_DENIED_KEY` to an existing
restricted object. For each chosen actor supply
`S3CHAOS_UPGRADE_<IAM|STS|OIDC>_ACCESS_KEY_ID` and the matching
`_SECRET_ACCESS_KEY`. STS and OIDC also need `_SESSION_TOKEN`. Provision sessions
valid for the whole trial. Each node must return the correct allowed bytes and
403 AccessDenied on the restricted object. These checks measure the continued
authorization of existing credentials. Reissuance and provider configuration
need separate identity tests. Omitted probes are marked `not_run`.

The first output line gives the run directory. Inspect `summary.json`,
`fixture.json` and `requests.jsonl` there. Only a completed sequence with all
data checks and cleanup passing exits zero. A failed checkpoint stops further
switches. Review membership, reconciled state and both cleanup statuses
before resuming any deployment work. Keep the deployment reserved until
external recovery actions are complete.

When a switch or checkpoint fails, `s3_reconciliation` records the triggering
error and each node's verification of every acknowledged version in the
transition bucket before cleanup. A failed history check triggers individual
reads of each recorded version, including those following a failed read.
The independent S3, Iceberg and Vectors fixture uses `reconciliation`.
Both checks retain the original failure.
