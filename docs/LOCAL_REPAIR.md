# Local RustFS shard repair

Run each opt-in trial with the same Python environment as the process recovery suite and a trusted local RustFS executable.

```bash
python -m fault.local_process_recovery --binary "$RUSTFS_BINARY" \
  --scenario shard-repair --output target/local-repair --timeout 180
python -m fault.local_process_recovery --binary "$RUSTFS_BINARY" \
  --scenario shard-corruption --output target/local-repair --timeout 180
python -m fault.local_process_recovery --binary "$RUSTFS_BINARY" \
  --scenario metadata-corruption --output target/local-repair --timeout 180
python -m unittest fault.test_local_repair
```

The worker uses temporary credentials, a loopback endpoint, one RustFS process at a time and four new storage directories in a private temporary directory. The command accepts no storage device, object path or deployment endpoint. The output directory holds evidence only. The process supervisor reports cleanup separately in `result.json`.

## Experiment

The writer creates a versioned bucket and writes two independent random bodies of 4 MiB plus 17 and 18 bytes to the same key. It reads the current object, both explicit versions and the version listing. If the second PUT fails, an independent client checks the first acknowledged version and lists the versions before the worker reports the original failure. Fault injection requires both writes to succeed.

After shutdown the worker maps each acknowledged version ID to its data directory and erasure position in the XL2 metadata. The fixture expects two data shards, two parity shards, a 1 MiB block size and one external `part.1` per version per directory. A different layout stops the trial.

### Single-file loss

`shard-repair` runs three stages on the same two versions.

| Stage | One offline file moved into private isolation |
| --- | --- |
| `current-part` | Current version's data file at erasure index 1 |
| `metadata` | Object `xl.meta` at erasure index 3 |
| `historical-part` | Older version's data file at erasure index 2 |

Before each removal the previous RustFS process must have exited cleanly. The worker checks the exact relative path, ordinary file type, single link, size and SHA-256. It renames the file within the temporary directory, verifies absence at the original path and retains the original separately until cleanup. No original is copied back. Each fault follows a complete verification of the preceding stage.

### Single-bit corruption

Each corruption scenario starts with fresh storage and performs one mutation. `shard-corruption` changes the low bit of byte 4096 in the current version's first data shard. `metadata-corruption` changes the low bit of byte 205 of `xl.meta` on erasure index 3. Before changing this byte the worker verifies it is the first byte of the current version's single part ETag. Offsets are zero-based and specific to this fixture. The recorded checksums remain unchanged inside the damaged file.

The worker isolates the original and checkpoints its digest before installing a same-length damaged copy at the original location. The `absent` field records the brief offline interval before installation. The worker separately saves a damaged control outside the server directories. Both copies are created exclusively and flushed. To check the mutation, the worker reads the installed bytes, reverses the single bit in memory and compares the entire buffer to the isolated original. The `mutation` record contains the offset, old and new byte values, the installation time, and the size, SHA-256 and inode for each copy. The two isolated controls must remain intact through final verification.

### Readback

After readiness, the client gets the latest object, the previous version and the current version by ID, then lists the versions. Every GET must match the acknowledged bytes, ETag, object metadata and version ID. The listing must contain exactly the expected versions and latest flags. SDK retries are disabled. While waiting for repair, the worker repeats complete successful read sequences at 250 ms intervals for up to 20 seconds. A failed read terminates the trial.

### Loss beyond the two-parity limit

After verifying the repaired bytes, `shard-corruption` compares HEAD responses for the latest object and both versions with the original writes. Once RustFS stops, the worker isolates three current-version shards. Both current GETs must fail with `503 SlowDownRead` or a detected short body after a successful response header. A complete response, a missing object or an unrelated transport failure fails the test. An explicit GET of the older version must still match its original digest. The `excess` report retains the isolated file identities, both read errors and the historical read receipt.

## Evidence and limits

The printed path names the aggregate report. Inspect `trials[scenario].steps`. Each fault records the isolated file, process IDs, wall-clock timestamps, HTTP request IDs, read checks and repeated file observations. A successful repair needs a file at the original location with the original length and SHA-256 and an inode distinct from all retained controls. After each clean stop the worker checks all twelve object files against the initial inventory and rechecks every isolated control. A final fresh process reads both versions again with no new fault.

`probes[].elapsed_ns` measures monotonic time from the start of observation after readiness through the file check. It includes client operations and sampling delay. `absent_at_ready` distinguishes files already present at the first check. The first matching observation gives an upper bound on time to visible repair within that observation period. Background work may also trigger repair.

If a corruption read fails or the digest remains wrong at timeout, the worker retains the original error and attempts a stopped-server `failure_snapshot` before scratch cleanup. The saved report retains observations and digests only. These tests cover single-file loss, the three-shard limit check and two specific bit changes on one local erasure set. They leave device I/O errors, simultaneous loss during repair, machine failure and cross-host repair untested. The strict digest check can also reject a differently serialized but logically equivalent metadata file.
