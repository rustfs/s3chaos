// Copyright 2025 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::{Result, ensure};

use crate::protocol::{
    cases::{
        CaseContext,
        authz::{expect_error_class, expect_eventual_ok, expect_eventual_value, expect_s3_error},
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{
            create_multipart_upload, create_s3_bucket, mark_multipart_upload_completed,
            mark_object_prefix_created, plan_object_prefix,
        },
    },
    ports::{
        ProtocolBucketPort, ProtocolCompatibilityRegressionPort, ProtocolCompletedPart,
        ProtocolDeleteObjectEntry, ProtocolListingPort, ProtocolMultipartPort, ProtocolObjectPort,
        ProtocolWritePrecondition,
    },
    reporting::ProtocolAssertionClass,
};

pub(super) async fn run_put_get_delete(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolListingPort + ProtocolObjectPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let key = format!("cases/{case_id}/object");
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    context.current_phase = "assertion".to_string();
    expect_eventual_ok(context, "admin", "put-object", &bucket, Some(&key), || {
        s3.put_object(&bucket, &key, b"bar")
    })
    .await?;
    mark_object_prefix_created(registry, &object_fixture)?;
    let body = expect_eventual_value(context, "admin", "get-object", &bucket, Some(&key), || {
        s3.get_object(&bucket, &key)
    })
    .await?;
    ensure!(
        body == b"bar",
        "object body changed after initial round trip"
    );
    expect_eventual_ok(
        context,
        "admin",
        "update-object",
        &bucket,
        Some(&key),
        || s3.put_object(&bucket, &key, b"soup"),
    )
    .await?;
    let updated = expect_eventual_value(
        context,
        "admin",
        "get-object-after-update",
        &bucket,
        Some(&key),
        || s3.get_object(&bucket, &key),
    )
    .await?;
    ensure!(
        updated == b"soup",
        "object update was not visible to a later read"
    );
    expect_eventual_ok(
        context,
        "admin",
        "delete-object",
        &bucket,
        Some(&key),
        || s3.delete_object(&bucket, &key),
    )
    .await?;
    expect_error_class(
        context,
        "admin",
        "get-object-after-delete",
        &bucket,
        Some(&key),
        ProtocolAssertionClass::NoSuchKey,
        || async { s3.get_object(&bucket, &key).await.map(|_| ()) },
    )
    .await
}

pub(super) async fn run_multi_object_delete(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolListingPort + ProtocolObjectPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let keys = (0..3)
        .map(|index| format!("cases/{case_id}/key{index}"))
        .collect::<Vec<_>>();
    context.current_phase = "assertion".to_string();
    for key in &keys {
        expect_eventual_ok(
            context,
            "admin",
            "put-delete-fixture",
            &bucket,
            Some(key),
            || s3.put_object(&bucket, key, key.as_bytes()),
        )
        .await?;
    }
    mark_object_prefix_created(registry, &object_fixture)?;
    for operation in ["delete-objects", "delete-objects-idempotent-retry"] {
        let mut deleted = expect_eventual_value(context, "admin", operation, &bucket, None, || {
            s3.delete_objects(&bucket, &keys)
        })
        .await?;
        deleted.sort();
        ensure!(
            deleted == keys,
            "{operation} did not report every requested key"
        );
        ensure!(
            s3.list_objects(&bucket).await?.is_empty(),
            "{operation} left objects in the bucket"
        );
    }
    Ok(())
}

fn mismatched_etag(current: &str) -> String {
    const ZERO: &str = "\"00000000000000000000000000000000\"";
    const ALT: &str = "\"11111111111111111111111111111111\"";
    if current.trim() == ZERO {
        ALT.to_string()
    } else {
        ZERO.to_string()
    }
}

pub(super) async fn run_conditional_writes(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(
         impl ProtocolBucketPort
         + ProtocolObjectPort
         + ProtocolMultipartPort
         + ProtocolCompatibilityRegressionPort
     ),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let put_key = format!("cases/{case_id}/conditional-put");
    let mpu_key = format!("cases/{case_id}/conditional-multipart");

    context.current_phase = "assertion".to_string();

    // 1. PutObject with If-None-Match: * succeeds on an absent object.
    let initial_etag = expect_eventual_value(
        context,
        "admin",
        "put-object-if-none-match-create",
        &bucket,
        Some(&put_key),
        || {
            s3.put_object_conditional(
                &bucket,
                &put_key,
                b"conditional-v1",
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
        },
    )
    .await?;
    mark_object_prefix_created(registry, &object_fixture)?;
    let initial_body = expect_eventual_value(
        context,
        "admin",
        "get-object-after-conditional-create",
        &bucket,
        Some(&put_key),
        || s3.get_object(&bucket, &put_key),
    )
    .await?;
    ensure!(
        initial_body == b"conditional-v1",
        "conditional PutObject initial payload mismatch"
    );

    // 2. PutObject with If-None-Match: * fails with 412 PreconditionFailed when key exists
    //    and leaves the stored payload intact.
    expect_s3_error(
        context,
        "admin",
        "put-object-if-none-match-conflict",
        &bucket,
        Some(&put_key),
        412,
        ProtocolAssertionClass::PreconditionFailed,
        &["PreconditionFailed"],
        || {
            s3.put_object_conditional(
                &bucket,
                &put_key,
                b"conditional-clobber",
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
        },
    )
    .await?;
    let intact_after_if_none_match = expect_eventual_value(
        context,
        "admin",
        "get-object-intact-after-if-none-match",
        &bucket,
        Some(&put_key),
        || s3.get_object(&bucket, &put_key),
    )
    .await?;
    ensure!(
        intact_after_if_none_match == b"conditional-v1",
        "rejected If-None-Match PutObject mutated the existing object payload"
    );

    // 3. PutObject with mismatched If-Match fails with 412 PreconditionFailed and preserves body.
    let wrong_etag = ProtocolWritePrecondition::IfMatch(mismatched_etag(&initial_etag));
    expect_s3_error(
        context,
        "admin",
        "put-object-if-match-mismatch",
        &bucket,
        Some(&put_key),
        412,
        ProtocolAssertionClass::PreconditionFailed,
        &["PreconditionFailed"],
        || s3.put_object_conditional(&bucket, &put_key, b"conditional-wrong-etag", &wrong_etag),
    )
    .await?;
    let intact_after_if_match = expect_eventual_value(
        context,
        "admin",
        "get-object-intact-after-if-match",
        &bucket,
        Some(&put_key),
        || s3.get_object(&bucket, &put_key),
    )
    .await?;
    ensure!(
        intact_after_if_match == b"conditional-v1",
        "rejected If-Match PutObject mutated the existing object payload"
    );

    // 4. PutObject with matching If-Match succeeds and updates the payload.
    let matching_put_etag = ProtocolWritePrecondition::IfMatch(initial_etag.clone());
    let _updated_etag = expect_eventual_value(
        context,
        "admin",
        "put-object-if-match-update",
        &bucket,
        Some(&put_key),
        || s3.put_object_conditional(&bucket, &put_key, b"conditional-v2", &matching_put_etag),
    )
    .await?;
    let updated_body = expect_eventual_value(
        context,
        "admin",
        "get-object-after-if-match-update",
        &bucket,
        Some(&put_key),
        || s3.get_object(&bucket, &put_key),
    )
    .await?;
    ensure!(
        updated_body == b"conditional-v2",
        "matching If-Match PutObject update was not visible"
    );

    // 5. CompleteMultipartUpload with If-None-Match: * succeeds on an absent key.
    let create_upload =
        create_multipart_upload(case_id, &bucket, &mpu_key, &bucket_fixture, registry, s3).await?;
    let create_part_etag = s3
        .upload_part(&bucket, &mpu_key, &create_upload.upload_id, 1, b"mpu-v1")
        .await?;
    let create_parts = [ProtocolCompletedPart {
        part_number: 1,
        etag: create_part_etag,
    }];
    let mpu_etag_v1 = expect_eventual_value(
        context,
        "admin",
        "complete-multipart-upload-if-none-match-create",
        &bucket,
        Some(&mpu_key),
        || {
            s3.complete_multipart_upload_conditional(
                &bucket,
                &mpu_key,
                &create_upload.upload_id,
                &create_parts,
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
        },
    )
    .await?;
    mark_multipart_upload_completed(registry, &create_upload)?;
    let mpu_initial_body = expect_eventual_value(
        context,
        "admin",
        "get-multipart-after-conditional-create",
        &bucket,
        Some(&mpu_key),
        || s3.get_object(&bucket, &mpu_key),
    )
    .await?;
    ensure!(
        mpu_initial_body == b"mpu-v1",
        "conditional CompleteMultipartUpload initial payload mismatch"
    );

    // 6. CompleteMultipartUpload with If-None-Match: * fails with 412 when key exists
    //    and leaves payload intact.
    let conflict_upload =
        create_multipart_upload(case_id, &bucket, &mpu_key, &bucket_fixture, registry, s3).await?;
    let conflict_part_etag = s3
        .upload_part(
            &bucket,
            &mpu_key,
            &conflict_upload.upload_id,
            1,
            b"mpu-clobber",
        )
        .await?;
    let conflict_parts = [ProtocolCompletedPart {
        part_number: 1,
        etag: conflict_part_etag,
    }];
    expect_s3_error(
        context,
        "admin",
        "complete-multipart-upload-if-none-match-conflict",
        &bucket,
        Some(&mpu_key),
        412,
        ProtocolAssertionClass::PreconditionFailed,
        &["PreconditionFailed"],
        || {
            s3.complete_multipart_upload_conditional(
                &bucket,
                &mpu_key,
                &conflict_upload.upload_id,
                &conflict_parts,
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
        },
    )
    .await?;
    let mpu_intact_after_if_none_match = expect_eventual_value(
        context,
        "admin",
        "get-multipart-intact-after-if-none-match",
        &bucket,
        Some(&mpu_key),
        || s3.get_object(&bucket, &mpu_key),
    )
    .await?;
    ensure!(
        mpu_intact_after_if_none_match == b"mpu-v1",
        "rejected If-None-Match CompleteMultipartUpload mutated the existing object"
    );
    match s3
        .abort_multipart_upload(&bucket, &mpu_key, &conflict_upload.upload_id)
        .await
    {
        Ok(()) => {}
        Err(error) if error.code == "NoSuchUpload" => {}
        Err(error) => return Err(error.into()),
    }
    mark_multipart_upload_completed(registry, &conflict_upload)?;

    // 7. CompleteMultipartUpload with mismatched If-Match fails with 412 and leaves payload intact.
    let mismatch_upload =
        create_multipart_upload(case_id, &bucket, &mpu_key, &bucket_fixture, registry, s3).await?;
    let mismatch_part_etag = s3
        .upload_part(
            &bucket,
            &mpu_key,
            &mismatch_upload.upload_id,
            1,
            b"mpu-wrong-etag",
        )
        .await?;
    let mismatch_parts = [ProtocolCompletedPart {
        part_number: 1,
        etag: mismatch_part_etag,
    }];
    let wrong_mpu_etag = ProtocolWritePrecondition::IfMatch(mismatched_etag(&mpu_etag_v1));
    expect_s3_error(
        context,
        "admin",
        "complete-multipart-upload-if-match-mismatch",
        &bucket,
        Some(&mpu_key),
        412,
        ProtocolAssertionClass::PreconditionFailed,
        &["PreconditionFailed"],
        || {
            s3.complete_multipart_upload_conditional(
                &bucket,
                &mpu_key,
                &mismatch_upload.upload_id,
                &mismatch_parts,
                &wrong_mpu_etag,
            )
        },
    )
    .await?;
    let mpu_intact_after_if_match = expect_eventual_value(
        context,
        "admin",
        "get-multipart-intact-after-if-match",
        &bucket,
        Some(&mpu_key),
        || s3.get_object(&bucket, &mpu_key),
    )
    .await?;
    ensure!(
        mpu_intact_after_if_match == b"mpu-v1",
        "rejected If-Match CompleteMultipartUpload mutated the existing object"
    );
    match s3
        .abort_multipart_upload(&bucket, &mpu_key, &mismatch_upload.upload_id)
        .await
    {
        Ok(()) => {}
        Err(error) if error.code == "NoSuchUpload" => {}
        Err(error) => return Err(error.into()),
    }
    mark_multipart_upload_completed(registry, &mismatch_upload)?;

    // 8. CompleteMultipartUpload with matching If-Match succeeds and replaces the object.
    let update_upload =
        create_multipart_upload(case_id, &bucket, &mpu_key, &bucket_fixture, registry, s3).await?;
    let update_part_etag = s3
        .upload_part(&bucket, &mpu_key, &update_upload.upload_id, 1, b"mpu-v2")
        .await?;
    let update_parts = [ProtocolCompletedPart {
        part_number: 1,
        etag: update_part_etag,
    }];
    let matching_mpu_etag = ProtocolWritePrecondition::IfMatch(mpu_etag_v1.clone());
    let _mpu_etag_v2 = expect_eventual_value(
        context,
        "admin",
        "complete-multipart-upload-if-match-update",
        &bucket,
        Some(&mpu_key),
        || {
            s3.complete_multipart_upload_conditional(
                &bucket,
                &mpu_key,
                &update_upload.upload_id,
                &update_parts,
                &matching_mpu_etag,
            )
        },
    )
    .await?;
    mark_multipart_upload_completed(registry, &update_upload)?;
    let mpu_updated_body = expect_eventual_value(
        context,
        "admin",
        "get-multipart-after-if-match-update",
        &bucket,
        Some(&mpu_key),
        || s3.get_object(&bucket, &mpu_key),
    )
    .await?;
    ensure!(
        mpu_updated_body == b"mpu-v2",
        "matching If-Match CompleteMultipartUpload update was not visible"
    );
    Ok(())
}

/// Verifies `DeleteObjects` per-object `<LastModifiedTime>` and `<Size>` preconditions:
/// mismatched entries must be reported as `PreconditionFailed` and leave their objects intact,
/// while matching preconditions delete the targeted objects.
pub(super) async fn run_delete_objects_preconditions(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolObjectPort + ProtocolCompatibilityRegressionPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let key_a = format!("cases/{case_id}/delete-precond-a");
    let key_b = format!("cases/{case_id}/delete-precond-b");
    let body_a = b"alpha-precondition-v1";
    let body_b = b"beta-precondition-payload-v1";

    context.current_phase = "assertion".to_string();
    expect_eventual_ok(
        context,
        "admin",
        "put-precond-object-a",
        &bucket,
        Some(&key_a),
        || s3.put_object(&bucket, &key_a, body_a),
    )
    .await?;
    mark_object_prefix_created(registry, &object_fixture)?;
    expect_eventual_ok(
        context,
        "admin",
        "put-precond-object-b",
        &bucket,
        Some(&key_b),
        || s3.put_object(&bucket, &key_b, body_b),
    )
    .await?;

    let meta_a = expect_eventual_value(
        context,
        "admin",
        "head-precond-object-a",
        &bucket,
        Some(&key_a),
        || s3.head_object_metadata(&bucket, &key_a),
    )
    .await?;
    let meta_b = expect_eventual_value(
        context,
        "admin",
        "head-precond-object-b",
        &bucket,
        Some(&key_b),
        || s3.head_object_metadata(&bucket, &key_b),
    )
    .await?;
    ensure!(
        meta_a.size == body_a.len() as i64 && meta_b.size == body_b.len() as i64,
        "HeadObject metadata sizes ({}, {}) did not match uploaded payloads",
        meta_a.size,
        meta_b.size
    );

    // 1. Batch where key_a mismatches LastModifiedTime and key_b mismatches Size:
    //    both must fail with PreconditionFailed and both objects must remain intact.
    let mismatch_entries = vec![
        ProtocolDeleteObjectEntry {
            key: key_a.clone(),
            etag: None,
            last_modified: Some(meta_a.last_modified.saturating_sub_secs(3600)),
            size: Some(meta_a.size),
        },
        ProtocolDeleteObjectEntry {
            key: key_b.clone(),
            etag: None,
            last_modified: Some(meta_b.last_modified),
            size: Some(meta_b.size + 1),
        },
    ];
    let mismatch_result = expect_eventual_value(
        context,
        "admin",
        "delete-objects-preconditions-all-mismatch",
        &bucket,
        None,
        || s3.delete_objects_conditional(&bucket, &mismatch_entries),
    )
    .await?;
    ensure_delete_batch_preconditions(
        &mismatch_result,
        &[],
        &[key_a.as_str(), key_b.as_str()],
        "all-mismatch conditional DeleteObjects",
    )?;

    let preserved_a = expect_eventual_value(
        context,
        "admin",
        "get-precond-object-a-preserved",
        &bucket,
        Some(&key_a),
        || s3.get_object(&bucket, &key_a),
    )
    .await?;
    let preserved_b = expect_eventual_value(
        context,
        "admin",
        "get-precond-object-b-preserved",
        &bucket,
        Some(&key_b),
        || s3.get_object(&bucket, &key_b),
    )
    .await?;
    ensure!(
        preserved_a == body_a && preserved_b == body_b,
        "rejected conditional DeleteObjects mutated or corrupted preserved objects"
    );

    // 2. Mixed batch: key_a matches both LastModifiedTime & Size (deleted),
    //    while key_b mismatches both (PreconditionFailed and preserved).
    let mixed_entries = vec![
        ProtocolDeleteObjectEntry {
            key: key_a.clone(),
            etag: None,
            last_modified: Some(meta_a.last_modified),
            size: Some(meta_a.size),
        },
        ProtocolDeleteObjectEntry {
            key: key_b.clone(),
            etag: None,
            last_modified: Some(meta_b.last_modified.saturating_add_secs(3600)),
            size: Some(meta_b.size + 7),
        },
    ];
    let mixed_result = expect_eventual_value(
        context,
        "admin",
        "delete-objects-preconditions-mixed",
        &bucket,
        None,
        || s3.delete_objects_conditional(&bucket, &mixed_entries),
    )
    .await?;
    ensure_delete_batch_preconditions(
        &mixed_result,
        &[key_a.as_str()],
        &[key_b.as_str()],
        "mixed conditional DeleteObjects",
    )?;
    expect_error_class(
        context,
        "admin",
        "get-precond-object-a-after-matching-delete",
        &bucket,
        Some(&key_a),
        ProtocolAssertionClass::NoSuchKey,
        || async { s3.get_object(&bucket, &key_a).await.map(|_| ()) },
    )
    .await?;
    let still_preserved_b = expect_eventual_value(
        context,
        "admin",
        "get-precond-object-b-still-preserved",
        &bucket,
        Some(&key_b),
        || s3.get_object(&bucket, &key_b),
    )
    .await?;
    ensure!(
        still_preserved_b == body_b,
        "mixed conditional DeleteObjects did not preserve {key_b}"
    );

    // 3. Final matching delete for key_b removes it cleanly.
    let final_entries = vec![ProtocolDeleteObjectEntry {
        key: key_b.clone(),
        etag: None,
        last_modified: Some(meta_b.last_modified),
        size: Some(meta_b.size),
    }];
    let final_result = expect_eventual_value(
        context,
        "admin",
        "delete-objects-preconditions-final-match",
        &bucket,
        None,
        || s3.delete_objects_conditional(&bucket, &final_entries),
    )
    .await?;
    ensure_delete_batch_preconditions(
        &final_result,
        &[key_b.as_str()],
        &[],
        "final matching conditional DeleteObjects",
    )?;
    expect_error_class(
        context,
        "admin",
        "get-precond-object-b-after-matching-delete",
        &bucket,
        Some(&key_b),
        ProtocolAssertionClass::NoSuchKey,
        || async { s3.get_object(&bucket, &key_b).await.map(|_| ()) },
    )
    .await
}

fn ensure_delete_batch_preconditions(
    result: &crate::protocol::ports::ProtocolDeleteObjectsResult,
    expected_deleted: &[&str],
    expected_precondition_failed: &[&str],
    context_label: &str,
) -> Result<()> {
    let mut actual_deleted: Vec<&str> = result.deleted.iter().map(String::as_str).collect();
    actual_deleted.sort_unstable();
    let mut want_deleted = expected_deleted.to_vec();
    want_deleted.sort_unstable();
    ensure!(
        actual_deleted == want_deleted,
        "{context_label}: DeleteObjects Deleted mismatch: expected {want_deleted:?}, got {actual_deleted:?}"
    );
    let mut actual_errors: Vec<(&str, &str)> = result
        .errors
        .iter()
        .map(|err| (err.key.as_str(), err.code.as_str()))
        .collect();
    actual_errors.sort_unstable();
    let mut want_errors: Vec<(&str, &str)> = expected_precondition_failed
        .iter()
        .map(|key| (*key, "PreconditionFailed"))
        .collect();
    want_errors.sort_unstable();
    ensure!(
        actual_errors == want_errors,
        "{context_label}: DeleteObjects Errors mismatch: expected {want_errors:?}, got {actual_errors:?}"
    );
    Ok(())
}
