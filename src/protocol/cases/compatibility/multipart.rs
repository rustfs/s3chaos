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
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use sha2::{Digest, Sha256};

use crate::protocol::{
    cases::{
        CaseContext,
        authz::{expect_error_class, expect_eventual_ok, expect_eventual_value, expect_s3_error},
    },
    catalog::{
        MULTIPART_CHECKSUM_ERROR_CODES, UPLOAD_PART_CORRUPTED_SHA256_CHECKSUM,
        UPLOAD_PART_MISMATCHED_CHECKSUM_ALGORITHM, UPLOAD_PART_MISSING_DECLARED_CHECKSUM,
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{
            create_multipart_upload, create_multipart_upload_with_checksum, create_s3_bucket,
            mark_multipart_upload_completed, mark_object_prefix_created, plan_object_prefix,
        },
    },
    ports::{
        ProtocolBucketPort, ProtocolChecksumAlgorithm, ProtocolCompatibilityRegressionPort,
        ProtocolCompletedPart, ProtocolMultipartPort, ProtocolObjectPort,
    },
    reporting::ProtocolAssertionClass,
};

pub(super) async fn run_upload(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolMultipartPort + ProtocolObjectPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let key = format!("cases/{case_id}/mymultipart");
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let upload_fixture =
        create_multipart_upload(case_id, &bucket, &key, &bucket_fixture, registry, s3).await?;
    context.current_phase = "assertion".to_string();
    expect_eventual_value(
        context,
        "admin",
        "upload-part-original",
        &bucket,
        Some(&key),
        || {
            s3.upload_part(
                &bucket,
                &key,
                &upload_fixture.upload_id,
                1,
                b"original part with a longer body",
            )
        },
    )
    .await?;
    let replacement = b"replacement";
    let etag = expect_eventual_value(
        context,
        "admin",
        "upload-part-replacement",
        &bucket,
        Some(&key),
        || s3.upload_part(&bucket, &key, &upload_fixture.upload_id, 1, replacement),
    )
    .await?;
    let parts = [ProtocolCompletedPart {
        part_number: 1,
        etag,
    }];
    expect_eventual_ok(
        context,
        "admin",
        "complete-multipart-upload",
        &bucket,
        Some(&key),
        || s3.complete_multipart_upload(&bucket, &key, &upload_fixture.upload_id, &parts),
    )
    .await?;
    expect_eventual_ok(
        context,
        "admin",
        "complete-multipart-upload-idempotent-retry",
        &bucket,
        Some(&key),
        || s3.complete_multipart_upload(&bucket, &key, &upload_fixture.upload_id, &parts),
    )
    .await?;
    mark_multipart_upload_completed(registry, &upload_fixture)?;
    mark_object_prefix_created(registry, &object_fixture)?;
    let body = expect_eventual_value(
        context,
        "admin",
        "get-completed-multipart-object",
        &bucket,
        Some(&key),
        || s3.get_object(&bucket, &key),
    )
    .await?;
    ensure!(
        body == replacement,
        "completed multipart object did not contain exactly the replacement part"
    );

    let aborted_key = format!("cases/{case_id}/aborted");
    let aborted = create_multipart_upload(
        case_id,
        &bucket,
        &aborted_key,
        &bucket_fixture,
        registry,
        s3,
    )
    .await?;
    let etag = expect_eventual_value(
        context,
        "admin",
        "upload-part-before-abort",
        &bucket,
        Some(&aborted_key),
        || s3.upload_part(&bucket, &aborted_key, &aborted.upload_id, 1, b"discarded"),
    )
    .await?;
    let aborted_parts = [ProtocolCompletedPart {
        part_number: 1,
        etag,
    }];
    expect_eventual_ok(
        context,
        "admin",
        "abort-multipart-upload",
        &bucket,
        Some(&aborted_key),
        || s3.abort_multipart_upload(&bucket, &aborted_key, &aborted.upload_id),
    )
    .await?;
    expect_error_class(
        context,
        "admin",
        "complete-multipart-upload-after-abort",
        &bucket,
        Some(&aborted_key),
        ProtocolAssertionClass::NoSuchUpload,
        || s3.complete_multipart_upload(&bucket, &aborted_key, &aborted.upload_id, &aborted_parts),
    )
    .await?;
    expect_s3_error(
        context,
        "admin",
        "get-object-after-multipart-abort",
        &bucket,
        Some(&aborted_key),
        404,
        ProtocolAssertionClass::NoSuchKey,
        &["NoSuchKey"],
        || s3.get_object(&bucket, &aborted_key),
    )
    .await?;
    mark_multipart_upload_completed(registry, &aborted)
}

pub(crate) fn sha256_checksum_base64(payload: &[u8]) -> String {
    BASE64_STANDARD.encode(Sha256::digest(payload))
}

pub(crate) fn corrupted_sha256_checksum_base64(payload: &[u8]) -> String {
    let mut digest = Sha256::digest(payload);
    digest[0] ^= 0xff;
    BASE64_STANDARD.encode(digest)
}

pub(crate) fn crc32_ieee_checksum_base64(payload: &[u8]) -> String {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in payload {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    let checksum = !crc;
    BASE64_STANDARD.encode(checksum.to_be_bytes())
}

/// Regression guard for `rustfs/backlog#3434`:
/// after `CreateMultipartUpload` declares `x-amz-checksum-algorithm: SHA256`, `UploadPart`
/// missing a checksum or presenting a different algorithm or mismatched digest must return
/// HTTP `400 Bad Request` (`InvalidRequest`/`BadDigest`) rather than `500 InternalError`,
/// while a valid SHA256 digest succeeds.
pub(super) async fn run_checksum_enforcement(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolMultipartPort + ProtocolCompatibilityRegressionPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let key = format!("cases/{case_id}/checksummed-multipart");
    let upload_fixture = create_multipart_upload_with_checksum(
        case_id,
        &bucket,
        &key,
        ProtocolChecksumAlgorithm::Sha256,
        &bucket_fixture,
        registry,
        s3,
    )
    .await?;

    let part_body = b"rustfs-declared-multipart-checksum-part-1";
    let wrong_algo_crc32 = crc32_ieee_checksum_base64(part_body);
    let wrong_sha256 = corrupted_sha256_checksum_base64(part_body);
    let valid_sha256 = sha256_checksum_base64(part_body);

    context.current_phase = "assertion".to_string();

    // 1. Missing checksum header must fail with 400 InvalidRequest/BadDigest (never 500).
    expect_s3_error(
        context,
        "admin",
        UPLOAD_PART_MISSING_DECLARED_CHECKSUM,
        &bucket,
        Some(&key),
        400,
        ProtocolAssertionClass::InvalidRequest,
        MULTIPART_CHECKSUM_ERROR_CODES,
        || {
            s3.upload_part_with_explicit_checksum(
                &bucket,
                &key,
                &upload_fixture.upload_id,
                1,
                part_body,
                None,
            )
        },
    )
    .await?;

    // 2. Wrong checksum algorithm (CRC32 when SHA256 was declared) must fail with 400 (never 500).
    expect_s3_error(
        context,
        "admin",
        UPLOAD_PART_MISMATCHED_CHECKSUM_ALGORITHM,
        &bucket,
        Some(&key),
        400,
        ProtocolAssertionClass::InvalidRequest,
        MULTIPART_CHECKSUM_ERROR_CODES,
        || {
            s3.upload_part_with_explicit_checksum(
                &bucket,
                &key,
                &upload_fixture.upload_id,
                1,
                part_body,
                Some((ProtocolChecksumAlgorithm::Crc32, &wrong_algo_crc32)),
            )
        },
    )
    .await?;

    // 3. Mismatched SHA256 digest must fail with 400 BadDigest/InvalidRequest (never 200 or 500).
    expect_s3_error(
        context,
        "admin",
        UPLOAD_PART_CORRUPTED_SHA256_CHECKSUM,
        &bucket,
        Some(&key),
        400,
        ProtocolAssertionClass::BadDigest,
        MULTIPART_CHECKSUM_ERROR_CODES,
        || {
            s3.upload_part_with_explicit_checksum(
                &bucket,
                &key,
                &upload_fixture.upload_id,
                1,
                part_body,
                Some((ProtocolChecksumAlgorithm::Sha256, &wrong_sha256)),
            )
        },
    )
    .await?;

    // 4. Matching SHA256 checksum header succeeds and returns a part ETag.
    let etag = expect_eventual_value(
        context,
        "admin",
        "upload-part-valid-sha256-checksum",
        &bucket,
        Some(&key),
        || {
            s3.upload_part_with_explicit_checksum(
                &bucket,
                &key,
                &upload_fixture.upload_id,
                1,
                part_body,
                Some((ProtocolChecksumAlgorithm::Sha256, &valid_sha256)),
            )
        },
    )
    .await?;
    ensure!(
        !etag.trim().is_empty(),
        "valid checksummed UploadPart returned an empty ETag"
    );

    // Explicitly abort the upload and mark it cleaned in the registry.
    expect_eventual_ok(
        context,
        "admin",
        "abort-checksummed-multipart-upload",
        &bucket,
        Some(&key),
        || s3.abort_multipart_upload(&bucket, &key, &upload_fixture.upload_id),
    )
    .await?;
    mark_multipart_upload_completed(registry, &upload_fixture)?;
    Ok(())
}

const SPARSE_PART2_SIZE: usize = 5 * 1024 * 1024;

fn deterministic_sparse_part_body(size: usize) -> Vec<u8> {
    const PATTERN: &[u8] = b"rustfs-sparse-multipart-part2-pattern-";
    let mut body = Vec::with_capacity(size);
    while body.len() < size {
        let remaining = size - body.len();
        body.extend_from_slice(&PATTERN[..remaining.min(PATTERN.len())]);
    }
    body
}

/// Verifies sparse multipart uploads (`[Part 2, Part 5]`) with a 0-byte tail part and
/// uploaded-part-number `GET`/`HEAD ?partNumber=N` read integrity.
pub(super) async fn run_sparse_tail_part_read(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(
         impl ProtocolBucketPort
         + ProtocolMultipartPort
         + ProtocolObjectPort
         + ProtocolCompatibilityRegressionPort
     ),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let key = format!("cases/{case_id}/sparse-tail-multipart");
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let upload_fixture =
        create_multipart_upload(case_id, &bucket, &key, &bucket_fixture, registry, s3).await?;
    let part2_body = deterministic_sparse_part_body(SPARSE_PART2_SIZE);

    context.current_phase = "assertion".to_string();

    let etag_part2 = expect_eventual_value(
        context,
        "admin",
        "upload-sparse-part-2",
        &bucket,
        Some(&key),
        || s3.upload_part(&bucket, &key, &upload_fixture.upload_id, 2, &part2_body),
    )
    .await?;
    let etag_part5 = expect_eventual_value(
        context,
        "admin",
        "upload-sparse-part-5-zero-byte-tail",
        &bucket,
        Some(&key),
        || s3.upload_part(&bucket, &key, &upload_fixture.upload_id, 5, &[]),
    )
    .await?;

    let parts = [
        ProtocolCompletedPart {
            part_number: 2,
            etag: etag_part2,
        },
        ProtocolCompletedPart {
            part_number: 5,
            etag: etag_part5,
        },
    ];
    expect_eventual_ok(
        context,
        "admin",
        "complete-sparse-multipart-upload",
        &bucket,
        Some(&key),
        || s3.complete_multipart_upload(&bucket, &key, &upload_fixture.upload_id, &parts),
    )
    .await?;
    mark_multipart_upload_completed(registry, &upload_fixture)?;
    mark_object_prefix_created(registry, &object_fixture)?;

    let full_body = expect_eventual_value(
        context,
        "admin",
        "get-sparse-multipart-full-object",
        &bucket,
        Some(&key),
        || s3.get_object(&bucket, &key),
    )
    .await?;
    ensure!(
        full_body == part2_body,
        "full GET on sparse [Part 2, Part 5(0B)] object returned {} bytes instead of exact Part 2 payload",
        full_body.len()
    );

    let expected_part2_range = format!("bytes 0-{}/{}", part2_body.len() - 1, part2_body.len());

    // Uploaded partNumber=2 returns 206 Partial Content with 5 MiB bytes, exact Content-Range,
    // and x-amz-mp-parts-count: 2.
    let head_part2 = expect_eventual_value(
        context,
        "admin",
        "head-sparse-multipart-part-2",
        &bucket,
        Some(&key),
        || s3.head_object_part(&bucket, &key, 2),
    )
    .await?;
    ensure!(
        head_part2.status == 206
            && head_part2.content_length == part2_body.len() as i64
            && head_part2.content_range.as_deref() == Some(expected_part2_range.as_str())
            && head_part2.parts_count == Some(2),
        "HEAD ?partNumber=2 mismatch: status={} len={} content_range={:?} parts_count={:?}",
        head_part2.status,
        head_part2.content_length,
        head_part2.content_range,
        head_part2.parts_count
    );
    let get_part2 = expect_eventual_value(
        context,
        "admin",
        "get-sparse-multipart-part-2",
        &bucket,
        Some(&key),
        || s3.get_object_part(&bucket, &key, 2),
    )
    .await?;
    ensure!(
        get_part2.status == 206
            && get_part2.content_length == part2_body.len() as i64
            && get_part2.content_range.as_deref() == Some(expected_part2_range.as_str())
            && get_part2.parts_count == Some(2)
            && get_part2.body == part2_body,
        "GET ?partNumber=2 mismatch: status={} content_length={} body_len={} content_range={:?} parts_count={:?}",
        get_part2.status,
        get_part2.content_length,
        get_part2.body.len(),
        get_part2.content_range,
        get_part2.parts_count
    );

    // Uploaded 0-byte tail partNumber=5 returns 200 OK, Content-Length: 0, NO Content-Range,
    // and x-amz-mp-parts-count: 2.
    let head_part5 = expect_eventual_value(
        context,
        "admin",
        "head-sparse-multipart-part-5-zero-tail",
        &bucket,
        Some(&key),
        || s3.head_object_part(&bucket, &key, 5),
    )
    .await?;
    ensure!(
        head_part5.status == 200
            && head_part5.content_length == 0
            && head_part5.content_range.is_none()
            && head_part5.parts_count == Some(2),
        "HEAD ?partNumber=5 (0-byte tail) mismatch: status={} len={} content_range={:?} parts_count={:?}",
        head_part5.status,
        head_part5.content_length,
        head_part5.content_range,
        head_part5.parts_count
    );
    let get_part5 = expect_eventual_value(
        context,
        "admin",
        "get-sparse-multipart-part-5-zero-tail",
        &bucket,
        Some(&key),
        || s3.get_object_part(&bucket, &key, 5),
    )
    .await?;
    ensure!(
        get_part5.status == 200
            && get_part5.content_length == 0
            && get_part5.content_range.is_none()
            && get_part5.parts_count == Some(2)
            && get_part5.body.is_empty(),
        "GET ?partNumber=5 (0-byte tail) mismatch: status={} content_length={} body_len={} content_range={:?} parts_count={:?}",
        get_part5.status,
        get_part5.content_length,
        get_part5.body.len(),
        get_part5.content_range,
        get_part5.parts_count
    );

    // Missing part numbers (skipped 1, 3, and out-of-range 999) must be rejected with 4xx.
    for missing_part in [1, 3, 999] {
        let err = match s3.get_object_part(&bucket, &key, missing_part).await {
            Ok(unexpected) => anyhow::bail!(
                "GET ?partNumber={missing_part} unexpectedly succeeded (status={} len={}) for sparse [2, 5] upload",
                unexpected.status,
                unexpected.body.len()
            ),
            Err(error) => error,
        };
        ensure!(
            matches!(err.status, Some(400 | 416))
                && matches!(
                    err.code.as_str(),
                    "InvalidPart"
                        | "InvalidPartNumber"
                        | "InvalidRange"
                        | "InvalidArgument"
                        | "InvalidRequest"
                ),
            "GET ?partNumber={missing_part} returned unexpected error: {err}"
        );
    }

    Ok(())
}
