// Copyright 2026 RustFS Team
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

//! Unversioned S3 Express on-disk layout inspector.
//!
//! Existing `on_disk_bitrot.rs` and `xl2_inspector::inspect_xl_meta` require an
//! explicit non-null version UUID. S3 Express directory buckets are strictly
//! unversioned and store each segment directly in ECStore at:
//! `.rustfs.sys/__rustfs_dir_internal__/<bucket_instance_id>/<object_id>/seg-<segment_id:05>/<attempt_id>/xl.meta`
//! with non-inline EC shard files alongside each segment's `xl.meta`.
//!
//! This inspector binds `(bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof)`,
//! validates `format.json` drive identity and per-segment unversioned XL2 metadata,
//! accounts for AEAD encryption overhead (`ciphertext_bytes >= logical_length`),
//! and fails closed immediately on any unknown layout profile, unrelated object path,
//! explicit non-null version ID, or unsafe shard path.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

use crate::fault::xl2_inspector::{
    OFFLINE_XL2_INSPECTOR_REVISION, Xl2FormatProfile, Xl2ObjectVersionLayout,
    inspect_unversioned_xl_meta, validate_format_json_drive,
};

pub const EXPRESS_INSPECTOR_REVISION: &str = "express-unversioned-v2";
pub const EXPRESS_INTERNAL_NAMESPACE_PREFIX: &str = "__rustfs_dir_internal__";
pub const EXPRESS_INTERNAL_ROOT: &str = ".rustfs.sys/__rustfs_dir_internal__";
/// Minimum logical object size that guarantees non-inline EC shard storage on disk.
pub const EXPRESS_NON_INLINE_THRESHOLD_BYTES: u64 = 64 * 1024;
const MAX_EXPRESS_SEGMENTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressLayoutKind {
    RustfsInternalSegmentsXl2V1,
}

impl ExpressLayoutKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustfsInternalSegmentsXl2V1 => "rustfs-internal-segments-xl2-v1",
        }
    }
}

/// Cryptographic and placement proof binding an unversioned S3 Express object
/// generation to specific physical erasure shards on a verified drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressShardProof {
    pub deployment_id: String,
    pub pool_uuid: String,
    pub availability_zone: String,
    pub set_index: u32,
    pub erasure_data_shards: u32,
    pub erasure_parity_shards: u32,
    pub erasure_index: u32,
    pub segment_count: u32,
    pub logical_length: u64,
    pub manifest_sha256: String,
    pub expected_object_sha256: String,
    pub expected_crc64nvme: String,
}

impl ExpressShardProof {
    pub fn validate(&self) -> Result<()> {
        validate_non_nil_uuid(&self.deployment_id, "deploymentId")?;
        validate_non_nil_uuid(&self.pool_uuid, "poolUuid")?;
        ensure!(
            !self.availability_zone.trim().is_empty(),
            "express shard proof availabilityZone must not be empty"
        );
        ensure!(
            self.erasure_data_shards > 0
                && self.erasure_parity_shards > 0
                && self.erasure_data_shards >= self.erasure_parity_shards,
            "express shard proof has invalid erasure geometry ({}/{})",
            self.erasure_data_shards,
            self.erasure_parity_shards
        );
        let width = self
            .erasure_data_shards
            .checked_add(self.erasure_parity_shards)
            .context("express shard proof erasure width overflow")?;
        ensure!(
            self.erasure_index >= 1 && self.erasure_index <= width,
            "express shard proof erasureIndex {} out of range 1..={width}",
            self.erasure_index
        );
        ensure!(
            self.segment_count >= 1 && self.segment_count as usize <= MAX_EXPRESS_SEGMENTS,
            "express shard proof segmentCount {} out of range 1..={MAX_EXPRESS_SEGMENTS}",
            self.segment_count
        );
        ensure!(
            self.logical_length > 0,
            "express shard proof logicalLength must be positive for non-inline shard inspection"
        );
        validate_sha256_hex(&self.manifest_sha256, "manifestSha256")?;
        validate_sha256_hex(&self.expected_object_sha256, "expectedObjectSha256")?;
        ensure!(
            !self.expected_crc64nvme.trim().is_empty(),
            "express shard proof expectedCrc64nvme must not be empty"
        );
        Ok(())
    }

    pub fn total_shards(&self) -> u32 {
        self.erasure_data_shards
            .saturating_add(self.erasure_parity_shards)
    }

    /// Number of corrupted shards that exceeds erasure parity and MUST trigger
    /// an explicit read error rather than returning silent garbage.
    pub fn exceed_parity_shard_count(&self) -> Result<u32> {
        let count = self
            .erasure_parity_shards
            .checked_add(1)
            .context("exceed-parity shard count overflow")?;
        ensure!(
            count <= self.total_shards(),
            "cannot exceed parity ({}) within total width ({})",
            self.erasure_parity_shards,
            self.total_shards()
        );
        Ok(count)
    }
}

/// Five-tuple physical coordinates required to locate an unversioned directory
/// bucket object on disk without relying on a version UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressObjectLocator {
    pub bucket: String,
    pub object_key: String,
    pub bucket_instance_id: String,
    pub object_id: String,
    pub content_gen: u64,
    pub drive_uuid: String,
    pub shard_proof: ExpressShardProof,
}

impl ExpressObjectLocator {
    pub fn validate(&self) -> Result<()> {
        crate::protocol::clients::s3_express::parse_directory_bucket_zone(&self.bucket)?;
        ensure!(
            !self.object_key.is_empty() && !self.object_key.ends_with('/'),
            "express object locator key {:?} must be non-empty and not a directory marker",
            self.object_key
        );
        validate_non_nil_uuid(&self.bucket_instance_id, "bucketInstanceId")?;
        validate_non_nil_uuid(&self.object_id, "objectId")?;
        ensure!(
            self.content_gen > 0,
            "express object locator contentGen must be > 0"
        );
        validate_non_nil_uuid(&self.drive_uuid, "driveUuid")?;
        self.shard_proof.validate()?;
        Ok(())
    }
}

/// Read-only resolver output for CHAOS-06. RUSTFS_EXPRESS_LOCATE_CMD must
/// resolve S3CHAOS_BUCKET/S3CHAOS_KEY from the committed directory index on
/// S3CHAOS_NODE, independently of the runner's disk inspection. Return one
/// JSON object with rawEtag, segmentAttemptIds ordered by segment ID (0, 1),
/// and drives (parity + 1 ExpressObjectLocator records, each with its own
/// drive UUID, erasure index and manifestSha256). Never infer the object from
/// a count of xl.meta files on a drive.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ExpressBitrotPlacement {
    raw_etag: String,
    pub segment_attempt_ids: [String; 2],
    pub drives: Vec<ExpressObjectLocator>,
}

impl ExpressBitrotPlacement {
    pub fn validate_for_write(
        &self,
        bucket: &str,
        key: &str,
        etag: &str,
        payload: &[u8],
    ) -> Result<()> {
        use crate::protocol::clients::s3_express::{
            crc64nvme_base64, parse_directory_bucket_zone, sha256_hex,
        };

        let first = self
            .drives
            .first()
            .context("CHAOS-06 missing drive proof")?;
        let proof = &first.shard_proof;
        ensure!(
            !etag.trim().is_empty()
                && self.raw_etag == etag
                && first.bucket == bucket
                && first.object_key == key
                && proof.availability_zone == parse_directory_bucket_zone(bucket)?
                && proof.logical_length == payload.len() as u64
                && proof.expected_object_sha256 == sha256_hex(payload)
                && proof.expected_crc64nvme == crc64nvme_base64(payload)
                && proof.segment_count == 2,
            "CHAOS-06 resolver did not identify the committed probe"
        );
        ensure!(
            self.drives.len() == proof.exceed_parity_shard_count()? as usize,
            "CHAOS-06 requires exactly parity + 1 drive proofs"
        );
        for attempt in &self.segment_attempt_ids {
            validate_non_nil_uuid(attempt, "attemptId")?;
        }
        let mut drives = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for locator in &self.drives {
            locator.validate()?;
            let shard = &locator.shard_proof;
            ensure!(
                drives.insert(Uuid::parse_str(&locator.drive_uuid)?)
                    && positions.insert(shard.erasure_index),
                "CHAOS-06 duplicate drive or erasure position"
            );
            // Only these three fields may differ across the same object's set.
            let mut expected = first.clone();
            expected.drive_uuid.clone_from(&locator.drive_uuid);
            expected.shard_proof.erasure_index = shard.erasure_index;
            expected
                .shard_proof
                .manifest_sha256
                .clone_from(&shard.manifest_sha256);
            ensure!(
                locator == &expected,
                "CHAOS-06 conflicting object generation or placement across drives"
            );
        }
        Ok(())
    }
}

pub(super) struct BitrotObservation {
    pub baseline: String,
    pub observed: String,
    pub activated_at_ms: u64,
    pub expires_at_ms: u64,
}

/// A watchdog may restore the first drive while later faults are still arming.
/// All targeted shards must have changed and share the entire read window.
pub(super) fn verify_bitrot_window(
    observations: &[BitrotObservation],
    expected: usize,
    started: u64,
    finished: u64,
) -> Result<()> {
    ensure!(
        expected > 0 && observations.len() == expected && started <= finished,
        "CHAOS-06 incomplete fault observations or non-monotonic read window"
    );
    for observation in observations {
        ensure!(
            observation.baseline != observation.observed,
            "CHAOS-06 targeted shard digest did not change"
        );
        ensure!(
            observation.activated_at_ms <= started && finished < observation.expires_at_ms,
            "CHAOS-06 lease does not span the entire object read"
        );
    }
    Ok(())
}

pub(super) fn is_bitrot_read_rejection(status: Option<u16>, code: &str) -> bool {
    matches!(status, Some(500 | 503))
        && matches!(
            code.to_ascii_lowercase().as_str(),
            "xminioreadquorum" | "xrustfsreadquorum" | "readquorum" | "bitrot" | "bitrotdetected"
        )
}

/// Per-segment unversioned `xl.meta` payload read from RustFS's internal Express
/// segment directory on a verified drive.
#[derive(Debug, Clone, Copy)]
pub struct ExpressSegmentXl2Entry<'a> {
    pub segment_id: u32,
    pub attempt_id: &'a str,
    pub relative_xl_meta_path: &'a str,
    pub xl_meta_bytes: &'a [u8],
}

/// Verified, fail-closed shard targeting result for an unversioned directory
/// bucket object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpressLocatedShards {
    pub inspector_revision: String,
    pub layout_kind: ExpressLayoutKind,
    pub bucket_instance_id: String,
    pub object_id: String,
    pub content_gen: u64,
    pub drive_uuid: String,
    pub erasure_data_shards: u32,
    pub erasure_parity_shards: u32,
    pub erasure_index: u32,
    pub logical_length: u64,
    pub ciphertext_bytes: u64,
    pub relative_shard_paths: Vec<String>,
    pub xl2_layouts_by_segment: BTreeMap<u32, Xl2ObjectVersionLayout>,
}

impl ExpressLocatedShards {
    pub fn primary_shard_path(&self) -> Result<&str> {
        self.relative_shard_paths
            .first()
            .map(String::as_str)
            .context("located express object has no non-inline shard path")
    }
}

/// Returns the canonical RustFS internal physical segment directory relative to
/// the drive mount root:
/// `.rustfs.sys/__rustfs_dir_internal__/<bucket_instance_id>/<object_id>/seg-<segment_id:05>/<attempt_id>`.
pub fn expected_segment_dir(
    bucket_instance_id: &str,
    object_id: &str,
    segment_id: u32,
    attempt_id: &str,
) -> Result<String> {
    validate_non_nil_uuid(bucket_instance_id, "bucketInstanceId")?;
    validate_non_nil_uuid(object_id, "objectId")?;
    ensure!(
        (segment_id as usize) < MAX_EXPRESS_SEGMENTS,
        "express segment_id {segment_id} out of range 0..{MAX_EXPRESS_SEGMENTS}"
    );
    validate_non_nil_uuid(attempt_id, "attemptId")?;
    Ok(format!(
        "{EXPRESS_INTERNAL_ROOT}/{bucket_instance_id}/{object_id}/seg-{segment_id:05}/{attempt_id}"
    ))
}

/// Returns the canonical RustFS internal segment `xl.meta` path relative to the
/// drive mount root.
pub fn expected_segment_xl_meta_path(
    bucket_instance_id: &str,
    object_id: &str,
    segment_id: u32,
    attempt_id: &str,
) -> Result<String> {
    let dir = expected_segment_dir(bucket_instance_id, object_id, segment_id, attempt_id)?;
    Ok(format!("{dir}/xl.meta"))
}

/// Parses and strictly validates a drive-relative internal Express segment
/// `xl.meta` path, returning `(bucket_instance_id, object_id, segment_id, attempt_id)`.
pub fn parse_internal_segment_xl_meta_path(
    relative_path: &str,
) -> Result<(String, String, u32, String)> {
    validate_relative_shard_path(relative_path)?;
    let parts: Vec<&str> = relative_path.split('/').collect();
    ensure!(
        parts.len() == 7
            && parts[0] == ".rustfs.sys"
            && parts[1] == EXPRESS_INTERNAL_NAMESPACE_PREFIX
            && parts[6] == "xl.meta",
        "path {relative_path:?} does not match RustFS internal Express segment layout \
         '.rustfs.sys/__rustfs_dir_internal__/<bucket_instance_id>/<object_id>/seg-<id:05>/<attempt_id>/xl.meta'; stopping cleanly"
    );
    let bucket_instance_id = parts[2];
    let object_id = parts[3];
    let seg_part = parts[4];
    let attempt_id = parts[5];
    validate_non_nil_uuid(bucket_instance_id, "bucketInstanceId")?;
    validate_non_nil_uuid(object_id, "objectId")?;
    validate_non_nil_uuid(attempt_id, "attemptId")?;
    let seg_digits = seg_part.strip_prefix("seg-").with_context(|| {
        format!("segment component {seg_part:?} in {relative_path:?} must start with 'seg-'")
    })?;
    ensure!(
        seg_digits.len() == 5 && seg_digits.bytes().all(|b| b.is_ascii_digit()),
        "segment component {seg_part:?} must use zero-padded 5-digit formatting (seg-00000)"
    );
    let segment_id: u32 = seg_digits
        .parse()
        .with_context(|| format!("invalid segment number in {seg_part:?}"))?;
    ensure!(
        (segment_id as usize) < MAX_EXPRESS_SEGMENTS,
        "segment id {segment_id} out of range 0..{MAX_EXPRESS_SEGMENTS}"
    );
    Ok((
        bucket_instance_id.to_string(),
        object_id.to_string(),
        segment_id,
        attempt_id.to_string(),
    ))
}

/// Computes the deterministic canonical SHA-256 digest committing to the exact
/// set of per-segment `xl.meta` files observed on a drive.
pub fn compute_segments_manifest_sha256(segments: &[ExpressSegmentXl2Entry<'_>]) -> String {
    let mut ordered: Vec<&ExpressSegmentXl2Entry<'_>> = segments.iter().collect();
    ordered.sort_by_key(|entry| (entry.segment_id, entry.relative_xl_meta_path));
    let mut hasher = Sha256::new();
    for entry in ordered {
        hasher.update(entry.segment_id.to_be_bytes());
        hasher.update(b":");
        hasher.update(entry.relative_xl_meta_path.as_bytes());
        hasher.update(b":");
        hasher.update((entry.xl_meta_bytes.len() as u64).to_be_bytes());
        hasher.update(entry.xl_meta_bytes);
    }
    hex::encode(hasher.finalize())
}

/// Locates non-inline EC shard files for an unversioned S3 Express object by
/// `(bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof)`
/// strictly under RustFS's internal segment path layout:
/// `.rustfs.sys/__rustfs_dir_internal__/<bucket_instance_id>/<object_id>/seg-<segment_id:05>/<attempt_id>/xl.meta`.
///
/// Fails closed immediately if:
/// - `format.json` does not match `deployment_id` + `drive_uuid`
/// - any segment path deviates from the exact RustFS internal segment path
/// - any segment belongs to a different `(bucket_instance_id, object_id)`
/// - segment IDs are missing, duplicate, or out of sequence
/// - aggregate `manifest_sha256` disagrees with `shard_proof.manifest_sha256`
/// - any segment `xl.meta` uses an unknown XL2 profile, non-null version ID,
///   inline-only payload, or mismatched erasure geometry
/// - total ciphertext shard bytes are less than `logical_length`
pub fn locate_unversioned_express_shards(
    locator: &ExpressObjectLocator,
    format_json_bytes: &[u8],
    segments: &[ExpressSegmentXl2Entry<'_>],
) -> Result<ExpressLocatedShards> {
    locator.validate()?;
    validate_format_json_drive(
        format_json_bytes,
        &locator.shard_proof.deployment_id,
        &locator.drive_uuid,
    )
    .context("express on-disk inspector rejected drive identity from format.json")?;

    ensure!(
        !segments.is_empty() && segments.len() == locator.shard_proof.segment_count as usize,
        "expected {} Express segment xl.meta files on drive {}, found {}; stopping cleanly",
        locator.shard_proof.segment_count,
        locator.drive_uuid,
        segments.len()
    );

    let observed_manifest_sha = compute_segments_manifest_sha256(segments);
    ensure!(
        observed_manifest_sha == locator.shard_proof.manifest_sha256,
        "express segment manifest SHA-256 mismatch: expected {}, observed {}",
        locator.shard_proof.manifest_sha256,
        observed_manifest_sha
    );

    let mut ordered: Vec<&ExpressSegmentXl2Entry<'_>> = segments.iter().collect();
    ordered.sort_by_key(|entry| entry.segment_id);

    let mut seen_segments = BTreeSet::new();
    let mut relative_shard_paths = Vec::new();
    let mut xl2_layouts_by_segment = BTreeMap::new();
    let mut total_ciphertext_bytes = 0u64;

    for (expected_idx, entry) in ordered.into_iter().enumerate() {
        let expected_segment_id = expected_idx as u32;
        ensure!(
            entry.segment_id == expected_segment_id && seen_segments.insert(entry.segment_id),
            "express segments must be contiguous 0..{}; found unexpected segment_id {}",
            locator.shard_proof.segment_count,
            entry.segment_id
        );
        let (parsed_bucket_instance, parsed_object_id, parsed_seg_id, parsed_attempt) =
            parse_internal_segment_xl_meta_path(entry.relative_xl_meta_path)?;
        ensure!(
            parsed_bucket_instance == locator.bucket_instance_id
                && parsed_object_id == locator.object_id
                && parsed_seg_id == entry.segment_id
                && parsed_attempt == entry.attempt_id,
            "segment path {:?} disagrees with verified Express coordinates ({}/{}/seg-{:05}/{}); stopping cleanly",
            entry.relative_xl_meta_path,
            locator.bucket_instance_id,
            locator.object_id,
            entry.segment_id,
            entry.attempt_id
        );
        let expected_meta_path = expected_segment_xl_meta_path(
            &locator.bucket_instance_id,
            &locator.object_id,
            entry.segment_id,
            entry.attempt_id,
        )?;
        ensure!(
            entry.relative_xl_meta_path == expected_meta_path,
            "segment path {:?} did not match exact canonical path {:?}; stopping cleanly",
            entry.relative_xl_meta_path,
            expected_meta_path
        );

        let xl2 = inspect_unversioned_xl_meta(entry.xl_meta_bytes).with_context(|| {
            format!(
                "unknown or unsupported unversioned XL2 layout in {}; stopping cleanly",
                entry.relative_xl_meta_path
            )
        })?;
        ensure!(
            xl2.profile == Xl2FormatProfile::LATEST_RUSTFS
                && xl2.inspector_revision == OFFLINE_XL2_INSPECTOR_REVISION,
            "unknown XL2 layout profile in {}; stopping cleanly",
            entry.relative_xl_meta_path
        );
        ensure!(
            xl2.erasure_data_shards == locator.shard_proof.erasure_data_shards
                && xl2.erasure_parity_shards == locator.shard_proof.erasure_parity_shards
                && xl2.erasure_index == locator.shard_proof.erasure_index,
            "segment {} XL2 erasure geometry ({}/{} idx {}) disagrees with shard proof ({}/{} idx {})",
            entry.segment_id,
            xl2.erasure_data_shards,
            xl2.erasure_parity_shards,
            xl2.erasure_index,
            locator.shard_proof.erasure_data_shards,
            locator.shard_proof.erasure_parity_shards,
            locator.shard_proof.erasure_index
        );
        let seg_dir = expected_segment_dir(
            &locator.bucket_instance_id,
            &locator.object_id,
            entry.segment_id,
            entry.attempt_id,
        )?;
        let seg_ciphertext_bytes: u64 = xl2.part_sizes.iter().copied().sum();
        ensure!(
            seg_ciphertext_bytes > 0 && !xl2.relative_part_paths.is_empty(),
            "segment {} has no non-inline EC shard bytes on disk",
            entry.segment_id
        );
        total_ciphertext_bytes = total_ciphertext_bytes
            .checked_add(seg_ciphertext_bytes)
            .context("express ciphertext byte sum overflow")?;

        for part_rel in &xl2.relative_part_paths {
            validate_relative_shard_path(part_rel)?;
            let full_rel = format!("{seg_dir}/{part_rel}");
            validate_relative_shard_path(&full_rel)?;
            relative_shard_paths.push(full_rel);
        }
        xl2_layouts_by_segment.insert(entry.segment_id, xl2);
    }

    // Encrypted ECStore segments include AEAD nonce/tag framing so on-disk
    // ciphertext length is >= plaintext logical_length, never smaller.
    ensure!(
        total_ciphertext_bytes >= locator.shard_proof.logical_length,
        "express segment ciphertext sum ({total_ciphertext_bytes}) is smaller than logical_length ({}); refusing suspect layout",
        locator.shard_proof.logical_length
    );
    ensure!(
        !relative_shard_paths.is_empty(),
        "express object has no non-inline shard paths to target"
    );

    Ok(ExpressLocatedShards {
        inspector_revision: EXPRESS_INSPECTOR_REVISION.to_string(),
        layout_kind: ExpressLayoutKind::RustfsInternalSegmentsXl2V1,
        bucket_instance_id: locator.bucket_instance_id.clone(),
        object_id: locator.object_id.clone(),
        content_gen: locator.content_gen,
        drive_uuid: locator.drive_uuid.clone(),
        erasure_data_shards: locator.shard_proof.erasure_data_shards,
        erasure_parity_shards: locator.shard_proof.erasure_parity_shards,
        erasure_index: locator.shard_proof.erasure_index,
        logical_length: locator.shard_proof.logical_length,
        ciphertext_bytes: total_ciphertext_bytes,
        relative_shard_paths,
        xl2_layouts_by_segment,
    })
}

/// Unversioned probe descriptor analogous to `ExplicitVersionProbe`, validating
/// directory bucket objects whose `version_id` is absent/null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnversionedExpressProbe {
    pub locator: ExpressObjectLocator,
    pub raw_etag: String,
    pub committed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
}

impl UnversionedExpressProbe {
    pub fn validate(&self) -> Result<()> {
        self.locator.validate()?;
        ensure!(
            !self.raw_etag.trim().is_empty() && self.committed_at_ms > 0,
            "unversioned express probe requires raw opaque ETag and positive commit timestamp"
        );
        if let Some(version_id) = &self.version_id {
            let nil = Uuid::nil().to_string();
            ensure!(
                version_id.is_empty() || version_id == "null" || version_id == &nil,
                "unversioned express probe must not carry a non-null versionId ({version_id:?})"
            );
        }
        Ok(())
    }
}

fn validate_non_nil_uuid(value: &str, field: &str) -> Result<Uuid> {
    let parsed = Uuid::parse_str(value)
        .with_context(|| format!("express inspector field {field} is not a UUID: {value:?}"))?;
    ensure!(
        !parsed.is_nil(),
        "express inspector field {field} must not be the nil UUID"
    );
    Ok(parsed)
}

pub(super) fn validate_sha256_hex(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "express inspector field {field} must be 64 lowercase hex chars, got {value:?}"
    );
    Ok(())
}

pub fn validate_relative_shard_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty() && !path.starts_with('/') && !path.ends_with('/'),
        "relative shard path {path:?} must be non-empty and relative"
    );
    ensure!(
        path.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')),
        "relative shard path {path:?} contains disallowed characters"
    );
    ensure!(
        path.split('/')
            .all(|component| !component.is_empty() && component != "." && component != ".."),
        "relative shard path {path:?} must not contain empty, '.', or '..' components"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPLOYMENT_ID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const BUCKET_INSTANCE_ID: &str = "11111111-1111-1111-1111-111111111111";
    const OBJECT_ID: &str = "22222222-2222-2222-2222-222222222222";
    const POOL_UUID: &str = "33333333-3333-3333-3333-333333333333";
    const DRIVE_UUID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const ATTEMPT_1: &str = "44444444-4444-4444-4444-444444444444";
    const ATTEMPT_2: &str = "55555555-5555-5555-5555-555555555555";

    fn sample_format_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": "1",
            "format": "xl",
            "id": DEPLOYMENT_ID,
            "xl": {
                "version": "3",
                "this": DRIVE_UUID,
                "sets": [[DRIVE_UUID, "cccccccc-cccc-cccc-cccc-cccccccccccc"]],
                "distributionAlgo": "SIPMOD+PARITY"
            }
        }))
        .unwrap()
    }

    fn sample_two_segment_fixture() -> (String, Vec<u8>, String, Vec<u8>, ExpressObjectLocator) {
        let nil_id = Uuid::nil().to_string();
        let data_dir_1 = "fedcba98-7654-3210-fedc-ba9876543210";
        let data_dir_2 = "01234567-89ab-cdef-0123-456789abcdef";
        // Each test fixture produces a single 1024-byte part; total ciphertext = 2048 bytes,
        // representing an encrypted 1984-byte logical object (64 bytes AEAD framing overhead).
        let xl1 =
            crate::fault::xl2_inspector::test_unversioned_fixture(&nil_id, Some(data_dir_1), &[1]);
        let xl2 =
            crate::fault::xl2_inspector::test_unversioned_fixture(&nil_id, Some(data_dir_2), &[1]);
        let path1 =
            expected_segment_xl_meta_path(BUCKET_INSTANCE_ID, OBJECT_ID, 0, ATTEMPT_1).unwrap();
        let path2 =
            expected_segment_xl_meta_path(BUCKET_INSTANCE_ID, OBJECT_ID, 1, ATTEMPT_2).unwrap();
        let entries = [
            ExpressSegmentXl2Entry {
                segment_id: 0,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: &path1,
                xl_meta_bytes: &xl1,
            },
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        let manifest_sha = compute_segments_manifest_sha256(&entries);
        let locator = ExpressObjectLocator {
            bucket: "data--use1-az4--x-s3".to_string(),
            object_key: "appends/log.bin".to_string(),
            bucket_instance_id: BUCKET_INSTANCE_ID.to_string(),
            object_id: OBJECT_ID.to_string(),
            content_gen: 2,
            drive_uuid: DRIVE_UUID.to_string(),
            shard_proof: ExpressShardProof {
                deployment_id: DEPLOYMENT_ID.to_string(),
                pool_uuid: POOL_UUID.to_string(),
                availability_zone: "use1-az4".to_string(),
                set_index: 0,
                erasure_data_shards: 4,
                erasure_parity_shards: 4,
                erasure_index: 2,
                segment_count: 2,
                logical_length: 1_984,
                manifest_sha256: manifest_sha,
                expected_object_sha256: "c".repeat(64),
                expected_crc64nvme: "rosUhgp5mIg=".to_string(),
            },
        };
        (path1, xl1, path2, xl2, locator)
    }

    #[test]
    fn bitrot_resolver_requires_the_current_write_and_distinct_consistent_drives() {
        use crate::protocol::clients::s3_express::{crc64nvme_base64, sha256_hex};
        let (_, _, _, _, mut first) = sample_two_segment_fixture();
        let payload = vec![0x71; first.shard_proof.logical_length as usize];
        first.shard_proof.expected_object_sha256 = sha256_hex(&payload);
        first.shard_proof.expected_crc64nvme = crc64nvme_base64(&payload);
        first.shard_proof.erasure_parity_shards = 1;
        let mut second = first.clone();
        second.drive_uuid = "cccccccc-cccc-cccc-cccc-cccccccccccc".into();
        second.shard_proof.erasure_index = 1;
        second.shard_proof.manifest_sha256 = "9".repeat(64);
        let placement = ExpressBitrotPlacement {
            raw_etag: "\"write-etag\"".into(),
            segment_attempt_ids: [ATTEMPT_1.into(), ATTEMPT_2.into()],
            drives: vec![first.clone(), second],
        };
        let validate = |p: &ExpressBitrotPlacement| {
            p.validate_for_write(&first.bucket, &first.object_key, "\"write-etag\"", &payload)
        };
        validate(&placement).unwrap();
        let mut wrong = placement.clone();
        wrong.drives.clear();
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.drives.pop();
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.drives[1].drive_uuid.clone_from(&first.drive_uuid);
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.drives[1].shard_proof.erasure_index = first.shard_proof.erasure_index;
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.drives[1].content_gen += 1;
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.drives[1].object_id = ATTEMPT_1.into();
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        wrong.raw_etag = "\"earlier-write\"".into();
        assert!(validate(&wrong).is_err());
        let mut wrong = placement.clone();
        for drive in &mut wrong.drives {
            drive.object_key = "another-run/log.bin".into();
        }
        assert!(validate(&wrong).is_err());
        let mut wrong = placement;
        for drive in &mut wrong.drives {
            drive.shard_proof.expected_object_sha256 = "0".repeat(64);
        }
        assert!(validate(&wrong).is_err());
    }

    #[test]
    fn bitrot_requires_all_changed_shards_and_unexpired_leases_across_the_read() {
        let mut observations = [
            BitrotObservation {
                baseline: "1".repeat(64),
                observed: "2".repeat(64),
                activated_at_ms: 1,
                expires_at_ms: 20,
            },
            BitrotObservation {
                baseline: "3".repeat(64),
                observed: "4".repeat(64),
                activated_at_ms: 10,
                expires_at_ms: 30,
            },
        ];
        verify_bitrot_window(&observations, 2, 10, 19).unwrap();
        assert!(verify_bitrot_window(&observations, 2, 9, 12).is_err());
        assert!(verify_bitrot_window(&observations, 2, 10, 20).is_err());
        assert!(verify_bitrot_window(&observations, 2, 20, 20).is_err());
        assert!(verify_bitrot_window(&observations, 2, 13, 12).is_err());
        assert!(verify_bitrot_window(&observations[..1], 2, 10, 19).is_err());
        observations[1].observed = observations[1].baseline.clone();
        assert!(verify_bitrot_window(&observations, 2, 10, 19).is_err());
    }

    #[test]
    fn bitrot_does_not_credit_unrelated_get_failures() {
        assert!(is_bitrot_read_rejection(Some(500), "XMinioReadQuorum"));
        assert!(is_bitrot_read_rejection(Some(503), "XRustFSReadQuorum"));
        for (status, code) in [
            (None, "Timeout"),
            (Some(403), "AccessDenied"),
            (Some(404), "NoSuchKey"),
            (Some(403), "XMinioReadQuorum"),
            (Some(500), "NotBitrot"),
            (Some(503), "ServiceUnavailable"),
            (Some(500), "InternalError"),
        ] {
            assert!(!is_bitrot_read_rejection(status, code));
        }
    }

    #[test]
    fn locates_rustfs_internal_multi_segment_encrypted_layout() {
        let (path1, xl1, path2, xl2, locator) = sample_two_segment_fixture();
        let entries = [
            ExpressSegmentXl2Entry {
                segment_id: 0,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: &path1,
                xl_meta_bytes: &xl1,
            },
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        let located = locate_unversioned_express_shards(&locator, &sample_format_json(), &entries)
            .expect("locate multi-segment RustFS internal Express shards");
        assert_eq!(
            located.layout_kind,
            ExpressLayoutKind::RustfsInternalSegmentsXl2V1
        );
        assert_eq!(located.logical_length, 1_984);
        assert_eq!(located.ciphertext_bytes, 2_048);
        assert_eq!(located.relative_shard_paths.len(), 2);
        assert!(located.relative_shard_paths[0].starts_with(&format!(
            ".rustfs.sys/__rustfs_dir_internal__/{BUCKET_INSTANCE_ID}/{OBJECT_ID}/seg-00000/{ATTEMPT_1}/"
        )));
        assert!(located.relative_shard_paths[1].starts_with(&format!(
            ".rustfs.sys/__rustfs_dir_internal__/{BUCKET_INSTANCE_ID}/{OBJECT_ID}/seg-00001/{ATTEMPT_2}/"
        )));
        assert_eq!(locator.shard_proof.exceed_parity_shard_count().unwrap(), 5);

        let mut other = locator.clone();
        other.drive_uuid = "cccccccc-cccc-cccc-cccc-cccccccccccc".into();
        assert!(
            locate_unversioned_express_shards(&other, &sample_format_json(), &entries).is_err()
        );
        let mut other = locator.clone();
        other.object_id = ATTEMPT_1.into();
        assert!(
            locate_unversioned_express_shards(&other, &sample_format_json(), &entries).is_err()
        );
        let mut other = locator;
        other.shard_proof.manifest_sha256 = "0".repeat(64);
        assert!(
            locate_unversioned_express_shards(&other, &sample_format_json(), &entries).is_err()
        );
    }

    #[test]
    fn segment_ids_are_zero_based_and_bounded_by_the_segment_count_limit() {
        for (id, component) in [(0, "seg-00000"), (9_999, "seg-09999")] {
            let path = expected_segment_xl_meta_path(BUCKET_INSTANCE_ID, OBJECT_ID, id, ATTEMPT_1)
                .unwrap();
            assert!(path.contains(&format!("/{component}/")));
            assert_eq!(parse_internal_segment_xl_meta_path(&path).unwrap().2, id);
        }
        let path = format!(
            "{EXPRESS_INTERNAL_ROOT}/{BUCKET_INSTANCE_ID}/{OBJECT_ID}/seg-10000/{ATTEMPT_1}/xl.meta"
        );
        assert!(parse_internal_segment_xl_meta_path(&path).is_err());
        assert!(expected_segment_dir(BUCKET_INSTANCE_ID, OBJECT_ID, 10_000, ATTEMPT_1).is_err());
    }

    #[test]
    fn rejects_a_manifest_starting_at_segment_one_even_when_its_digest_matches() {
        let (_, xl1, _, xl2, mut locator) = sample_two_segment_fixture();
        let path1 =
            expected_segment_xl_meta_path(BUCKET_INSTANCE_ID, OBJECT_ID, 1, ATTEMPT_1).unwrap();
        let path2 =
            expected_segment_xl_meta_path(BUCKET_INSTANCE_ID, OBJECT_ID, 2, ATTEMPT_2).unwrap();
        let entries = [
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: &path1,
                xl_meta_bytes: &xl1,
            },
            ExpressSegmentXl2Entry {
                segment_id: 2,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        locator.shard_proof.manifest_sha256 = compute_segments_manifest_sha256(&entries);
        let err = locate_unversioned_express_shards(&locator, &sample_format_json(), &entries)
            .expect_err("segment zero is missing");
        assert!(err.to_string().contains("contiguous 0..2"));
    }

    #[test]
    fn stops_cleanly_on_unrelated_public_path_unknown_xl_meta_or_smaller_ciphertext() {
        let (path1, xl1, path2, xl2, mut locator) = sample_two_segment_fixture();

        // 1. Public bucket path (not .rustfs.sys/__rustfs_dir_internal__/...) must fail closed.
        let wrong_path = "data--use1-az4--x-s3/appends/log.bin/xl.meta";
        let wrong_entries = [
            ExpressSegmentXl2Entry {
                segment_id: 0,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: wrong_path,
                xl_meta_bytes: &xl1,
            },
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        locator.shard_proof.manifest_sha256 = compute_segments_manifest_sha256(&wrong_entries);
        let err =
            locate_unversioned_express_shards(&locator, &sample_format_json(), &wrong_entries)
                .expect_err("public bucket path must fail closed");
        assert!(err.to_string().contains("__rustfs_dir_internal__"));

        // 2. Unknown/corrupt xl.meta bytes must stop cleanly.
        let garbage = b"UNKNOWN-LAYOUT-BYTES";
        let bad_meta_entries = [
            ExpressSegmentXl2Entry {
                segment_id: 0,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: &path1,
                xl_meta_bytes: garbage,
            },
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        locator.shard_proof.manifest_sha256 = compute_segments_manifest_sha256(&bad_meta_entries);
        assert!(
            locate_unversioned_express_shards(&locator, &sample_format_json(), &bad_meta_entries)
                .is_err()
        );

        // 3. Ciphertext smaller than plaintext logical_length must fail closed.
        let (_, _, _, _, mut too_large) = sample_two_segment_fixture();
        too_large.shard_proof.logical_length = 4_096;
        let valid_entries = [
            ExpressSegmentXl2Entry {
                segment_id: 0,
                attempt_id: ATTEMPT_1,
                relative_xl_meta_path: &path1,
                xl_meta_bytes: &xl1,
            },
            ExpressSegmentXl2Entry {
                segment_id: 1,
                attempt_id: ATTEMPT_2,
                relative_xl_meta_path: &path2,
                xl_meta_bytes: &xl2,
            },
        ];
        assert!(
            locate_unversioned_express_shards(&too_large, &sample_format_json(), &valid_entries)
                .is_err()
        );
    }

    #[test]
    fn rejects_path_traversal_and_explicit_version_ids() {
        assert!(validate_relative_shard_path("/etc/passwd").is_err());
        assert!(validate_relative_shard_path("a/../b").is_err());
        assert!(validate_relative_shard_path("dir/part.1").is_ok());

        let (_, _, _, _, locator) = sample_two_segment_fixture();
        let versioned_probe = UnversionedExpressProbe {
            locator,
            raw_etag: "\"etag-1\"".to_string(),
            committed_at_ms: 1_000,
            version_id: Some("99999999-9999-9999-9999-999999999999".to_string()),
        };
        assert!(versioned_probe.validate().is_err());
    }
}
