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
//! unversioned and physically address objects by immutable identity:
//! `(bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof)`.
//!
//! This inspector fails closed immediately on any unknown layout profile,
//! unexpected versioned metadata, mismatched drive/deployment identity, or
//! unsafe relative shard path.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use uuid::Uuid;

use crate::fault::xl2_inspector::{
    OFFLINE_XL2_INSPECTOR_REVISION, Xl2FormatProfile, Xl2ObjectVersionLayout,
    inspect_unversioned_xl_meta, validate_format_json_drive,
};

pub const EXPRESS_INSPECTOR_REVISION: &str = "express-unversioned-v1";
pub const EXPRESS_MANIFEST_MAGIC: &str = "RUSTFS-EXPRESS-MANIFEST-V1";
const MAX_EXPRESS_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXPRESS_SEGMENTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpressLayoutKind {
    ExpressSegmentManifestV1,
    Xl2UnversionedNullV1,
}

impl ExpressLayoutKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExpressSegmentManifestV1 => "express-segment-manifest-v1",
            Self::Xl2UnversionedNullV1 => "xl2-unversioned-null-v1",
        }
    }
}

/// Cryptographic and placement proof binding an unversioned S3 Express object
/// generation to a specific physical erasure shard on a verified drive.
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

/// On-disk segment record inside an Express unversioned manifest envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressOnDiskSegment {
    pub segment_index: u32,
    pub attempt_id: String,
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub relative_shard_path: String,
    pub shard_sha256: String,
    pub inline: bool,
}

/// Read-only on-disk Express manifest parsed before any shard mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpressOnDiskManifest {
    pub magic: String,
    pub layout_profile: String,
    pub bucket_instance_id: String,
    pub object_id: String,
    pub content_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    pub pool_uuid: String,
    pub availability_zone: String,
    pub set_index: u32,
    pub erasure_data_shards: u32,
    pub erasure_parity_shards: u32,
    pub erasure_index: u32,
    pub logical_length: u64,
    pub segments: Vec<ExpressOnDiskSegment>,
}

/// Input payload read from the physical drive for unversioned inspection.
#[derive(Debug, Clone, Copy)]
pub enum ExpressDiskMetadataInput<'a> {
    ManifestJson(&'a [u8]),
    Xl2Meta(&'a [u8]),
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
    pub relative_shard_paths: Vec<String>,
    pub shard_sha256_by_path: std::collections::BTreeMap<String, String>,
    pub xl2_layout: Option<Xl2ObjectVersionLayout>,
}

impl ExpressLocatedShards {
    pub fn primary_shard_path(&self) -> Result<&str> {
        self.relative_shard_paths
            .first()
            .map(String::as_str)
            .context("located express object has no non-inline shard path")
    }
}

/// Locates non-inline shard files for an unversioned S3 Express object by
/// `(bucket_instance_id, object_id, content_gen, drive_uuid, shard_proof)`.
///
/// Fails closed immediately if:
/// - `format.json` does not match `deployment_id` + `drive_uuid`
/// - the on-disk layout profile/magic is unrecognized
/// - a non-null version ID is present on disk
/// - any coordinate (`bucket_instance_id`, `object_id`, `content_gen`, pool,
///   AZ, set, EC geometry, logical length, or manifest SHA-256) disagrees
/// - all segments are inline or any relative shard path escapes the volume root
pub fn locate_unversioned_express_shards(
    locator: &ExpressObjectLocator,
    format_json_bytes: &[u8],
    disk_input: ExpressDiskMetadataInput<'_>,
) -> Result<ExpressLocatedShards> {
    locator.validate()?;
    validate_format_json_drive(
        format_json_bytes,
        &locator.shard_proof.deployment_id,
        &locator.drive_uuid,
    )
    .context("express on-disk inspector rejected drive identity from format.json")?;

    match disk_input {
        ExpressDiskMetadataInput::ManifestJson(bytes) => inspect_express_manifest(locator, bytes),
        ExpressDiskMetadataInput::Xl2Meta(bytes) => inspect_express_xl2_unversioned(locator, bytes),
    }
}

fn inspect_express_manifest(
    locator: &ExpressObjectLocator,
    bytes: &[u8],
) -> Result<ExpressLocatedShards> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_EXPRESS_MANIFEST_BYTES,
        "unknown or oversized express manifest ({} bytes); stopping cleanly",
        bytes.len()
    );
    let observed_sha = hex::encode(Sha256::digest(bytes));
    ensure!(
        observed_sha == locator.shard_proof.manifest_sha256,
        "express manifest SHA-256 mismatch: expected {}, observed {}",
        locator.shard_proof.manifest_sha256,
        observed_sha
    );
    let manifest: ExpressOnDiskManifest = serde_json::from_slice(bytes)
        .context("unknown express on-disk manifest layout; stopping cleanly")?;
    ensure!(
        manifest.magic == EXPRESS_MANIFEST_MAGIC
            && manifest.layout_profile == EXPRESS_INSPECTOR_REVISION,
        "unknown express layout profile magic={:?} profile={:?}; stopping cleanly",
        manifest.magic,
        manifest.layout_profile
    );
    if let Some(version_id) = &manifest.version_id {
        let nil = Uuid::nil().to_string();
        ensure!(
            version_id.is_empty() || version_id == "null" || version_id == &nil,
            "unversioned express inspector refused versioned object with version_id={version_id:?}"
        );
    }
    ensure!(
        manifest.bucket_instance_id == locator.bucket_instance_id
            && manifest.object_id == locator.object_id
            && manifest.content_gen == locator.content_gen
            && manifest.pool_uuid == locator.shard_proof.pool_uuid
            && manifest.availability_zone == locator.shard_proof.availability_zone
            && manifest.set_index == locator.shard_proof.set_index
            && manifest.erasure_data_shards == locator.shard_proof.erasure_data_shards
            && manifest.erasure_parity_shards == locator.shard_proof.erasure_parity_shards
            && manifest.erasure_index == locator.shard_proof.erasure_index
            && manifest.logical_length == locator.shard_proof.logical_length
            && manifest.segments.len() == locator.shard_proof.segment_count as usize,
        "express on-disk manifest coordinates disagree with verified shard proof"
    );
    ensure!(
        !manifest.segments.is_empty() && manifest.segments.len() <= MAX_EXPRESS_SEGMENTS,
        "express manifest has no bounded segment list"
    );

    let mut expected_offset = 0u64;
    let mut seen_segments = BTreeSet::new();
    let mut relative_shard_paths = Vec::new();
    let mut shard_sha256_by_path = std::collections::BTreeMap::new();
    for segment in &manifest.segments {
        ensure!(
            segment.segment_index > 0 && seen_segments.insert(segment.segment_index),
            "express manifest contains zero or duplicate segment index {}",
            segment.segment_index
        );
        ensure!(
            !segment.attempt_id.trim().is_empty(),
            "express segment {} lacks attempt_id",
            segment.segment_index
        );
        ensure!(
            segment.offset_bytes == expected_offset && segment.length_bytes > 0,
            "express segment {} is non-contiguous: expected offset {expected_offset}, got {} (len {})",
            segment.segment_index,
            segment.offset_bytes,
            segment.length_bytes
        );
        expected_offset = expected_offset
            .checked_add(segment.length_bytes)
            .context("express segment offset overflow")?;
        if !segment.inline {
            validate_relative_shard_path(&segment.relative_shard_path)?;
            validate_sha256_hex(&segment.shard_sha256, "segment.shardSha256")?;
            relative_shard_paths.push(segment.relative_shard_path.clone());
            shard_sha256_by_path.insert(
                segment.relative_shard_path.clone(),
                segment.shard_sha256.clone(),
            );
        }
    }
    ensure!(
        expected_offset == manifest.logical_length,
        "express manifest segment sum ({expected_offset}) disagrees with logical_length ({})",
        manifest.logical_length
    );
    ensure!(
        !relative_shard_paths.is_empty(),
        "express object has only inline segments and no non-inline shard path to mutate"
    );

    Ok(ExpressLocatedShards {
        inspector_revision: EXPRESS_INSPECTOR_REVISION.to_string(),
        layout_kind: ExpressLayoutKind::ExpressSegmentManifestV1,
        bucket_instance_id: locator.bucket_instance_id.clone(),
        object_id: locator.object_id.clone(),
        content_gen: locator.content_gen,
        drive_uuid: locator.drive_uuid.clone(),
        erasure_data_shards: manifest.erasure_data_shards,
        erasure_parity_shards: manifest.erasure_parity_shards,
        erasure_index: manifest.erasure_index,
        logical_length: manifest.logical_length,
        relative_shard_paths,
        shard_sha256_by_path,
        xl2_layout: None,
    })
}

fn inspect_express_xl2_unversioned(
    locator: &ExpressObjectLocator,
    bytes: &[u8],
) -> Result<ExpressLocatedShards> {
    let observed_sha = hex::encode(Sha256::digest(bytes));
    ensure!(
        observed_sha == locator.shard_proof.manifest_sha256,
        "unversioned xl.meta SHA-256 mismatch: expected {}, observed {}",
        locator.shard_proof.manifest_sha256,
        observed_sha
    );
    let xl2 = inspect_unversioned_xl_meta(bytes)
        .context("unknown or unsupported unversioned XL2 layout; stopping cleanly")?;
    ensure!(
        xl2.profile == Xl2FormatProfile::LATEST_RUSTFS
            && xl2.inspector_revision == OFFLINE_XL2_INSPECTOR_REVISION,
        "unknown XL2 layout profile; stopping cleanly"
    );
    ensure!(
        xl2.erasure_data_shards == locator.shard_proof.erasure_data_shards
            && xl2.erasure_parity_shards == locator.shard_proof.erasure_parity_shards
            && xl2.erasure_index == locator.shard_proof.erasure_index
            && xl2.part_numbers.len() == locator.shard_proof.segment_count as usize,
        "unversioned XL2 erasure geometry or part count disagrees with shard proof"
    );
    let sum_sizes: u64 = xl2.part_sizes.iter().copied().sum();
    ensure!(
        sum_sizes == locator.shard_proof.logical_length,
        "unversioned XL2 part sizes ({sum_sizes}) disagree with logical_length ({})",
        locator.shard_proof.logical_length
    );
    for path in &xl2.relative_part_paths {
        validate_relative_shard_path(path)?;
    }

    Ok(ExpressLocatedShards {
        inspector_revision: EXPRESS_INSPECTOR_REVISION.to_string(),
        layout_kind: ExpressLayoutKind::Xl2UnversionedNullV1,
        bucket_instance_id: locator.bucket_instance_id.clone(),
        object_id: locator.object_id.clone(),
        content_gen: locator.content_gen,
        drive_uuid: locator.drive_uuid.clone(),
        erasure_data_shards: xl2.erasure_data_shards,
        erasure_parity_shards: xl2.erasure_parity_shards,
        erasure_index: xl2.erasure_index,
        logical_length: sum_sizes,
        relative_shard_paths: xl2.relative_part_paths.clone(),
        shard_sha256_by_path: std::collections::BTreeMap::new(),
        xl2_layout: Some(xl2),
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

fn validate_sha256_hex(value: &str, field: &str) -> Result<()> {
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

    fn sample_manifest_and_locator() -> (Vec<u8>, ExpressObjectLocator) {
        let manifest = ExpressOnDiskManifest {
            magic: EXPRESS_MANIFEST_MAGIC.to_string(),
            layout_profile: EXPRESS_INSPECTOR_REVISION.to_string(),
            bucket_instance_id: BUCKET_INSTANCE_ID.to_string(),
            object_id: OBJECT_ID.to_string(),
            content_gen: 3,
            version_id: Some("null".to_string()),
            pool_uuid: POOL_UUID.to_string(),
            availability_zone: "use1-az4".to_string(),
            set_index: 0,
            erasure_data_shards: 4,
            erasure_parity_shards: 2,
            erasure_index: 1,
            logical_length: 12_288,
            segments: vec![
                ExpressOnDiskSegment {
                    segment_index: 1,
                    attempt_id: "att-1".to_string(),
                    offset_bytes: 0,
                    length_bytes: 4_096,
                    relative_shard_path: format!(
                        ".express/{BUCKET_INSTANCE_ID}/{OBJECT_ID}/gen3/seg1/part.1"
                    ),
                    shard_sha256: "a".repeat(64),
                    inline: false,
                },
                ExpressOnDiskSegment {
                    segment_index: 2,
                    attempt_id: "att-2".to_string(),
                    offset_bytes: 4_096,
                    length_bytes: 8_192,
                    relative_shard_path: format!(
                        ".express/{BUCKET_INSTANCE_ID}/{OBJECT_ID}/gen3/seg2/part.1"
                    ),
                    shard_sha256: "b".repeat(64),
                    inline: false,
                },
            ],
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_sha = hex::encode(Sha256::digest(&bytes));
        let locator = ExpressObjectLocator {
            bucket: "data--use1-az4--x-s3".to_string(),
            object_key: "appends/log.bin".to_string(),
            bucket_instance_id: BUCKET_INSTANCE_ID.to_string(),
            object_id: OBJECT_ID.to_string(),
            content_gen: 3,
            drive_uuid: DRIVE_UUID.to_string(),
            shard_proof: ExpressShardProof {
                deployment_id: DEPLOYMENT_ID.to_string(),
                pool_uuid: POOL_UUID.to_string(),
                availability_zone: "use1-az4".to_string(),
                set_index: 0,
                erasure_data_shards: 4,
                erasure_parity_shards: 2,
                erasure_index: 1,
                segment_count: 2,
                logical_length: 12_288,
                manifest_sha256: manifest_sha,
                expected_object_sha256: "c".repeat(64),
                expected_crc64nvme: "rosUhgp5mIg=".to_string(),
            },
        };
        (bytes, locator)
    }

    #[test]
    fn locates_unversioned_express_manifest_without_failing_on_null_version() {
        let (bytes, locator) = sample_manifest_and_locator();
        let located = locate_unversioned_express_shards(
            &locator,
            &sample_format_json(),
            ExpressDiskMetadataInput::ManifestJson(&bytes),
        )
        .expect("locate unversioned express shards");
        assert_eq!(
            located.layout_kind,
            ExpressLayoutKind::ExpressSegmentManifestV1
        );
        assert_eq!(located.relative_shard_paths.len(), 2);
        assert_eq!(locator.shard_proof.exceed_parity_shard_count().unwrap(), 3);
    }

    #[test]
    fn locates_unversioned_xl2_null_uuid_object() {
        let nil_id = Uuid::nil().to_string();
        let data_dir = "fedcba98-7654-3210-fedc-ba9876543210";
        let xl_bytes =
            crate::fault::xl2_inspector::test_unversioned_fixture(&nil_id, Some(data_dir), &[1, 2]);
        let xl_sha = hex::encode(Sha256::digest(&xl_bytes));
        let locator = ExpressObjectLocator {
            bucket: "data--use1-az4--x-s3".to_string(),
            object_key: "appends/xl2.bin".to_string(),
            bucket_instance_id: BUCKET_INSTANCE_ID.to_string(),
            object_id: OBJECT_ID.to_string(),
            content_gen: 1,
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
                logical_length: 2048,
                manifest_sha256: xl_sha,
                expected_object_sha256: "d".repeat(64),
                expected_crc64nvme: "rosUhgp5mIg=".to_string(),
            },
        };
        let located = locate_unversioned_express_shards(
            &locator,
            &sample_format_json(),
            ExpressDiskMetadataInput::Xl2Meta(&xl_bytes),
        )
        .expect("locate unversioned XL2 null version");
        assert_eq!(located.layout_kind, ExpressLayoutKind::Xl2UnversionedNullV1);
        assert_eq!(
            located.relative_shard_paths,
            vec![format!("{data_dir}/part.1"), format!("{data_dir}/part.2")]
        );
    }

    #[test]
    fn stops_cleanly_on_unknown_layout_or_mismatched_coordinates() {
        let (_, mut locator) = sample_manifest_and_locator();
        let unknown = br#"{"magic":"UNKNOWN-V99","layoutProfile":"unknown"}"#;
        locator.shard_proof.manifest_sha256 = hex::encode(Sha256::digest(unknown));
        let err = locate_unversioned_express_shards(
            &locator,
            &sample_format_json(),
            ExpressDiskMetadataInput::ManifestJson(unknown),
        )
        .expect_err("unknown layout must fail closed");
        assert!(
            err.to_string()
                .contains("unknown express on-disk manifest layout")
        );

        let (bytes, mut wrong_gen) = sample_manifest_and_locator();
        wrong_gen.content_gen = 99;
        assert!(
            locate_unversioned_express_shards(
                &wrong_gen,
                &sample_format_json(),
                ExpressDiskMetadataInput::ManifestJson(&bytes),
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_path_traversal_and_explicit_version_ids() {
        assert!(validate_relative_shard_path("/etc/passwd").is_err());
        assert!(validate_relative_shard_path("a/../b").is_err());
        assert!(validate_relative_shard_path("dir/part.1").is_ok());

        let (_, locator) = sample_manifest_and_locator();
        let versioned_probe = UnversionedExpressProbe {
            locator,
            raw_etag: "\"etag-1\"".to_string(),
            committed_at_ms: 1_000,
            version_id: Some("99999999-9999-9999-9999-999999999999".to_string()),
        };
        assert!(versioned_probe.validate().is_err());
    }
}
