use super::{
    multipart::{crc32_ieee_checksum_base64, sha256_checksum_base64},
    run_compatibility_case,
};
use crate::protocol::{
    catalog::{
        COMPAT_BUCKET_HEAD, COMPAT_BUCKET_LIST_CREATE_DELETE,
        COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE, COMPAT_DELETE_OBJECTS_PRECONDITIONS,
        COMPAT_LIST_OBJECTS_BASIC, COMPAT_MULTI_OBJECT_DELETE,
        COMPAT_MULTIPART_CHECKSUM_ENFORCEMENT, COMPAT_MULTIPART_SPARSE_TAIL_PART_READ,
        COMPAT_MULTIPART_UPLOAD_SMALL, COMPAT_OBJECT_CONDITIONAL_WRITES,
        COMPAT_OBJECT_COPY_SAME_BUCKET, COMPAT_OBJECT_PUT_GET_DELETE,
        COMPAT_VERSIONING_HEAD_REMOVAL, PUBLIC_ACCESS_BLOCK_ROUND_TRIP,
    },
    fixture::{
        cleanup::cleanup_registered_resources, naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
    },
    ports::{
        BucketSubresource, ExclusiveBucketOwnership, ProtocolAdminCleanupPort, ProtocolAdminError,
        ProtocolBucketConfigPort, ProtocolBucketNotifications, ProtocolBucketPort,
        ProtocolChecksumAlgorithm, ProtocolCompatibilityRegressionPort, ProtocolCompletedPart,
        ProtocolDeleteObjectEntry, ProtocolDeleteObjectError, ProtocolDeleteObjectsResult,
        ProtocolListObjectsPage, ProtocolListObjectsResult, ProtocolListingPort,
        ProtocolMultipartPort, ProtocolObjectMetadata, ProtocolObjectPort, ProtocolObjectVersion,
        ProtocolPartReadResult, ProtocolPublicAccessBlock, ProtocolS3CleanupPort, ProtocolS3Error,
        ProtocolS3Response, ProtocolTimestamp, ProtocolVersioningPort, ProtocolWritePrecondition,
    },
    reporting::ProtocolCaseStatus,
    suite_plan::TargetFingerprint,
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

type CompletedObjectPartsMap = BTreeMap<(String, String), Vec<(i32, Vec<u8>)>>;

#[derive(Default)]
struct State {
    buckets: BTreeSet<String>,
    objects: BTreeMap<(String, String), Vec<u8>>,
    object_etags: BTreeMap<(String, String), String>,
    object_last_modified: BTreeMap<(String, String), ProtocolTimestamp>,
    completed_object_parts: CompletedObjectPartsMap,
    versioned_buckets: BTreeSet<String>,
    versions: BTreeMap<(String, String), Vec<StoredVersion>>,
    hide_versions_under_marker: bool,
    misreport_version_under_marker: bool,
    change_versions_after_marker_removal: Option<fn(&mut [StoredVersion])>,
    public_access_blocks: BTreeMap<String, ProtocolPublicAccessBlock>,
    multipart_uploads: BTreeMap<(String, String, String), BTreeMap<i32, Vec<u8>>>,
    multipart_declared_checksums: BTreeMap<(String, String, String), ProtocolChecksumAlgorithm>,
    completed_uploads: BTreeSet<(String, String, String)>,
    fail_bucket_creation: bool,
    ignore_put_preconditions: bool,
    ignore_multipart_preconditions: bool,
    ignore_delete_preconditions: bool,
    delete_on_rejected_precondition: bool,
    append_extra_delete_error: bool,
    lookup_part_by_ordinal: bool,
    fail_zero_byte_tail_part_read: bool,
    emit_content_range_on_zero_tail: bool,
    keep_original_part: bool,
    ignore_abort: bool,
    publish_aborted_object: bool,
    missing_upload_http_status: Option<u16>,
    overwrite_on_rejected_put: bool,
    multipart_checksum_500_on_missing: bool,
    multipart_checksum_500_on_wrong_algo: bool,
    multipart_checksum_accept_corrupted: bool,
    bucket_logging: BTreeMap<String, (String, String)>,
    event_bridge_buckets: BTreeSet<String>,
    unsupported_subresource_delete_204: Option<BucketSubresource>,
    preserve_deleted_config: Option<BucketSubresource>,
    clear_both_configs_on_delete: Option<BucketSubresource>,
    reject_repeat_delete: Option<BucketSubresource>,
    skip_config_install: Option<BucketSubresource>,
    reverse_listing_order: bool,
    change_second_listing_page: Option<fn(&str, &mut ProtocolListObjectsPage)>,
    next_id: usize,
}

#[derive(Clone)]
struct StoredVersion {
    id: String,
    body: Vec<u8>,
    delete_marker: bool,
}

#[derive(Clone)]
struct FakeS3(Arc<Mutex<State>>);

struct UnusedAdmin;

#[async_trait]
impl ProtocolAdminCleanupPort for UnusedAdmin {
    async fn users_with_prefix(
        &self,
        _prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
        unreachable!()
    }

    async fn remove_user(&self, _access_key: &str) -> std::result::Result<(), ProtocolAdminError> {
        unreachable!()
    }

    async fn groups_with_prefix(&self, _prefix: &str) -> Result<Vec<String>, ProtocolAdminError> {
        unreachable!()
    }
    async fn group_contains_member(
        &self,
        _group: &str,
        _member: &str,
    ) -> Result<bool, ProtocolAdminError> {
        unreachable!()
    }
    async fn update_group_members(
        &self,
        _group: &str,
        _members: &[String],
        _remove: bool,
    ) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
    async fn remove_group(&self, _group: &str) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
    async fn policies_with_prefix(&self, _prefix: &str) -> Result<Vec<String>, ProtocolAdminError> {
        unreachable!()
    }
    async fn remove_policy(&self, _name: &str) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
    async fn detach_policy(
        &self,
        _policy: &str,
        _principal: &str,
        _is_group: bool,
    ) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
    async fn policy_attached(
        &self,
        _policy: &str,
        _principal: &str,
        _is_group: bool,
    ) -> Result<bool, ProtocolAdminError> {
        unreachable!()
    }
    async fn revoke_sts_sessions_for_provider(
        &self,
        _parent_access_key: &str,
        _provider: &str,
    ) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
    async fn sts_sessions_with_parent_for_provider(
        &self,
        _parent_access_key: &str,
        _provider: &str,
    ) -> Result<Vec<String>, ProtocolAdminError> {
        unreachable!()
    }
    async fn oidc_provider_exists(&self, _provider_id: &str) -> Result<bool, ProtocolAdminError> {
        unreachable!()
    }
    async fn delete_oidc_provider_config(
        &self,
        _provider_id: &str,
    ) -> Result<(), ProtocolAdminError> {
        unreachable!()
    }
}

impl FakeS3 {
    async fn list_buckets_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        Ok(self
            .0
            .lock()
            .expect("state")
            .buckets
            .iter()
            .filter(|bucket| bucket.starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn create_bucket(&self, bucket: &str) -> std::result::Result<(), ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if state.fail_bucket_creation {
            return Err(ProtocolS3Error {
                code: "InternalError".to_string(),
                status: Some(500),
                request_id: Some("fake".to_string()),
            });
        }
        state.buckets.insert(bucket.to_string());
        Ok(())
    }

    async fn delete_bucket(&self, bucket: &str) -> std::result::Result<(), ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        state.buckets.remove(bucket);
        state.versioned_buckets.remove(bucket);
        state.public_access_blocks.remove(bucket);
        state.bucket_logging.remove(bucket);
        state.event_bridge_buckets.remove(bucket);
        state
            .multipart_uploads
            .retain(|(upload_bucket, _, _), _| upload_bucket != bucket);
        state
            .multipart_declared_checksums
            .retain(|(upload_bucket, _, _), _| upload_bucket != bucket);
        state
            .object_etags
            .retain(|(object_bucket, _), _| object_bucket != bucket);
        state
            .object_last_modified
            .retain(|(object_bucket, _), _| object_bucket != bucket);
        state
            .completed_object_parts
            .retain(|(object_bucket, _), _| object_bucket != bucket);
        state
            .completed_uploads
            .retain(|(upload_bucket, _, _)| upload_bucket != bucket);
        state
            .versions
            .retain(|(version_bucket, _), _| version_bucket != bucket);
        Ok(())
    }

    async fn head_bucket(&self, bucket: &str) -> std::result::Result<(), ProtocolS3Error> {
        if self.0.lock().expect("state").buckets.contains(bucket) {
            Ok(())
        } else {
            Err(ProtocolS3Error {
                code: "NoSuchBucket".to_string(),
                status: Some(404),
                request_id: Some("fake".to_string()),
            })
        }
    }

    async fn list_objects(
        &self,
        bucket: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        Ok(self
            .0
            .lock()
            .expect("state")
            .objects
            .keys()
            .filter(|(object_bucket, _)| object_bucket == bucket)
            .map(|(_, key)| key.clone())
            .collect())
    }

    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
    ) -> std::result::Result<(), ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if state.versioned_buckets.contains(bucket) {
            state.next_id += 1;
            let version_id = format!("version-{}", state.next_id);
            state
                .versions
                .entry((bucket.to_string(), key.to_string()))
                .or_default()
                .push(StoredVersion {
                    id: version_id,
                    body: body.to_vec(),
                    delete_marker: false,
                });
        }
        state.next_id += 1;
        let last_modified = ProtocolTimestamp::from_secs_and_nanos(
            1_700_000_000 + state.next_id as i64,
            456_000_000,
        );
        state
            .objects
            .insert((bucket.to_string(), key.to_string()), body.to_vec());
        state
            .object_etags
            .insert((bucket.to_string(), key.to_string()), quoted_etag(body));
        state
            .object_last_modified
            .insert((bucket.to_string(), key.to_string()), last_modified);
        state
            .completed_object_parts
            .remove(&(bucket.to_string(), key.to_string()));
        Ok(())
    }

    async fn get_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> std::result::Result<Vec<u8>, ProtocolS3Error> {
        self.0
            .lock()
            .expect("state")
            .objects
            .get(&(bucket.to_string(), key.to_string()))
            .cloned()
            .ok_or_else(no_such_key)
    }

    async fn delete_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if state.versioned_buckets.contains(bucket) {
            state.next_id += 1;
            let version_id = format!("version-{}", state.next_id);
            state
                .versions
                .entry((bucket.to_string(), key.to_string()))
                .or_default()
                .push(StoredVersion {
                    id: version_id,
                    body: Vec::new(),
                    delete_marker: true,
                });
        }
        state.objects.remove(&(bucket.to_string(), key.to_string()));
        state
            .object_etags
            .remove(&(bucket.to_string(), key.to_string()));
        state
            .object_last_modified
            .remove(&(bucket.to_string(), key.to_string()));
        state
            .completed_object_parts
            .remove(&(bucket.to_string(), key.to_string()));
        Ok(())
    }

    async fn copy_object(
        &self,
        bucket: &str,
        source_key: &str,
        destination_key: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        let body = self.get_object(bucket, source_key).await?;
        self.put_object(bucket, destination_key, &body).await
    }

    async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        for key in keys {
            self.delete_object(bucket, key).await?;
        }
        Ok(keys.to_vec())
    }

    async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> std::result::Result<String, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        state.next_id += 1;
        let upload_id = format!("upload-{}", state.next_id);
        state.multipart_uploads.insert(
            (bucket.to_string(), key.to_string(), upload_id.clone()),
            BTreeMap::new(),
        );
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> std::result::Result<String, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        let keep_original = state.keep_original_part;
        let parts = state
            .multipart_uploads
            .get_mut(&(bucket.to_string(), key.to_string(), upload_id.to_string()))
            .ok_or_else(no_such_upload)?;
        if !keep_original || !parts.contains_key(&part_number) {
            parts.insert(part_number, body.to_vec());
        }
        Ok(quoted_etag(body))
    }

    async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
    ) -> std::result::Result<(), ProtocolS3Error> {
        let coordinates = (bucket.to_string(), key.to_string(), upload_id.to_string());
        let mut state = self.0.lock().expect("state");
        if state.completed_uploads.contains(&coordinates) {
            return Ok(());
        }
        let uploaded = state
            .multipart_uploads
            .remove(&coordinates)
            .ok_or_else(|| {
                let mut error = no_such_upload();
                error.status = Some(state.missing_upload_http_status.unwrap_or(404));
                error
            })?;
        let mut body = Vec::new();
        let mut stored_parts = Vec::with_capacity(parts.len());
        for part in parts {
            let chunk = uploaded.get(&part.part_number).ok_or_else(no_such_upload)?;
            body.extend_from_slice(chunk);
            stored_parts.push((part.part_number, chunk.clone()));
        }
        state.next_id += 1;
        let last_modified = ProtocolTimestamp::from_secs_and_nanos(
            1_700_000_000 + state.next_id as i64,
            456_000_000,
        );
        state
            .objects
            .insert((bucket.to_string(), key.to_string()), body.clone());
        state
            .object_etags
            .insert((bucket.to_string(), key.to_string()), quoted_etag(&body));
        state
            .object_last_modified
            .insert((bucket.to_string(), key.to_string()), last_modified);
        state
            .completed_object_parts
            .insert((bucket.to_string(), key.to_string()), stored_parts);
        state.completed_uploads.insert(coordinates);
        Ok(())
    }

    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        let coordinates = (bucket.to_string(), key.to_string(), upload_id.to_string());
        let mut state = self.0.lock().expect("state");
        state.multipart_uploads.remove(&coordinates);
        state.multipart_declared_checksums.remove(&coordinates);
        Ok(())
    }

    async fn list_multipart_uploads(
        &self,
        bucket: &str,
        key: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        Ok(self
            .0
            .lock()
            .expect("state")
            .multipart_uploads
            .keys()
            .filter(|(candidate_bucket, candidate_key, _)| {
                candidate_bucket == bucket && candidate_key == key
            })
            .map(|(_, _, upload_id)| upload_id.clone())
            .collect())
    }

    async fn put_bucket_versioning(
        &self,
        bucket: &str,
        enabled: bool,
    ) -> std::result::Result<(), ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if enabled {
            state.versioned_buckets.insert(bucket.to_string());
        } else {
            state.versioned_buckets.remove(bucket);
        }
        Ok(())
    }

    async fn list_object_versions(
        &self,
        bucket: &str,
    ) -> std::result::Result<Vec<ProtocolObjectVersion>, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        let mut entries: Vec<_> = state
            .versions
            .iter()
            .filter(|((version_bucket, _), _)| version_bucket == bucket)
            .flat_map(|((_, key), versions)| {
                versions.iter().map(|version| ProtocolObjectVersion {
                    key: key.clone(),
                    version_id: version.id.clone(),
                    delete_marker: version.delete_marker,
                })
            })
            .collect();
        if entries.iter().any(|v| v.delete_marker)
            && std::mem::take(&mut state.misreport_version_under_marker)
        {
            entries
                .iter_mut()
                .find(|v| !v.delete_marker)
                .expect("stored version")
                .version_id
                .push_str("-changed");
        }
        Ok(entries)
    }

    async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> std::result::Result<Vec<u8>, ProtocolS3Error> {
        let state = self.0.lock().expect("state");
        state
            .versions
            .get(&(bucket.to_string(), key.to_string()))
            .filter(|versions| {
                !(state.hide_versions_under_marker
                    && versions.last().is_some_and(|version| version.delete_marker))
            })
            .and_then(|versions| versions.iter().find(|version| version.id == version_id))
            .filter(|version| !version.delete_marker)
            .map(|version| version.body.clone())
            .ok_or_else(no_such_key)
    }

    async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        let coordinates = (bucket.to_string(), key.to_string());
        let mut state = self.0.lock().expect("state");
        let change_versions = state.change_versions_after_marker_removal;
        let current = {
            let versions = state.versions.entry(coordinates.clone()).or_default();
            let removing_marker = versions
                .last()
                .is_some_and(|v| v.delete_marker && v.id == version_id);
            versions.retain(|version| version.id != version_id);
            if removing_marker && let Some(change) = change_versions {
                change(versions);
            }
            versions.last().cloned()
        };
        match current {
            Some(version) if !version.delete_marker => {
                state.objects.insert(coordinates, version.body);
            }
            _ => {
                state.objects.remove(&coordinates);
            }
        }
        Ok(())
    }

    async fn put_public_access_block(
        &self,
        bucket: &str,
        configuration: ProtocolPublicAccessBlock,
    ) -> std::result::Result<(), ProtocolS3Error> {
        self.0
            .lock()
            .expect("state")
            .public_access_blocks
            .insert(bucket.to_string(), configuration);
        Ok(())
    }

    async fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> std::result::Result<ProtocolPublicAccessBlock, ProtocolS3Error> {
        self.0
            .lock()
            .expect("state")
            .public_access_blocks
            .get(bucket)
            .copied()
            .ok_or_else(|| ProtocolS3Error {
                code: "NoSuchPublicAccessBlockConfiguration".to_string(),
                status: Some(404),
                request_id: Some("fake".to_string()),
            })
    }

    async fn delete_public_access_block(
        &self,
        bucket: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        self.0
            .lock()
            .expect("state")
            .public_access_blocks
            .remove(bucket);
        Ok(())
    }
}

#[async_trait]
impl ProtocolBucketPort for FakeS3 {
    async fn list_buckets_with_prefix(&self, prefix: &str) -> Result<Vec<String>, ProtocolS3Error> {
        FakeS3::list_buckets_with_prefix(self, prefix).await
    }
    async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        FakeS3::create_bucket(self, bucket).await
    }
    async fn delete_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        FakeS3::delete_bucket(self, bucket).await
    }
    async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        FakeS3::head_bucket(self, bucket).await
    }
}

#[async_trait]
impl ProtocolListingPort for FakeS3 {
    async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, ProtocolS3Error> {
        FakeS3::list_objects(self, bucket).await
    }
    async fn list_objects_v2_summary(
        &self,
        bucket: &str,
    ) -> Result<ProtocolListObjectsResult, ProtocolS3Error> {
        let keys = FakeS3::list_objects(self, bucket).await?;
        Ok(ProtocolListObjectsResult {
            key_count: keys.len(),
            keys,
        })
    }
}

#[async_trait]
impl ProtocolObjectPort for FakeS3 {
    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::put_object(self, bucket, key, body).await
    }
    async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, ProtocolS3Error> {
        FakeS3::get_object(self, bucket, key).await
    }
    async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), ProtocolS3Error> {
        FakeS3::delete_object(self, bucket, key).await
    }
    async fn copy_object(
        &self,
        bucket: &str,
        source_key: &str,
        destination_key: &str,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::copy_object(self, bucket, source_key, destination_key).await
    }
    async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<Vec<String>, ProtocolS3Error> {
        FakeS3::delete_objects(self, bucket, keys).await
    }
}

#[async_trait]
impl ProtocolMultipartPort for FakeS3 {
    async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<String, ProtocolS3Error> {
        FakeS3::create_multipart_upload(self, bucket, key).await
    }
    async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> Result<String, ProtocolS3Error> {
        FakeS3::upload_part(self, bucket, key, upload_id, part_number, body).await
    }
    async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::complete_multipart_upload(self, bucket, key, upload_id, parts).await
    }
    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error> {
        {
            let mut state = self.0.lock().expect("state");
            if state.ignore_abort {
                return Ok(());
            }
            if state.publish_aborted_object {
                state
                    .objects
                    .insert((bucket.to_string(), key.to_string()), b"discarded".to_vec());
            }
        }
        FakeS3::abort_multipart_upload(self, bucket, key, upload_id).await
    }
    async fn list_multipart_uploads(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<String>, ProtocolS3Error> {
        FakeS3::list_multipart_uploads(self, bucket, key).await
    }
}

#[async_trait]
impl ProtocolVersioningPort for FakeS3 {
    async fn put_bucket_versioning(
        &self,
        bucket: &str,
        enabled: bool,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::put_bucket_versioning(self, bucket, enabled).await
    }
    async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, ProtocolS3Error> {
        FakeS3::get_object_version(self, bucket, key, version_id).await
    }
    async fn list_object_versions(
        &self,
        bucket: &str,
    ) -> Result<Vec<ProtocolObjectVersion>, ProtocolS3Error> {
        FakeS3::list_object_versions(self, bucket).await
    }
    async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::delete_object_version(self, bucket, key, version_id).await
    }
}

#[async_trait]
impl ProtocolBucketConfigPort for FakeS3 {
    async fn put_public_access_block(
        &self,
        bucket: &str,
        configuration: ProtocolPublicAccessBlock,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::put_public_access_block(self, bucket, configuration).await
    }
    async fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<ProtocolPublicAccessBlock, ProtocolS3Error> {
        FakeS3::get_public_access_block(self, bucket).await
    }
    async fn delete_public_access_block(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        FakeS3::delete_public_access_block(self, bucket).await
    }
}

fn observed<T>(status: u16, value: T) -> ProtocolS3Response<T> {
    ProtocolS3Response {
        value,
        status,
        request_id: Some(format!("fake-{status}")),
    }
}

#[async_trait]
impl ProtocolCompatibilityRegressionPort for FakeS3 {
    async fn list_objects_v2_page(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: &str,
        max_keys: i32,
        continuation_token: Option<&str>,
    ) -> Result<ProtocolS3Response<ProtocolListObjectsPage>, ProtocolS3Error> {
        let mut entries = BTreeSet::new();
        for key in self.list_objects(bucket).await? {
            if let Some(suffix) = key.strip_prefix(prefix) {
                match suffix.split_once(delimiter) {
                    Some((dir, _)) => entries.insert((format!("{prefix}{dir}{delimiter}"), true)),
                    None => entries.insert((key, false)),
                };
            }
        }
        let mut entries: Vec<_> = entries.into_iter().collect();
        if self.0.lock().expect("state").reverse_listing_order {
            entries.reverse();
        }
        let offset: usize = continuation_token.map_or(0, |token| {
            token
                .strip_prefix("cursor:")
                .expect("issued token")
                .parse()
                .expect("offset")
        });
        let end = (offset + max_keys as usize).min(entries.len());
        let mut page = ProtocolListObjectsPage {
            keys: Vec::new(),
            common_prefixes: Vec::new(),
            key_count: Some((end - offset) as i32),
            is_truncated: Some(end < entries.len()),
            next_continuation_token: (end < entries.len()).then(|| format!("cursor:{end}")),
        };
        for (name, grouped) in entries.into_iter().skip(offset).take(end - offset) {
            if grouped {
                page.common_prefixes.push(name);
            } else {
                page.keys.push(name);
            }
        }
        if offset == max_keys as usize
            && let Some(change) = self.0.lock().expect("state").change_second_listing_page
        {
            change(prefix, &mut page);
        }
        Ok(observed(200, page))
    }

    async fn enable_bucket_logging(
        &self,
        bucket: &str,
        target: &str,
        prefix: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        assert!(
            state.buckets.contains(bucket) && state.buckets.contains(target) && bucket != target
        );
        if state.skip_config_install != Some(BucketSubresource::Logging) {
            state
                .bucket_logging
                .insert(bucket.to_string(), (target.to_string(), prefix.to_string()));
            state.objects.insert(
                (target.to_string(), format!("{prefix}access-log")),
                b"log entry".to_vec(),
            );
        }
        Ok(observed(200, ()))
    }

    async fn get_bucket_logging(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<Option<(String, String)>>, ProtocolS3Error> {
        Ok(observed(
            200,
            self.0
                .lock()
                .expect("state")
                .bucket_logging
                .get(bucket)
                .cloned(),
        ))
    }

    async fn enable_bucket_event_bridge(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if state.skip_config_install != Some(BucketSubresource::Notification) {
            state.event_bridge_buckets.insert(bucket.to_string());
        }
        Ok(observed(200, ()))
    }

    async fn get_bucket_notifications(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<ProtocolBucketNotifications>, ProtocolS3Error> {
        Ok(observed(
            200,
            ProtocolBucketNotifications {
                event_bridge: self
                    .0
                    .lock()
                    .expect("state")
                    .event_bridge_buckets
                    .contains(bucket),
                other_destinations: 0,
            },
        ))
    }

    async fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        let object_key = (bucket.to_string(), key.to_string());
        let precondition_failed = !state.ignore_put_preconditions
            && match precondition {
                ProtocolWritePrecondition::IfNoneMatchAny => {
                    state.objects.contains_key(&object_key)
                }
                ProtocolWritePrecondition::IfMatch(expected) => {
                    state.object_etags.get(&object_key) != Some(expected)
                }
            };
        if precondition_failed {
            if state.overwrite_on_rejected_put {
                state.objects.insert(object_key.clone(), body.to_vec());
                state.object_etags.insert(object_key, quoted_etag(body));
            }
            return Err(ProtocolS3Error {
                code: "PreconditionFailed".to_string(),
                status: Some(412),
                request_id: Some("fake".to_string()),
            });
        }
        let etag = quoted_etag(body);
        state.objects.insert(object_key.clone(), body.to_vec());
        state.object_etags.insert(object_key, etag.clone());
        Ok(etag)
    }

    async fn complete_multipart_upload_conditional(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        let coordinates = (bucket.to_string(), key.to_string(), upload_id.to_string());
        let object_key = (bucket.to_string(), key.to_string());
        let mut state = self.0.lock().expect("state");
        let precondition_failed = !state.ignore_multipart_preconditions
            && match precondition {
                ProtocolWritePrecondition::IfNoneMatchAny => {
                    state.objects.contains_key(&object_key)
                }
                ProtocolWritePrecondition::IfMatch(expected) => {
                    state.object_etags.get(&object_key) != Some(expected)
                }
            };
        if precondition_failed {
            return Err(ProtocolS3Error {
                code: "PreconditionFailed".to_string(),
                status: Some(412),
                request_id: Some("fake".to_string()),
            });
        }
        let uploaded = state
            .multipart_uploads
            .remove(&coordinates)
            .ok_or_else(no_such_upload)?;
        state.multipart_declared_checksums.remove(&coordinates);
        let mut body = Vec::new();
        for part in parts {
            body.extend(uploaded.get(&part.part_number).ok_or_else(no_such_upload)?);
        }
        let etag = quoted_etag(&body);
        state.objects.insert(object_key.clone(), body);
        state.object_etags.insert(object_key, etag.clone());
        state.completed_uploads.insert(coordinates);
        Ok(etag)
    }

    async fn create_multipart_upload_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        algorithm: ProtocolChecksumAlgorithm,
    ) -> Result<String, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        state.next_id += 1;
        let upload_id = format!("upload-{}", state.next_id);
        let coordinates = (bucket.to_string(), key.to_string(), upload_id.clone());
        state
            .multipart_uploads
            .insert(coordinates.clone(), BTreeMap::new());
        state
            .multipart_declared_checksums
            .insert(coordinates, algorithm);
        Ok(upload_id)
    }

    async fn upload_part_with_explicit_checksum(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
        checksum: Option<(ProtocolChecksumAlgorithm, &str)>,
    ) -> Result<String, ProtocolS3Error> {
        let coordinates = (bucket.to_string(), key.to_string(), upload_id.to_string());
        let mut state = self.0.lock().expect("state");
        let declared = state
            .multipart_declared_checksums
            .get(&coordinates)
            .copied();
        if let Some(expected_algo) = declared {
            match checksum {
                None => {
                    if state.multipart_checksum_500_on_missing {
                        return Err(ProtocolS3Error {
                            code: "InternalError".to_string(),
                            status: Some(500),
                            request_id: Some("fake".to_string()),
                        });
                    }
                    return Err(ProtocolS3Error {
                        code: "InvalidRequest".to_string(),
                        status: Some(400),
                        request_id: Some("fake".to_string()),
                    });
                }
                Some((actual_algo, _)) if actual_algo != expected_algo => {
                    if state.multipart_checksum_500_on_wrong_algo {
                        return Err(ProtocolS3Error {
                            code: "InternalError".to_string(),
                            status: Some(500),
                            request_id: Some("fake".to_string()),
                        });
                    }
                    return Err(ProtocolS3Error {
                        code: "InvalidRequest".to_string(),
                        status: Some(400),
                        request_id: Some("fake".to_string()),
                    });
                }
                Some((ProtocolChecksumAlgorithm::Sha256, provided)) => {
                    let expected_digest = sha256_checksum_base64(body);
                    if provided != expected_digest && !state.multipart_checksum_accept_corrupted {
                        return Err(ProtocolS3Error {
                            code: "BadDigest".to_string(),
                            status: Some(400),
                            request_id: Some("fake".to_string()),
                        });
                    }
                }
                Some(_) => {}
            }
        }
        state
            .multipart_uploads
            .get_mut(&coordinates)
            .ok_or_else(no_such_upload)?
            .insert(part_number, body.to_vec());
        Ok(format!("\"etag-{part_number}\""))
    }

    async fn delete_bucket_subresource(
        &self,
        bucket: &str,
        subresource: BucketSubresource,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        if !state.buckets.contains(bucket) {
            return Err(ProtocolS3Error {
                code: "NoSuchBucket".to_string(),
                status: Some(404),
                request_id: Some("fake".to_string()),
            });
        }
        if state.reject_repeat_delete == Some(subresource)
            && match subresource {
                BucketSubresource::Logging => !state.bucket_logging.contains_key(bucket),
                BucketSubresource::Notification => !state.event_bridge_buckets.contains(bucket),
                _ => false,
            }
        {
            return Err(ProtocolS3Error {
                code: "NoSuchConfiguration".to_string(),
                status: Some(404),
                request_id: Some("fake-404".to_string()),
            });
        }
        if state.clear_both_configs_on_delete == Some(subresource) {
            state.bucket_logging.remove(bucket);
            state.event_bridge_buckets.remove(bucket);
        }
        if state.unsupported_subresource_delete_204 == Some(subresource)
            || state.preserve_deleted_config == Some(subresource)
        {
            return Ok(observed(204, ()));
        }
        match subresource {
            BucketSubresource::Logging => {
                state.bucket_logging.remove(bucket);
                Ok(observed(204, ()))
            }
            BucketSubresource::Notification => {
                state.event_bridge_buckets.remove(bucket);
                Ok(observed(204, ()))
            }
            _ => Err(ProtocolS3Error {
                code: "NotImplemented".to_string(),
                status: Some(501),
                request_id: Some("fake".to_string()),
            }),
        }
    }

    async fn head_object_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<ProtocolObjectMetadata, ProtocolS3Error> {
        let state = self.0.lock().expect("state");
        let coords = (bucket.to_string(), key.to_string());
        let body = state.objects.get(&coords).ok_or_else(no_such_key)?;
        let etag = state
            .object_etags
            .get(&coords)
            .cloned()
            .unwrap_or_else(|| quoted_etag(body));
        let last_modified = state
            .object_last_modified
            .get(&coords)
            .copied()
            .unwrap_or_else(|| ProtocolTimestamp::from_secs_and_nanos(1_700_000_000, 0));
        Ok(ProtocolObjectMetadata {
            etag,
            last_modified,
            size: body.len() as i64,
        })
    }

    async fn delete_objects_conditional(
        &self,
        bucket: &str,
        entries: &[ProtocolDeleteObjectEntry],
    ) -> Result<ProtocolDeleteObjectsResult, ProtocolS3Error> {
        let mut state = self.0.lock().expect("state");
        let mut deleted = Vec::new();
        let mut errors = Vec::new();
        for entry in entries {
            let coords = (bucket.to_string(), entry.key.clone());
            let Some(body) = state.objects.get(&coords) else {
                deleted.push(entry.key.clone());
                continue;
            };
            let current_etag = state
                .object_etags
                .get(&coords)
                .cloned()
                .unwrap_or_else(|| quoted_etag(body));
            let current_mtime = state
                .object_last_modified
                .get(&coords)
                .copied()
                .unwrap_or_else(|| ProtocolTimestamp::from_secs_and_nanos(1_700_000_000, 0));
            let current_size = body.len() as i64;
            let etag_ok = entry
                .etag
                .as_ref()
                .is_none_or(|expected| expected == &current_etag);
            let mtime_ok = entry
                .last_modified
                .is_none_or(|expected| expected == current_mtime);
            let size_ok = entry.size.is_none_or(|expected| expected == current_size);
            let precondition_failed =
                !state.ignore_delete_preconditions && (!etag_ok || !mtime_ok || !size_ok);
            if precondition_failed {
                if state.delete_on_rejected_precondition {
                    state.objects.remove(&coords);
                    state.object_etags.remove(&coords);
                    state.object_last_modified.remove(&coords);
                    state.completed_object_parts.remove(&coords);
                }
                errors.push(ProtocolDeleteObjectError {
                    key: entry.key.clone(),
                    code: "PreconditionFailed".to_string(),
                });
            } else {
                state.objects.remove(&coords);
                state.object_etags.remove(&coords);
                state.object_last_modified.remove(&coords);
                state.completed_object_parts.remove(&coords);
                deleted.push(entry.key.clone());
            }
        }
        if state.append_extra_delete_error
            && let Some(first) = entries.first()
        {
            errors.push(ProtocolDeleteObjectError {
                key: first.key.clone(),
                code: "AccessDenied".to_string(),
            });
        }
        Ok(ProtocolDeleteObjectsResult { deleted, errors })
    }

    async fn head_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        let mut result = self.get_object_part(bucket, key, part_number).await?;
        result.body.clear();
        Ok(result)
    }

    async fn get_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        let state = self.0.lock().expect("state");
        let coords = (bucket.to_string(), key.to_string());
        if !state.objects.contains_key(&coords) {
            return Err(no_such_key());
        }
        let parts = state
            .completed_object_parts
            .get(&coords)
            .ok_or_else(|| ProtocolS3Error {
                code: "InvalidPartNumber".to_string(),
                status: Some(400),
                request_id: Some("fake".to_string()),
            })?;
        if part_number <= 0 {
            return Err(ProtocolS3Error {
                code: "InvalidArgument".to_string(),
                status: Some(400),
                request_id: Some("fake".to_string()),
            });
        }
        let total_size: usize = parts.iter().map(|(_, bytes)| bytes.len()).sum();
        let selected = if state.lookup_part_by_ordinal {
            let idx = (part_number - 1) as usize;
            parts.get(idx).map(|(_, bytes)| {
                let offset: usize = parts[..idx].iter().map(|(_, b)| b.len()).sum();
                (offset, bytes)
            })
        } else {
            let mut offset = 0usize;
            let mut found = None;
            for (raw_num, bytes) in parts {
                if *raw_num == part_number {
                    found = Some((offset, bytes));
                    break;
                }
                offset += bytes.len();
            }
            found
        };
        let Some((offset, part_bytes)) = selected else {
            return Err(ProtocolS3Error {
                code: "InvalidPart".to_string(),
                status: Some(400),
                request_id: Some("fake".to_string()),
            });
        };
        if state.fail_zero_byte_tail_part_read && part_bytes.is_empty() {
            return Err(ProtocolS3Error {
                code: "InvalidRange".to_string(),
                status: Some(416),
                request_id: Some("fake".to_string()),
            });
        }
        let (status, content_range) = if part_bytes.is_empty() {
            if state.emit_content_range_on_zero_tail {
                (206, Some(format!("bytes {offset}-{offset}/{total_size}")))
            } else {
                (200, None)
            }
        } else {
            let end = offset + part_bytes.len() - 1;
            (206, Some(format!("bytes {offset}-{end}/{total_size}")))
        };
        Ok(ProtocolPartReadResult {
            status,
            content_length: part_bytes.len() as i64,
            content_range,
            parts_count: Some(parts.len() as i32),
            body: part_bytes.clone(),
        })
    }
}

fn quoted_etag(body: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(body));
    format!("\"{}\"", &digest[..32])
}

#[async_trait]
impl ProtocolS3CleanupPort for FakeS3 {
    async fn cleanup_head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolBucketPort::head_bucket(self, bucket).await
    }

    async fn cleanup_bucket_names(&self, prefix: &str) -> Result<Vec<String>, ProtocolS3Error> {
        FakeS3::list_buckets_with_prefix(self, prefix).await
    }
    async fn cleanup_exclusive_bucket(
        &self,
        ownership: ExclusiveBucketOwnership<'_>,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error> {
        let bucket = ownership.bucket();
        if include_versions {
            for version in FakeS3::list_object_versions(self, bucket).await? {
                FakeS3::delete_object_version(self, bucket, &version.key, &version.version_id)
                    .await?;
            }
        }
        for key in FakeS3::list_objects(self, bucket).await? {
            FakeS3::delete_object(self, bucket, &key).await?;
        }
        FakeS3::delete_bucket(self, bucket).await
    }
    async fn cleanup_object_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error> {
        if include_versions {
            for version in FakeS3::list_object_versions(self, bucket)
                .await?
                .into_iter()
                .filter(|version| version.key.starts_with(prefix))
            {
                FakeS3::delete_object_version(self, bucket, &version.key, &version.version_id)
                    .await?;
            }
        }
        for key in FakeS3::list_objects(self, bucket)
            .await?
            .into_iter()
            .filter(|key| key.starts_with(prefix))
        {
            FakeS3::delete_object(self, bucket, &key).await?;
        }
        Ok(())
    }
    async fn cleanup_object_prefix_exists(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<bool, ProtocolS3Error> {
        if FakeS3::list_objects(self, bucket)
            .await?
            .iter()
            .any(|key| key.starts_with(prefix))
        {
            return Ok(true);
        }
        Ok(include_versions
            && FakeS3::list_object_versions(self, bucket)
                .await?
                .iter()
                .any(|version| version.key.starts_with(prefix)))
    }
    async fn cleanup_abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::abort_multipart_upload(self, bucket, key, upload_id).await
    }
    async fn cleanup_multipart_upload_exists(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<bool, ProtocolS3Error> {
        Ok(FakeS3::list_multipart_uploads(self, bucket, key)
            .await?
            .iter()
            .any(|candidate| candidate == upload_id))
    }
    async fn cleanup_delete_bucket_policy(&self, _bucket: &str) -> Result<(), ProtocolS3Error> {
        Ok(())
    }
    async fn cleanup_bucket_policy_exists(&self, _bucket: &str) -> Result<bool, ProtocolS3Error> {
        Ok(false)
    }
    async fn cleanup_delete_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<(), ProtocolS3Error> {
        FakeS3::delete_public_access_block(self, bucket).await
    }
    async fn cleanup_public_access_block_exists(
        &self,
        bucket: &str,
    ) -> Result<bool, ProtocolS3Error> {
        Ok(self
            .0
            .lock()
            .expect("state")
            .public_access_blocks
            .contains_key(bucket))
    }
}

fn no_such_key() -> ProtocolS3Error {
    ProtocolS3Error {
        code: "NoSuchKey".to_string(),
        status: Some(404),
        request_id: Some("fake".to_string()),
    }
}

fn no_such_upload() -> ProtocolS3Error {
    ProtocolS3Error {
        code: "NoSuchUpload".to_string(),
        status: Some(404),
        request_id: Some("fake".to_string()),
    }
}

#[tokio::test]
async fn every_native_compatibility_case_passes_and_cleans() {
    for case_id in [
        COMPAT_BUCKET_HEAD,
        COMPAT_BUCKET_LIST_CREATE_DELETE,
        COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE,
        COMPAT_DELETE_OBJECTS_PRECONDITIONS,
        COMPAT_LIST_OBJECTS_BASIC,
        COMPAT_MULTI_OBJECT_DELETE,
        COMPAT_MULTIPART_CHECKSUM_ENFORCEMENT,
        COMPAT_MULTIPART_SPARSE_TAIL_PART_READ,
        COMPAT_MULTIPART_UPLOAD_SMALL,
        COMPAT_OBJECT_CONDITIONAL_WRITES,
        COMPAT_OBJECT_COPY_SAME_BUCKET,
        COMPAT_OBJECT_PUT_GET_DELETE,
        COMPAT_VERSIONING_HEAD_REMOVAL,
        PUBLIC_ACCESS_BLOCK_ROUND_TRIP,
    ] {
        let state = Arc::new(Mutex::new(State::default()));
        let s3 = FakeS3(state.clone());
        let dir = tempfile::tempdir().expect("tempdir");
        let fingerprint = TargetFingerprint::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "deployment",
            None,
            None,
        )
        .expect("fingerprint");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
        let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");
        let execution = run_compatibility_case(case_id, &namer, &mut registry, &s3).await;
        assert_eq!(
            execution.report.status,
            ProtocolCaseStatus::Passed,
            "{case_id}: {:?}",
            execution.report.failure
        );
        if case_id == COMPAT_LIST_OBJECTS_BASIC {
            let pages: Vec<_> = execution
                .report
                .assertions
                .iter()
                .filter(|entry| entry.operation.starts_with("list-objects-delimited-page-"))
                .collect();
            assert_eq!(pages.len(), 3);
            for (index, entry) in pages.iter().enumerate() {
                assert_eq!(
                    entry.operation,
                    format!("list-objects-delimited-page-{}", index + 1)
                );
                assert_eq!(entry.http_status, Some(200));
                assert_eq!(entry.request_id.as_deref(), Some("fake-200"));
            }
        }
        if case_id == COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE {
            let log_target = namer.bucket(case_id, 1).expect("log target");
            let prefix = format!("cases/{case_id}/");
            assert!(
                registry
                    .pending_cleanup()
                    .any(
                        |resource| resource.bucket.as_deref() == Some(log_target.as_str())
                            && resource.key_prefix.as_deref() == Some(prefix.as_str())
                    )
            );
        }
        let cleanup = cleanup_registered_resources(&mut registry, &UnusedAdmin, &s3).await;
        assert!(cleanup.succeeded, "{case_id}");
        let current = state.lock().expect("state");
        assert!(current.buckets.is_empty(), "{case_id}");
        assert!(current.objects.is_empty(), "{case_id}");
        assert!(current.versions.is_empty(), "{case_id}");
        assert!(current.multipart_uploads.is_empty(), "{case_id}");
        assert!(current.public_access_blocks.is_empty(), "{case_id}");
    }
}

async fn run_case_with_state(case_id: &str, state: State) -> (ProtocolCaseStatus, Option<String>) {
    let state = Arc::new(Mutex::new(state));
    let s3 = FakeS3(state.clone());
    let dir = tempfile::tempdir().expect("tempdir");
    let fingerprint = TargetFingerprint::new(
        "http://127.0.0.1:9000",
        "us-east-1",
        "deployment",
        None,
        None,
    )
    .expect("fingerprint");
    let mut registry = ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
    let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");
    let execution = run_compatibility_case(case_id, &namer, &mut registry, &s3).await;
    let cleanup = cleanup_registered_resources(&mut registry, &UnusedAdmin, &s3).await;
    assert!(
        cleanup.succeeded,
        "cleanup must succeed even after regression failure"
    );
    let current = state.lock().expect("state");
    assert!(current.buckets.is_empty());
    assert!(current.objects.is_empty());
    assert!(current.versions.is_empty());
    assert!(current.multipart_uploads.is_empty());
    (execution.report.status, execution.report.failure)
}

#[tokio::test]
async fn versioning_detects_unreadable_history_and_incorrect_marker_removal() {
    for (expected, state) in [
        (
            "unexpected version history under delete marker",
            State {
                misreport_version_under_marker: true,
                ..Default::default()
            },
        ),
        (
            "get-version-0-under-delete-marker",
            State {
                hide_versions_under_marker: true,
                ..Default::default()
            },
        ),
        (
            "did not restore the preceding version",
            State {
                change_versions_after_marker_removal: Some(|versions| versions.reverse()),
                ..Default::default()
            },
        ),
        (
            "unexpected version history after marker removal",
            State {
                change_versions_after_marker_removal: Some(|versions| {
                    versions[0].id.push_str("-changed")
                }),
                ..Default::default()
            },
        ),
    ] {
        let (status, failure) = run_case_with_state(COMPAT_VERSIONING_HEAD_REMOVAL, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{expected}");
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains(expected)),
            "{failure:?}"
        );
    }
}

#[tokio::test]
async fn delimited_listing_detects_wrong_pages_and_cleans_after_failure() {
    type ChangePage = fn(&str, &mut ProtocolListObjectsPage);
    let regressions: &[(&str, ChangePage)] = &[
        ("expected Contents", |prefix, page| {
            page.keys[0] = format!("{prefix}a")
        }),
        ("expected CommonPrefixes", |prefix, page| {
            page.common_prefixes[0] = format!("{prefix}b/")
        }),
        ("omitted entries", |_, page| page.is_truncated = Some(false)),
        ("MaxKeys", |_, page| page.keys.push("extra".to_string())),
        ("KeyCount", |_, page| page.key_count = Some(1)),
        ("omitted IsTruncated", |_, page| page.is_truncated = None),
        ("omitted NextContinuationToken", |_, page| {
            page.next_continuation_token = None
        }),
        ("repeated a continuation token", |_, page| {
            page.next_continuation_token = Some("cursor:2".to_string())
        }),
    ];
    for &(expected, change) in regressions {
        let state = State {
            change_second_listing_page: Some(change),
            ..State::default()
        };
        let (status, failure) = run_case_with_state(COMPAT_LIST_OBJECTS_BASIC, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{expected}");
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains(expected)),
            "{failure:?}"
        );
    }
}

#[tokio::test]
async fn delimited_listing_rejects_complete_results_in_reverse_order() {
    let state = State {
        reverse_listing_order: true,
        ..State::default()
    };
    let (status, failure) = run_case_with_state(COMPAT_LIST_OBJECTS_BASIC, state).await;
    assert_eq!(status, ProtocolCaseStatus::Failed);
    assert!(
        failure
            .as_deref()
            .is_some_and(|message| message.contains("page-1 expected Contents")),
        "{failure:?}"
    );
}

#[tokio::test]
async fn conditional_writes_detect_ignored_preconditions_and_mutated_payloads() {
    for (label, state) in [
        (
            "ignored PutObject preconditions",
            State {
                ignore_put_preconditions: true,
                ..State::default()
            },
        ),
        (
            "ignored CompleteMultipartUpload preconditions",
            State {
                ignore_multipart_preconditions: true,
                ..State::default()
            },
        ),
        (
            "overwritten payload on rejected PutObject",
            State {
                overwrite_on_rejected_put: true,
                ..State::default()
            },
        ),
    ] {
        let (status, failure) = run_case_with_state(COMPAT_OBJECT_CONDITIONAL_WRITES, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{label}: {failure:?}");
    }
}

#[tokio::test]
async fn multipart_replacement_and_abort_require_the_expected_bytes_and_errors() {
    for (operation, state) in [
        (
            "replacement part",
            State {
                keep_original_part: true,
                ..Default::default()
            },
        ),
        (
            "complete-multipart-upload-after-abort",
            State {
                ignore_abort: true,
                ..Default::default()
            },
        ),
        (
            "get-object-after-multipart-abort",
            State {
                publish_aborted_object: true,
                ..Default::default()
            },
        ),
        (
            "expected HTTP status",
            State {
                missing_upload_http_status: Some(500),
                ..Default::default()
            },
        ),
    ] {
        let (status, failure) = run_case_with_state(COMPAT_MULTIPART_UPLOAD_SMALL, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{operation}");
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains(operation)),
            "{failure:?}"
        );
    }

    let embedded = State {
        missing_upload_http_status: Some(200),
        ..Default::default()
    };
    let (status, failure) = run_case_with_state(COMPAT_MULTIPART_UPLOAD_SMALL, embedded).await;
    assert_eq!(status, ProtocolCaseStatus::Passed, "{failure:?}");
}

#[tokio::test]
async fn multipart_checksum_enforcement_detects_500_and_corrupted_digest_regressions() {
    for (label, state) in [
        (
            "missing checksum returns 500 InternalError",
            State {
                multipart_checksum_500_on_missing: true,
                ..State::default()
            },
        ),
        (
            "wrong algorithm returns 500 InternalError",
            State {
                multipart_checksum_500_on_wrong_algo: true,
                ..State::default()
            },
        ),
        (
            "corrupted SHA256 accepted with 200 OK",
            State {
                multipart_checksum_accept_corrupted: true,
                ..State::default()
            },
        ),
    ] {
        let (status, failure) =
            run_case_with_state(COMPAT_MULTIPART_CHECKSUM_ENFORCEMENT, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{label}: {failure:?}");
    }
}

#[tokio::test]
async fn unsupported_bucket_subresource_delete_detects_204_regression() {
    for subresource in [
        BucketSubresource::Accelerate,
        BucketSubresource::RequestPayment,
    ] {
        let (status, failure) = run_case_with_state(
            COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE,
            State {
                unsupported_subresource_delete_204: Some(subresource),
                ..State::default()
            },
        )
        .await;
        assert_eq!(status, ProtocolCaseStatus::Failed);
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains("501") && message.contains("succeeded")),
            "{failure:?}"
        );
    }
}

#[tokio::test]
async fn config_delete_requires_observable_settings_before_and_after_deletion() {
    for subresource in [BucketSubresource::Logging, BucketSubresource::Notification] {
        for (state, expected) in [
            (
                State {
                    skip_config_install: Some(subresource),
                    ..Default::default()
                },
                "before-delete".to_string(),
            ),
            (
                State {
                    preserve_deleted_config: Some(subresource),
                    ..Default::default()
                },
                format!("after-delete-{}", subresource.query_key()),
            ),
        ] {
            let (status, failure) =
                run_case_with_state(COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE, state).await;
            assert_eq!(status, ProtocolCaseStatus::Failed);
            assert!(
                failure
                    .as_deref()
                    .is_some_and(|message| message.contains(&expected)),
                "{failure:?}"
            );
        }
    }
}

#[tokio::test]
async fn bucket_subresource_deletes_preserve_unrelated_configurations() {
    for (subresource, changed) in [
        (BucketSubresource::Logging, "notifications"),
        (BucketSubresource::Notification, "logging"),
        (BucketSubresource::Accelerate, "logging"),
        (BucketSubresource::RequestPayment, "logging"),
    ] {
        let (status, failure) = run_case_with_state(
            COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE,
            State {
                clear_both_configs_on_delete: Some(subresource),
                ..State::default()
            },
        )
        .await;
        assert_eq!(status, ProtocolCaseStatus::Failed);
        let expected = format!(
            "after-delete-{}: expected {changed}",
            subresource.query_key()
        );
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains(&expected)),
            "{failure:?}"
        );
    }
}

#[tokio::test]
async fn repeated_config_deletes_still_require_204() {
    for subresource in [BucketSubresource::Logging, BucketSubresource::Notification] {
        let (status, failure) = run_case_with_state(
            COMPAT_BUCKET_UNSUPPORTED_SUBRESOURCE_DELETE,
            State {
                reject_repeat_delete: Some(subresource),
                ..State::default()
            },
        )
        .await;
        assert_eq!(status, ProtocolCaseStatus::Failed);
        assert!(
            failure.as_deref().is_some_and(
                |message| message.contains(&format!("{}-repeat", subresource.query_key()))
            ),
            "{failure:?}"
        );
    }
}

#[test]
fn crc32_ieee_checksum_matches_standard_vector() {
    // IEEE CRC32("123456789") = 0xCBF43926 -> big-endian bytes [0xcb, 0xf4, 0x39, 0x26] -> "y/Q5Jg=="
    assert_eq!(crc32_ieee_checksum_base64(b"123456789"), "y/Q5Jg==");
}

#[tokio::test]
async fn setup_failure_is_reported_and_registered_resource_is_cleaned() {
    let state = Arc::new(Mutex::new(State {
        fail_bucket_creation: true,
        ..State::default()
    }));
    let s3 = FakeS3(state.clone());
    let dir = tempfile::tempdir().expect("tempdir");
    let fingerprint = TargetFingerprint::new(
        "http://127.0.0.1:9000",
        "us-east-1",
        "deployment",
        None,
        None,
    )
    .expect("fingerprint");
    let mut registry = ResourceRegistry::create(dir.path(), "run", fingerprint).expect("registry");
    let namer = ProtocolResourceNamer::new("s3c", "s3chaos", "run").expect("namer");

    let execution = run_compatibility_case(COMPAT_BUCKET_HEAD, &namer, &mut registry, &s3).await;
    assert_eq!(execution.report.status, ProtocolCaseStatus::Failed);
    assert_eq!(execution.report.failure_phase.as_deref(), Some("setup"));

    let cleanup = cleanup_registered_resources(&mut registry, &UnusedAdmin, &s3).await;
    assert!(cleanup.succeeded);
    assert!(state.lock().expect("state").buckets.is_empty());
}

#[tokio::test]
async fn delete_objects_preconditions_detects_ignored_preconditions_and_mutated_objects() {
    for (label, state) in [
        (
            "ignored DeleteObjects preconditions",
            State {
                ignore_delete_preconditions: true,
                ..State::default()
            },
        ),
        (
            "object deleted despite PreconditionFailed error",
            State {
                delete_on_rejected_precondition: true,
                ..State::default()
            },
        ),
        (
            "extra AccessDenied error appended to mismatch response",
            State {
                append_extra_delete_error: true,
                ..State::default()
            },
        ),
    ] {
        let (status, failure) =
            run_case_with_state(COMPAT_DELETE_OBJECTS_PRECONDITIONS, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{label}: {failure:?}");
    }
}

#[tokio::test]
async fn sparse_multipart_tail_part_read_detects_ordinal_lookup_and_zero_tail_bugs() {
    for (label, state) in [
        (
            "partNumber lookup by ordinal instead of uploaded part number",
            State {
                lookup_part_by_ordinal: true,
                ..State::default()
            },
        ),
        (
            "0-byte tail part fails partNumber read with 416",
            State {
                fail_zero_byte_tail_part_read: true,
                ..State::default()
            },
        ),
        (
            "0-byte tail part returns 206 with Content-Range instead of 200 without Content-Range",
            State {
                emit_content_range_on_zero_tail: true,
                ..State::default()
            },
        ),
    ] {
        let (status, failure) =
            run_case_with_state(COMPAT_MULTIPART_SPARSE_TAIL_PART_READ, state).await;
        assert_eq!(status, ProtocolCaseStatus::Failed, "{label}: {failure:?}");
    }
}
