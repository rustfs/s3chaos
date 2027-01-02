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

use std::fmt;
use std::time::Duration;

use crate::protocol::{
    fixture::registry::{ResourceHandle, ResourceKind, ResourceRegistry, ResourceState},
    ports::{
        ExclusiveBucketOwnership, ProtocolAdminCleanupPort, ProtocolAdminError,
        ProtocolExternalIdentityError, ProtocolExternalIdentityPort, ProtocolS3CleanupPort,
        ProtocolS3Error,
    },
    reporting::{ProtocolCleanupAttempt, ProtocolCleanupReport, ProtocolCleanupRetryObservation},
    suite_plan::ProtocolCleanupRetryPolicy,
};

pub(crate) async fn cleanup_registered_resources(
    registry: &mut ResourceRegistry,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
) -> ProtocolCleanupReport {
    cleanup_registered_resources_with_external(registry, admin, s3, None).await
}

pub(crate) async fn cleanup_registered_resources_with_external(
    registry: &mut ResourceRegistry,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
    external_identity: Option<&dyn ProtocolExternalIdentityPort>,
) -> ProtocolCleanupReport {
    let mut resources = match registry.cleanup_order() {
        Ok(resources) => resources,
        Err(error) => {
            let leftovers = registry
                .pending_cleanup()
                .map(|resource| resource.id.clone())
                .collect();
            return ProtocolCleanupReport {
                api_version: registry.api_version.clone(),
                kind: "ProtocolCleanupReport".to_string(),
                attempts: vec![ProtocolCleanupAttempt {
                    resource_id: "registry".to_string(),
                    resource_kind: "registry".to_string(),
                    resource_name: registry.path().display().to_string(),
                    retry_count: 0,
                    retry_history: Vec::new(),
                    succeeded: false,
                    error: Some(error.to_string()),
                }],
                leftovers,
                succeeded: false,
            };
        }
    };
    for resource in &mut resources {
        if resource.kind == ResourceKind::StsSession && resource.principal.is_none() {
            resource.principal = resource.depends_on.iter().find_map(|dependency| {
                registry
                    .resources
                    .iter()
                    .find(|candidate| {
                        candidate.id == *dependency && candidate.kind == ResourceKind::IamUser
                    })
                    .map(|parent| parent.name.clone())
            });
        }
    }
    let mut attempts = Vec::new();
    let versioned_cleanup = registry.versioned_cleanup;

    for resource in resources {
        let unconfirmed_bucket = unconfirmed_bucket_for_cleanup(&resource, registry)
            .map(|bucket| (bucket.name.clone(), bucket.state));
        let retained_error = unconfirmed_bucket.as_ref().and(resource.last_error.clone());
        let start_result = if resource.state == ResourceState::CleanupAttempted {
            Ok(())
        } else {
            registry.transition(
                &resource.id,
                ResourceState::CleanupAttempted,
                retained_error.clone(),
            )
        };
        let cleanup_result = if let Some((bucket, creation_state)) = unconfirmed_bucket {
            verify_unconfirmed_bucket_absence(&bucket, creation_state, s3).await
        } else {
            cleanup_resource_with_retry(&resource, admin, s3, external_identity, versioned_cleanup)
                .await
        };
        let state = if cleanup_result.is_ok() {
            ResourceState::Cleaned
        } else {
            ResourceState::Failed
        };
        let cleanup_error = cleanup_result
            .as_ref()
            .err()
            .map(|failure| failure.error.to_string());
        let finish_result = if start_result.is_ok() {
            registry.transition(
                &resource.id,
                state,
                retained_error.or_else(|| cleanup_error.clone()),
            )
        } else {
            Ok(())
        };
        let errors = [
            start_result
                .err()
                .map(|error| format!("record cleanup start: {error}")),
            cleanup_error,
            finish_result
                .err()
                .map(|error| format!("record cleanup result: {error}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        let succeeded = errors.is_empty();
        attempts.push(ProtocolCleanupAttempt {
            resource_id: resource.id,
            resource_kind: resource.kind.as_str().to_string(),
            resource_name: resource.name,
            retry_count: cleanup_result
                .as_ref()
                .map(|success| success.retry_count)
                .unwrap_or_else(|failure| failure.retry_count),
            retry_history: cleanup_result
                .as_ref()
                .map(|success| success.retry_history.clone())
                .unwrap_or_else(|failure| failure.retry_history.clone()),
            succeeded,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        });
    }

    let leftovers = registry
        .pending_cleanup()
        .map(|resource| resource.id.clone())
        .collect::<Vec<_>>();
    ProtocolCleanupReport {
        api_version: registry.api_version.clone(),
        kind: "ProtocolCleanupReport".to_string(),
        attempts,
        succeeded: leftovers.is_empty(),
        leftovers,
    }
}

fn unconfirmed_bucket_for_cleanup<'a>(
    resource: &'a ResourceHandle,
    registry: &'a ResourceRegistry,
) -> Option<&'a ResourceHandle> {
    if resource.kind == ResourceKind::Bucket {
        return (!resource.bucket_creation_confirmed).then_some(resource);
    }
    let bucket = match resource.kind {
        ResourceKind::BucketPolicy | ResourceKind::PublicAccessBlock => resource.name.as_str(),
        ResourceKind::ObjectPrefix | ResourceKind::MultipartUpload => resource.bucket.as_deref()?,
        _ => return None,
    };
    let mut matching = registry
        .resources
        .iter()
        .rev()
        .filter(|parent| parent.kind == ResourceKind::Bucket && parent.name == bucket);
    let parent = matching
        .clone()
        .find(|parent| resource.depends_on.contains(&parent.id))
        .or_else(|| matching.next())?;
    (!parent.bucket_creation_confirmed || parent.state == ResourceState::Cleaned).then_some(parent)
}

const CLEANUP_MUTATION_MAX_ATTEMPTS: usize =
    ProtocolCleanupRetryPolicy::STANDARD.mutation_max_attempts;
const CLEANUP_VERIFY_MAX_ATTEMPTS: usize =
    ProtocolCleanupRetryPolicy::STANDARD.verification_max_attempts;
#[cfg(not(test))]
const CLEANUP_RETRY_BASE: Duration =
    Duration::from_millis(ProtocolCleanupRetryPolicy::STANDARD.initial_backoff_millis);
#[cfg(test)]
const CLEANUP_RETRY_BASE: Duration = Duration::from_millis(1);
#[cfg(not(test))]
const CREATING_SETTLEMENT_ATTEMPTS: usize =
    ProtocolCleanupRetryPolicy::STANDARD.creating_settlement_attempts;
#[cfg(test)]
const CREATING_SETTLEMENT_ATTEMPTS: usize = 3;
#[cfg(not(test))]
const CREATING_SETTLEMENT_INTERVAL: Duration =
    Duration::from_millis(ProtocolCleanupRetryPolicy::STANDARD.creating_settlement_interval_millis);
#[cfg(test)]
const CREATING_SETTLEMENT_INTERVAL: Duration = Duration::from_millis(1);

struct CleanupSuccess {
    retry_count: usize,
    retry_history: Vec<ProtocolCleanupRetryObservation>,
}

struct CleanupFailure {
    retry_count: usize,
    retry_history: Vec<ProtocolCleanupRetryObservation>,
    error: CleanupError,
}

async fn verify_unconfirmed_bucket_absence(
    bucket: &str,
    creation_state: ResourceState,
    s3: &impl ProtocolS3CleanupPort,
) -> std::result::Result<CleanupSuccess, CleanupFailure> {
    let settlement_attempts = if matches!(
        creation_state,
        ResourceState::Creating | ResourceState::Failed | ResourceState::CleanupAttempted
    ) {
        CREATING_SETTLEMENT_ATTEMPTS
    } else {
        0
    };
    let mut retry_history = Vec::new();
    loop {
        let result = s3.cleanup_head_bucket(bucket).await;
        if !result
            .as_ref()
            .is_err_and(ProtocolS3Error::is_head_bucket_not_found)
        {
            let observation = match result {
                Ok(()) => "bucket exists".to_string(),
                Err(error) => error.to_string(),
            };
            return Err(CleanupFailure {
                retry_count: retry_history.len(),
                retry_history,
                error: CleanupError::Contract(format!(
                    "bucket {bucket} has no confirmed ownership for cleanup; HEAD: {observation}"
                )),
            });
        }
        if retry_history.len() == settlement_attempts {
            return Ok(CleanupSuccess {
                retry_count: retry_history.len(),
                retry_history,
            });
        }
        retry_history.push(pending_settlement_observation(retry_history.len() + 1));
        tokio::time::sleep(CREATING_SETTLEMENT_INTERVAL).await;
    }
}

fn pending_settlement_observation(attempt: usize) -> ProtocolCleanupRetryObservation {
    ProtocolCleanupRetryObservation {
        phase: "creating-settlement-verification".to_string(),
        attempt,
        backoff_millis: CREATING_SETTLEMENT_INTERVAL
            .as_millis()
            .min(u64::MAX as u128) as u64,
        error: "absence must remain stable until the cancellation settlement window closes"
            .to_string(),
    }
}

async fn cleanup_resource_with_retry(
    resource: &ResourceHandle,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
    external_identity: Option<&dyn ProtocolExternalIdentityPort>,
    versioned_cleanup: bool,
) -> std::result::Result<CleanupSuccess, CleanupFailure> {
    let mut retry_count = 0;
    let mut retry_history = Vec::new();
    let mut mutation_attempt = 0;
    loop {
        mutation_attempt += 1;
        match cleanup_resource(resource, admin, s3, external_identity, versioned_cleanup).await {
            Ok(()) => break,
            Err(error) if error.is_not_found_for(resource.kind) => break,
            Err(error)
                if error.is_transient() && mutation_attempt < CLEANUP_MUTATION_MAX_ATTEMPTS =>
            {
                let multiplier = 1u32 << (mutation_attempt - 1);
                let backoff = CLEANUP_RETRY_BASE * multiplier;
                retry_history.push(ProtocolCleanupRetryObservation {
                    phase: "mutation".to_string(),
                    attempt: mutation_attempt,
                    backoff_millis: backoff.as_millis().min(u64::MAX as u128) as u64,
                    error: error.to_string(),
                });
                tokio::time::sleep(backoff).await;
                retry_count += 1;
            }
            Err(error) => {
                return Err(CleanupFailure {
                    retry_count,
                    retry_history,
                    error,
                });
            }
        }
    }

    let mut verify_attempt = 0;
    loop {
        verify_attempt += 1;
        match verify_resource_absent(resource, admin, s3, external_identity, versioned_cleanup)
            .await
        {
            Ok(()) => break,
            Err(error) if error.is_transient() && verify_attempt < CLEANUP_VERIFY_MAX_ATTEMPTS => {
                let multiplier = 1u32 << (verify_attempt - 1);
                let backoff = CLEANUP_RETRY_BASE * multiplier;
                retry_history.push(ProtocolCleanupRetryObservation {
                    phase: "verification".to_string(),
                    attempt: verify_attempt,
                    backoff_millis: backoff.as_millis().min(u64::MAX as u128) as u64,
                    error: error.to_string(),
                });
                tokio::time::sleep(backoff).await;
                retry_count += 1;
            }
            Err(error) => {
                return Err(CleanupFailure {
                    retry_count,
                    retry_history,
                    error,
                });
            }
        }
    }

    if resource.state == ResourceState::Creating {
        settle_canceled_creation(
            resource,
            admin,
            s3,
            external_identity,
            versioned_cleanup,
            &mut retry_count,
            &mut retry_history,
        )
        .await?;
    }

    Ok(CleanupSuccess {
        retry_count,
        retry_history,
    })
}

/// A dropped client future cannot prove that the server abandoned an in-flight
/// create. Keep replaying the exact registered cleanup handle until absence has
/// remained stable for the bounded settlement window.
async fn settle_canceled_creation(
    resource: &ResourceHandle,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
    external_identity: Option<&dyn ProtocolExternalIdentityPort>,
    versioned_cleanup: bool,
    retry_count: &mut usize,
    retry_history: &mut Vec<ProtocolCleanupRetryObservation>,
) -> std::result::Result<(), CleanupFailure> {
    for attempt in 1..=CREATING_SETTLEMENT_ATTEMPTS {
        tokio::time::sleep(CREATING_SETTLEMENT_INTERVAL).await;
        let mutation =
            cleanup_resource(resource, admin, s3, external_identity, versioned_cleanup).await;
        if let Err(error) = mutation
            && !error.is_not_found_for(resource.kind)
        {
            retry_history.push(ProtocolCleanupRetryObservation {
                phase: "creating-settlement-mutation".to_string(),
                attempt,
                backoff_millis: CREATING_SETTLEMENT_INTERVAL
                    .as_millis()
                    .min(u64::MAX as u128) as u64,
                error: error.to_string(),
            });
            *retry_count += 1;
            if !error.is_transient() || attempt == CREATING_SETTLEMENT_ATTEMPTS {
                return Err(CleanupFailure {
                    retry_count: *retry_count,
                    retry_history: retry_history.clone(),
                    error,
                });
            }
            continue;
        }

        match verify_resource_absent(resource, admin, s3, external_identity, versioned_cleanup)
            .await
        {
            Ok(()) if attempt == CREATING_SETTLEMENT_ATTEMPTS => return Ok(()),
            Ok(()) => {
                retry_history.push(pending_settlement_observation(attempt));
                *retry_count += 1;
            }
            Err(error) => {
                retry_history.push(ProtocolCleanupRetryObservation {
                    phase: "creating-settlement-verification".to_string(),
                    attempt,
                    backoff_millis: CREATING_SETTLEMENT_INTERVAL
                        .as_millis()
                        .min(u64::MAX as u128) as u64,
                    error: error.to_string(),
                });
                *retry_count += 1;
                if !error.is_transient() || attempt == CREATING_SETTLEMENT_ATTEMPTS {
                    return Err(CleanupFailure {
                        retry_count: *retry_count,
                        retry_history: retry_history.clone(),
                        error,
                    });
                }
            }
        }
    }
    unreachable!("creating settlement has at least one attempt")
}

async fn verify_resource_absent(
    resource: &ResourceHandle,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
    external_identity: Option<&dyn ProtocolExternalIdentityPort>,
    versioned_cleanup: bool,
) -> std::result::Result<(), CleanupError> {
    match resource.kind {
        ResourceKind::Bucket => verify_exact_absence(
            resource,
            s3.cleanup_bucket_names(&resource.name)
                .await
                .map_err(CleanupError::S3)?,
        ),
        ResourceKind::BucketPolicy => match s3
            .cleanup_bucket_policy_exists(&resource.name)
            .await
            .map_err(CleanupError::S3)?
        {
            false => Ok(()),
            true => Err(CleanupError::NotConverged(format!(
                "bucket policy {} is still visible after deletion",
                resource.name
            ))),
        },
        ResourceKind::PublicAccessBlock => match s3
            .cleanup_public_access_block_exists(&resource.name)
            .await
            .map_err(CleanupError::S3)?
        {
            false => Ok(()),
            true => Err(CleanupError::NotConverged(format!(
                "public access block {} is still visible after deletion",
                resource.name
            ))),
        },
        ResourceKind::ExternalIdentitySubject => {
            let provider = external_identity.ok_or_else(|| {
                CleanupError::Contract("external identity cleanup port is unavailable".to_string())
            })?;
            verify_external_identity(resource, provider)?;
            match provider.subject_exists(&resource.name).await {
                Ok(false) => Ok(()),
                Ok(true) => Err(CleanupError::NotConverged(format!(
                    "external identity subject {} is still visible after deletion",
                    resource.name
                ))),
                Err(error) => Err(CleanupError::ExternalIdentity(error)),
            }
        }
        ResourceKind::MultipartUpload => {
            let bucket = resource.bucket.as_deref().ok_or_else(|| {
                CleanupError::Contract("multipart upload resource omitted bucket".to_string())
            })?;
            let key = resource.key_prefix.as_deref().ok_or_else(|| {
                CleanupError::Contract("multipart upload resource omitted object key".to_string())
            })?;
            let upload_id = multipart_upload_id(resource)?;
            let exists = s3
                .cleanup_multipart_upload_exists(bucket, key, upload_id)
                .await
                .map_err(CleanupError::S3)?;
            if !exists {
                Ok(())
            } else {
                Err(CleanupError::NotConverged(format!(
                    "multipart upload {upload_id} remains for {bucket}/{key}",
                )))
            }
        }
        ResourceKind::ObjectPrefix => {
            let bucket = resource.bucket.as_deref().ok_or_else(|| {
                CleanupError::Contract("object prefix resource omitted bucket".to_string())
            })?;
            let prefix = resource.key_prefix.as_deref().ok_or_else(|| {
                CleanupError::Contract("object prefix resource omitted key prefix".to_string())
            })?;
            if s3
                .cleanup_object_prefix_exists(bucket, prefix, versioned_cleanup)
                .await
                .map_err(CleanupError::S3)?
            {
                Err(CleanupError::NotConverged(format!(
                    "object prefix {bucket}/{prefix} is still visible after cleanup"
                )))
            } else {
                Ok(())
            }
        }
        ResourceKind::IamUser => {
            verify_admin_absence(resource, admin.users_with_prefix(&resource.name).await)
        }
        ResourceKind::IamPolicy => {
            verify_admin_absence(resource, admin.policies_with_prefix(&resource.name).await)
        }
        ResourceKind::IamGroup => {
            verify_admin_absence(resource, admin.groups_with_prefix(&resource.name).await)
        }
        ResourceKind::OidcProvider => match admin.oidc_provider_exists(&resource.name).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(CleanupError::NotConverged(format!(
                "OIDC provider {} is still visible after deletion",
                resource.name
            ))),
            Err(error) => Err(CleanupError::Admin(error)),
        },
        ResourceKind::IamPolicyAttachment => {
            let policy = resource.policy.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted policy".to_string())
            })?;
            let principal = resource.principal.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted principal".to_string())
            })?;
            let is_group = resource.is_group.ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted principal kind".to_string())
            })?;
            match admin.policy_attached(policy, principal, is_group).await {
                Ok(false) => Ok(()),
                Ok(true) => Err(CleanupError::NotConverged(format!(
                    "IAM policy {policy} is still attached to {principal}"
                ))),
                Err(error) => Err(CleanupError::Admin(error)),
            }
        }
        ResourceKind::IamGroupMembership => {
            let group = resource.group.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM group membership omitted group".to_string())
            })?;
            let member = resource.member.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM group membership omitted member".to_string())
            })?;
            match admin.group_contains_member(group, member).await {
                Ok(false) => Ok(()),
                Ok(true) => Err(CleanupError::NotConverged(format!(
                    "IAM user {member} is still a member of group {group}"
                ))),
                Err(error) => Err(CleanupError::Admin(error)),
            }
        }
        ResourceKind::StsSession => {
            let parent = resource.principal.as_deref().ok_or_else(|| {
                CleanupError::Contract("STS session omitted parent access key".to_string())
            })?;
            let provider = resource.identity_provider.as_deref().unwrap_or("builtin");
            match admin
                .sts_sessions_with_parent_for_provider(parent, provider)
                .await
            {
                Ok(sessions) if sessions.is_empty() => Ok(()),
                Ok(sessions) => Err(CleanupError::NotConverged(format!(
                    "{} STS session(s) remain for parent {parent}",
                    sessions.len()
                ))),
                Err(error) => Err(CleanupError::Admin(error)),
            }
        }
    }
}

fn verify_admin_absence(
    resource: &ResourceHandle,
    result: std::result::Result<Vec<String>, ProtocolAdminError>,
) -> std::result::Result<(), CleanupError> {
    match result {
        Ok(names) => verify_exact_absence(resource, names),
        Err(error) => Err(CleanupError::Admin(error)),
    }
}

fn verify_exact_absence(
    resource: &ResourceHandle,
    names: Vec<String>,
) -> std::result::Result<(), CleanupError> {
    if names.iter().any(|name| name == &resource.name) {
        Err(CleanupError::NotConverged(format!(
            "{} {} is still visible after deletion",
            resource.kind.as_str(),
            resource.name
        )))
    } else {
        Ok(())
    }
}

async fn cleanup_resource(
    resource: &ResourceHandle,
    admin: &impl ProtocolAdminCleanupPort,
    s3: &impl ProtocolS3CleanupPort,
    external_identity: Option<&dyn ProtocolExternalIdentityPort>,
    versioned_cleanup: bool,
) -> std::result::Result<(), CleanupError> {
    match resource.kind {
        ResourceKind::BucketPolicy => s3
            .cleanup_delete_bucket_policy(&resource.name)
            .await
            .map_err(CleanupError::S3),
        ResourceKind::PublicAccessBlock => s3
            .cleanup_delete_public_access_block(&resource.name)
            .await
            .map_err(CleanupError::S3),
        ResourceKind::MultipartUpload => {
            let bucket = resource.bucket.as_deref().ok_or_else(|| {
                CleanupError::Contract("multipart upload resource omitted bucket".to_string())
            })?;
            let key = resource.key_prefix.as_deref().ok_or_else(|| {
                CleanupError::Contract("multipart upload resource omitted object key".to_string())
            })?;
            let upload_id = multipart_upload_id(resource)?;
            s3.cleanup_abort_multipart_upload(bucket, key, upload_id)
                .await
                .map_err(CleanupError::S3)
        }
        ResourceKind::ExternalIdentitySubject => {
            let provider = external_identity.ok_or_else(|| {
                CleanupError::Contract("external identity cleanup port is unavailable".to_string())
            })?;
            verify_external_identity(resource, provider)?;
            provider
                .delete_subject(&resource.name)
                .await
                .map_err(CleanupError::ExternalIdentity)
        }
        ResourceKind::ObjectPrefix => {
            let bucket = resource.bucket.as_deref().ok_or_else(|| {
                CleanupError::Contract("object prefix resource omitted bucket".to_string())
            })?;
            let prefix = resource.key_prefix.as_deref().ok_or_else(|| {
                CleanupError::Contract("object prefix resource omitted key prefix".to_string())
            })?;
            s3.cleanup_object_prefix(bucket, prefix, versioned_cleanup)
                .await
                .map_err(CleanupError::S3)
        }
        ResourceKind::Bucket => s3
            .cleanup_exclusive_bucket(
                ExclusiveBucketOwnership::registry_owned(&resource.name),
                versioned_cleanup,
            )
            .await
            .map_err(CleanupError::S3),
        ResourceKind::IamPolicyAttachment => {
            let policy = resource.policy.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted policy".to_string())
            })?;
            let principal = resource.principal.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted principal".to_string())
            })?;
            let is_group = resource.is_group.ok_or_else(|| {
                CleanupError::Contract("IAM policy attachment omitted principal kind".to_string())
            })?;
            admin
                .detach_policy(policy, principal, is_group)
                .await
                .map_err(CleanupError::Admin)
        }
        ResourceKind::IamGroupMembership => {
            let group = resource.group.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM group membership omitted group".to_string())
            })?;
            let member = resource.member.as_deref().ok_or_else(|| {
                CleanupError::Contract("IAM group membership omitted member".to_string())
            })?;
            admin
                .update_group_members(group, &[member.to_string()], true)
                .await
                .map_err(CleanupError::Admin)
        }
        ResourceKind::IamPolicy => admin
            .remove_policy(&resource.name)
            .await
            .map_err(CleanupError::Admin),
        ResourceKind::IamGroup => admin
            .remove_group(&resource.name)
            .await
            .map_err(CleanupError::Admin),
        ResourceKind::IamUser => admin
            .remove_user(&resource.name)
            .await
            .map_err(CleanupError::Admin),
        ResourceKind::OidcProvider => admin
            .delete_oidc_provider_config(&resource.name)
            .await
            .map_err(CleanupError::Admin),
        ResourceKind::StsSession => {
            let parent = resource.principal.as_deref().ok_or_else(|| {
                CleanupError::Contract("STS session omitted parent access key".to_string())
            })?;
            let provider = resource.identity_provider.as_deref().unwrap_or("builtin");
            admin
                .revoke_sts_sessions_for_provider(parent, provider)
                .await
                .map_err(CleanupError::Admin)
        }
    }
}

fn multipart_upload_id(resource: &ResourceHandle) -> std::result::Result<&str, CleanupError> {
    resource.upload_id.as_deref().ok_or_else(|| {
        CleanupError::Contract(format!(
            "multipart upload {} omitted uploadId; refusing unscoped cleanup",
            resource.name
        ))
    })
}

fn verify_external_identity(
    resource: &ResourceHandle,
    provider: &dyn ProtocolExternalIdentityPort,
) -> std::result::Result<(), CleanupError> {
    let expected = resource.external_identity.as_ref().ok_or_else(|| {
        CleanupError::Contract("external identity subject omitted provider coordinates".to_string())
    })?;
    let actual = provider.coordinates();
    if expected != &actual {
        return Err(CleanupError::Contract(format!(
            "external identity coordinates mismatch: registry={expected:?} adapter={actual:?}"
        )));
    }
    Ok(())
}

enum CleanupError {
    S3(ProtocolS3Error),
    Admin(ProtocolAdminError),
    ExternalIdentity(ProtocolExternalIdentityError),
    Contract(String),
    NotConverged(String),
}

impl CleanupError {
    fn is_not_found_for(&self, kind: ResourceKind) -> bool {
        match (kind, self) {
            (ResourceKind::BucketPolicy, Self::S3(error)) => {
                matches!(error.code.as_str(), "NoSuchBucketPolicy" | "NoSuchBucket")
            }
            (ResourceKind::PublicAccessBlock, Self::S3(error)) => matches!(
                error.code.as_str(),
                "NoSuchPublicAccessBlockConfiguration" | "NoSuchBucket"
            ),
            (ResourceKind::ExternalIdentitySubject, Self::ExternalIdentity(error)) => {
                error.code == "NoSuchExternalIdentitySubject"
            }
            (ResourceKind::Bucket, Self::S3(error)) => error.code == "NoSuchBucket",
            (ResourceKind::ObjectPrefix, Self::S3(error)) => {
                matches!(error.code.as_str(), "NoSuchBucket" | "NoSuchKey")
            }
            (ResourceKind::MultipartUpload, Self::S3(error)) => {
                matches!(error.code.as_str(), "NoSuchBucket" | "NoSuchUpload")
            }
            (ResourceKind::IamUser, Self::Admin(error)) => {
                matches!(error.code.as_str(), "NoSuchUser" | "NoSuchEntity")
            }
            (ResourceKind::IamPolicy, Self::Admin(error)) => {
                matches!(error.code.as_str(), "NoSuchPolicy" | "NoSuchEntity")
            }
            (ResourceKind::IamGroup, Self::Admin(error)) => {
                matches!(error.code.as_str(), "NoSuchGroup" | "NoSuchEntity")
            }
            (
                ResourceKind::IamPolicyAttachment | ResourceKind::IamGroupMembership,
                Self::Admin(error),
            ) => matches!(
                error.code.as_str(),
                "NoSuchUser" | "NoSuchGroup" | "NoSuchPolicy" | "NoSuchEntity"
            ),
            (ResourceKind::StsSession, Self::Admin(error)) => {
                matches!(error.code.as_str(), "NoSuchUser" | "NoSuchEntity")
            }
            (ResourceKind::OidcProvider, Self::Admin(error)) => {
                error.is_not_found() || error.status == Some(404)
            }
            _ => false,
        }
    }

    fn is_transient(&self) -> bool {
        match self {
            Self::S3(error) => error.is_transient(),
            Self::Admin(error) => error.is_transient(),
            Self::ExternalIdentity(error) => error.is_transient(),
            Self::Contract(_) => false,
            Self::NotConverged(_) => true,
        }
    }
}

impl fmt::Display for CleanupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3(error) => write!(
                formatter,
                "S3 cleanup failed: code={} status={} request_id={}",
                error.code,
                error
                    .status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                error.request_id.as_deref().unwrap_or("unknown")
            ),
            Self::Admin(error) => error.fmt(formatter),
            Self::ExternalIdentity(error) => error.fmt(formatter),
            Self::Contract(message) => formatter.write_str(message),
            Self::NotConverged(message) => formatter.write_str(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{cleanup_registered_resources, cleanup_registered_resources_with_external};
    use crate::protocol::{
        credentials::{ExternalIdentityCredential, WebIdentityToken},
        fixture::{
            registry::{RESOURCE_REGISTRY_FILE, ResourceKind, ResourceRegistry, ResourceState},
            resources::create_s3_bucket,
        },
        ports::{
            ExclusiveBucketOwnership, ProtocolAdminCleanupPort, ProtocolAdminError,
            ProtocolBucketPort, ProtocolExternalIdentityCoordinates, ProtocolExternalIdentityError,
            ProtocolExternalIdentityPort, ProtocolExternalIdentityProviderInfo,
            ProtocolObjectVersion, ProtocolS3CleanupPort, ProtocolS3Error,
        },
        suite_plan::TargetFingerprint,
    };
    use async_trait::async_trait;
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[derive(Clone, Default)]
    struct FakeAdmin;

    #[derive(Clone, Default)]
    struct EventuallyConsistentAdmin {
        attachment_visibility: Arc<AtomicUsize>,
        membership_visibility: Arc<AtomicUsize>,
        session_visibility: Arc<AtomicUsize>,
    }

    #[derive(Clone, Default)]
    struct FakeS3 {
        calls: Arc<Mutex<Vec<String>>>,
        bucket_create_error: Option<ProtocolS3Error>,
        head_bucket_error: Option<ProtocolS3Error>,
        create_after_absent_head: Arc<Mutex<Option<String>>>,
        buckets: Arc<Mutex<BTreeSet<String>>>,
        policy_failures: Arc<AtomicUsize>,
        policy_readback_error: Arc<Mutex<Option<ProtocolS3Error>>>,
        bucket_visibility: Arc<AtomicUsize>,
        version_list_calls: Arc<AtomicUsize>,
        versions: Arc<Mutex<Vec<ProtocolObjectVersion>>>,
        objects: Arc<Mutex<Vec<String>>>,
        multipart_uploads: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    #[derive(Clone)]
    struct FakeExternalIdentity {
        subjects: Arc<Mutex<BTreeSet<String>>>,
        coordinates: ProtocolExternalIdentityCoordinates,
    }

    #[async_trait]
    impl ProtocolExternalIdentityPort for FakeExternalIdentity {
        fn coordinates(&self) -> ProtocolExternalIdentityCoordinates {
            self.coordinates.clone()
        }

        fn policy_claim(&self) -> &str {
            "policy"
        }

        async fn provider_info(
            &self,
        ) -> std::result::Result<ProtocolExternalIdentityProviderInfo, ProtocolExternalIdentityError>
        {
            Err(ProtocolExternalIdentityError::protocol("unused"))
        }

        async fn create_subject(
            &self,
            _credential: &ExternalIdentityCredential,
            _claims: &BTreeMap<String, Vec<String>>,
        ) -> std::result::Result<(), ProtocolExternalIdentityError> {
            Err(ProtocolExternalIdentityError::protocol("unused"))
        }

        async fn issue_id_token(
            &self,
            _credential: &ExternalIdentityCredential,
        ) -> std::result::Result<WebIdentityToken, ProtocolExternalIdentityError> {
            Err(ProtocolExternalIdentityError::protocol("unused"))
        }

        async fn subject_exists(
            &self,
            username: &str,
        ) -> std::result::Result<bool, ProtocolExternalIdentityError> {
            Ok(self.subjects.lock().expect("subjects").contains(username))
        }

        async fn delete_subject(
            &self,
            username: &str,
        ) -> std::result::Result<(), ProtocolExternalIdentityError> {
            self.subjects.lock().expect("subjects").remove(username);
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolAdminCleanupPort for FakeAdmin {
        async fn users_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn remove_user(
            &self,
            _access_key: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn groups_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn group_contains_member(
            &self,
            _group: &str,
            _member: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(false)
        }

        async fn update_group_members(
            &self,
            _group: &str,
            _members: &[String],
            _remove: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn remove_group(&self, _group: &str) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn policies_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn remove_policy(&self, _name: &str) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn detach_policy(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn policy_attached(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(false)
        }

        async fn revoke_sts_sessions_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn sts_sessions_with_parent_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn oidc_provider_exists(
            &self,
            _provider_id: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(false)
        }

        async fn delete_oidc_provider_config(
            &self,
            _provider_id: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolAdminCleanupPort for EventuallyConsistentAdmin {
        async fn users_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn remove_user(
            &self,
            _access_key: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn detach_policy(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn update_group_members(
            &self,
            _group: &str,
            _members: &[String],
            _remove: bool,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn revoke_sts_sessions_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn policy_attached(
            &self,
            _policy: &str,
            _principal: &str,
            _is_group: bool,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(self
                .attachment_visibility
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok())
        }

        async fn group_contains_member(
            &self,
            _group: &str,
            _member: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(self
                .membership_visibility
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok())
        }

        async fn sts_sessions_with_parent_for_provider(
            &self,
            _parent_access_key: &str,
            _provider: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            if self
                .session_visibility
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                Ok(vec!["session".to_string()])
            } else {
                Ok(Vec::new())
            }
        }

        async fn groups_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn remove_group(&self, _group: &str) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn policies_with_prefix(
            &self,
            _prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
            Ok(Vec::new())
        }

        async fn remove_policy(&self, _name: &str) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }

        async fn oidc_provider_exists(
            &self,
            _provider_id: &str,
        ) -> std::result::Result<bool, ProtocolAdminError> {
            Ok(false)
        }

        async fn delete_oidc_provider_config(
            &self,
            _provider_id: &str,
        ) -> std::result::Result<(), ProtocolAdminError> {
            Ok(())
        }
    }

    #[async_trait]
    impl ProtocolBucketPort for FakeS3 {
        async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            if let Some(error) = &self.bucket_create_error {
                return Err(error.clone());
            }
            self.buckets.lock().expect("buckets").insert(bucket.into());
            Ok(())
        }

        async fn list_buckets_with_prefix(
            &self,
            prefix: &str,
        ) -> Result<Vec<String>, ProtocolS3Error> {
            self.cleanup_bucket_names(prefix).await
        }

        async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            if let Some(error) = &self.head_bucket_error {
                return Err(error.clone());
            }
            self.buckets
                .lock()
                .expect("buckets")
                .contains(bucket)
                .then_some(())
                .ok_or_else(|| ProtocolS3Error {
                    code: "NoSuchBucket".into(),
                    status: Some(404),
                    request_id: None,
                })
        }

        async fn delete_bucket(&self, _bucket: &str) -> Result<(), ProtocolS3Error> {
            unreachable!()
        }
    }

    #[async_trait]
    impl ProtocolS3CleanupPort for FakeS3 {
        async fn cleanup_head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
            let result = self.head_bucket(bucket).await;
            if result
                .as_ref()
                .is_err_and(ProtocolS3Error::is_head_bucket_not_found)
                && let Some(key) = self
                    .create_after_absent_head
                    .lock()
                    .expect("late bucket")
                    .take()
            {
                self.buckets.lock().expect("buckets").insert(bucket.into());
                self.objects.lock().expect("objects").push(key);
            }
            result
        }
        async fn cleanup_bucket_names(
            &self,
            prefix: &str,
        ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
            if self
                .bucket_visibility
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                Ok(vec![prefix.to_string()])
            } else {
                Ok(Vec::new())
            }
        }

        async fn cleanup_exclusive_bucket(
            &self,
            ownership: ExclusiveBucketOwnership<'_>,
            include_versions: bool,
        ) -> std::result::Result<(), ProtocolS3Error> {
            self.buckets
                .lock()
                .expect("buckets")
                .remove(ownership.bucket());
            if include_versions {
                let versions = self.versions.lock().expect("versions").clone();
                for version in versions {
                    self.calls.lock().expect("calls").push(format!(
                        "delete-version:{}:{}",
                        version.key, version.version_id
                    ));
                    self.versions.lock().expect("versions").retain(|candidate| {
                        candidate.key != version.key || candidate.version_id != version.version_id
                    });
                }
            }
            let objects = self.objects.lock().expect("objects").clone();
            for key in objects {
                self.calls
                    .lock()
                    .expect("calls")
                    .push(format!("delete-object:{key}"));
            }
            self.objects.lock().expect("objects").clear();
            self.calls
                .lock()
                .expect("calls")
                .push(format!("delete-bucket:{}", ownership.bucket()));
            Ok(())
        }

        async fn cleanup_object_prefix(
            &self,
            _bucket: &str,
            prefix: &str,
            include_versions: bool,
        ) -> std::result::Result<(), ProtocolS3Error> {
            if include_versions {
                let owned = self
                    .versions
                    .lock()
                    .expect("versions")
                    .iter()
                    .filter(|version| version.key.starts_with(prefix))
                    .cloned()
                    .collect::<Vec<_>>();
                for version in owned {
                    self.calls.lock().expect("calls").push(format!(
                        "delete-version:{}:{}",
                        version.key, version.version_id
                    ));
                    self.versions.lock().expect("versions").retain(|candidate| {
                        candidate.key != version.key || candidate.version_id != version.version_id
                    });
                }
            }
            let owned = self
                .objects
                .lock()
                .expect("objects")
                .iter()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect::<Vec<_>>();
            for key in owned {
                self.calls
                    .lock()
                    .expect("calls")
                    .push(format!("delete-object:{key}"));
                self.objects
                    .lock()
                    .expect("objects")
                    .retain(|candidate| candidate != &key);
            }
            Ok(())
        }

        async fn cleanup_object_prefix_exists(
            &self,
            _bucket: &str,
            prefix: &str,
            include_versions: bool,
        ) -> std::result::Result<bool, ProtocolS3Error> {
            if self
                .objects
                .lock()
                .expect("objects")
                .iter()
                .any(|key| key.starts_with(prefix))
            {
                return Ok(true);
            }
            Ok(include_versions
                && self
                    .versions
                    .lock()
                    .expect("versions")
                    .iter()
                    .any(|version| version.key.starts_with(prefix)))
        }

        async fn cleanup_abort_multipart_upload(
            &self,
            bucket: &str,
            key: &str,
            upload_id: &str,
        ) -> std::result::Result<(), ProtocolS3Error> {
            self.calls
                .lock()
                .expect("calls")
                .push(format!("abort-multipart:{bucket}:{key}:{upload_id}"));
            self.multipart_uploads
                .lock()
                .expect("multipart uploads")
                .retain(|upload| {
                    upload != &(bucket.to_string(), key.to_string(), upload_id.to_string())
                });
            Ok(())
        }

        async fn cleanup_multipart_upload_exists(
            &self,
            bucket: &str,
            key: &str,
            upload_id: &str,
        ) -> std::result::Result<bool, ProtocolS3Error> {
            Ok(self
                .multipart_uploads
                .lock()
                .expect("multipart uploads")
                .iter()
                .any(|upload| upload.0 == bucket && upload.1 == key && upload.2 == upload_id))
        }

        async fn cleanup_delete_bucket_policy(
            &self,
            bucket: &str,
        ) -> std::result::Result<(), ProtocolS3Error> {
            self.calls
                .lock()
                .expect("calls")
                .push(format!("delete-policy:{bucket}"));
            if self
                .policy_failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                return Err(transient_error());
            }
            Ok(())
        }

        async fn cleanup_bucket_policy_exists(
            &self,
            _bucket: &str,
        ) -> std::result::Result<bool, ProtocolS3Error> {
            if let Some(error) = self
                .policy_readback_error
                .lock()
                .expect("policy readback")
                .clone()
            {
                return Err(error);
            }
            Ok(false)
        }

        async fn cleanup_delete_public_access_block(
            &self,
            _bucket: &str,
        ) -> std::result::Result<(), ProtocolS3Error> {
            Ok(())
        }

        async fn cleanup_public_access_block_exists(
            &self,
            _bucket: &str,
        ) -> std::result::Result<bool, ProtocolS3Error> {
            Ok(false)
        }
    }

    fn transient_error() -> ProtocolS3Error {
        ProtocolS3Error {
            code: "ServiceUnavailable".to_string(),
            status: Some(503),
            request_id: Some("request".to_string()),
        }
    }

    fn fingerprint() -> TargetFingerprint {
        TargetFingerprint::new(
            "http://127.0.0.1:9000",
            "us-east-1",
            "deployment",
            None,
            None,
        )
        .expect("fingerprint")
    }

    #[tokio::test]
    async fn bucket_create_conflict_keeps_existing_bucket_and_contents_during_replay() {
        for code in ["BucketAlreadyExists", "BucketAlreadyOwnedByYou"] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut registry =
                ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
            let s3 = FakeS3 {
                bucket_create_error: Some(ProtocolS3Error {
                    code: code.to_string(),
                    status: Some(409),
                    request_id: None,
                }),
                buckets: Arc::new(Mutex::new(BTreeSet::from(["existing-bucket".into()]))),
                objects: Arc::new(Mutex::new(vec!["sentinel".into()])),
                ..FakeS3::default()
            };
            let error = create_s3_bucket("case", "existing-bucket", &mut registry, &s3)
                .await
                .err()
                .expect("create collision");
            assert!(error.to_string().contains(code));
            assert_eq!(registry.resources[0].state, ResourceState::NotCreated);
            let path = dir.path().join(RESOURCE_REGISTRY_FILE);
            for legacy_error in [
                None,
                Some(format!(
                    "create bucket failed: S3 request failed: code={code} status=409 request_id=unknown"
                )),
                Some(format!(
                    "create bucket failed: code={code} status=Some(409) request_id=None"
                )),
                Some(format!(
                    "create OIDC target bucket failed: S3 request failed: code={code} status=409 request_id=unknown"
                )),
                Some(format!(
                    "create OIDC isolation bucket failed: S3 request failed: code={code} status=409 request_id=unknown"
                )),
            ] {
                if let Some(message) = legacy_error {
                    registry.resources[0].state = ResourceState::Failed;
                    registry.resources[0].last_error = Some(message);
                    std::fs::write(
                        &path,
                        serde_json::to_vec(&registry).expect("legacy registry"),
                    )
                    .expect("write legacy registry");
                }
                let mut replay = ResourceRegistry::load(dir.path()).expect("reload");
                let report = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
                assert!(report.succeeded && report.attempts.is_empty());
            }
            assert!(s3.calls.lock().expect("calls").is_empty());
            assert_eq!(*s3.objects.lock().expect("objects"), ["sentinel"]);
            s3.head_bucket("existing-bucket")
                .await
                .expect("existing bucket");
        }
    }

    #[tokio::test]
    async fn bucket_create_errors_without_confirmed_name_conflict_remain_pending() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        for (bucket, code, status) in [
            ("uncertain-bucket", "Timeout", None),
            ("other-conflict", "OperationAborted", Some(409)),
            ("wrong-status", "BucketAlreadyExists", Some(500)),
        ] {
            let s3 = FakeS3 {
                bucket_create_error: Some(ProtocolS3Error {
                    code: code.into(),
                    status,
                    request_id: None,
                }),
                ..FakeS3::default()
            };
            assert!(
                create_s3_bucket("case", bucket, &mut registry, &s3)
                    .await
                    .is_err()
            );
        }
        let replay = ResourceRegistry::load(dir.path()).expect("reload");
        assert_eq!(replay.pending_cleanup().count(), 3);
        assert!(
            replay
                .pending_cleanup()
                .all(|resource| resource.state == ResourceState::Failed)
        );
    }

    #[tokio::test]
    async fn cleanup_of_unconfirmed_buckets_and_their_contents_is_read_only_across_replay() {
        for interruption in [
            "planned",
            "timeout",
            "before-created-write",
            "legacy-cleanup",
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut registry =
                ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
            let bucket = "unconfirmed";
            let mut s3 = FakeS3 {
                objects: Arc::new(Mutex::new(vec!["cases/test/sentinel".into()])),
                ..FakeS3::default()
            };
            if interruption == "timeout" {
                s3.bucket_create_error = Some(ProtocolS3Error {
                    code: "Timeout".into(),
                    status: None,
                    request_id: None,
                });
                assert!(
                    create_s3_bucket("case", bucket, &mut registry, &s3)
                        .await
                        .is_err()
                );
            } else {
                let handle = registry
                    .plan(ResourceKind::Bucket, bucket, "case", vec![])
                    .expect("plan");
                if interruption != "planned" {
                    registry
                        .transition(&handle.id, ResourceState::Creating, None)
                        .expect("creating");
                    s3.create_bucket(bucket).await.expect("remote creation");
                }
                if interruption == "legacy-cleanup" {
                    registry
                        .transition(&handle.id, ResourceState::CleanupAttempted, None)
                        .expect("old interrupted cleanup");
                }
            }
            let id = registry.resources[0].id.clone();
            if interruption == "timeout" || interruption == "planned" {
                s3.buckets.lock().expect("buckets").insert(bucket.into());
            }
            registry
                .plan_object_prefix(bucket, "cases/test/", "case", vec![id.clone()])
                .expect("dependent prefix");
            let mut first_reason = registry.resources[0].last_error.clone();
            for _ in 0..2 {
                let mut replay = ResourceRegistry::load(dir.path()).expect("reload registry");
                let report = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
                assert!(
                    !report.succeeded && report.leftovers.len() == 2,
                    "{interruption}"
                );
                let reason = replay.resources[0]
                    .last_error
                    .as_ref()
                    .expect("unresolved reason");
                assert_eq!(first_reason.get_or_insert_with(|| reason.clone()), reason);
                assert!(s3.calls.lock().expect("calls").is_empty());
                assert_eq!(
                    *s3.objects.lock().expect("objects"),
                    ["cases/test/sentinel"]
                );
                s3.head_bucket(bucket).await.expect("bucket preserved");
            }
            s3.buckets.lock().expect("buckets").remove(bucket);
            s3.head_bucket_error = Some(ProtocolS3Error {
                code: "AccessDenied".into(),
                status: Some(403),
                request_id: None,
            });
            let mut replay = ResourceRegistry::load(dir.path()).expect("reload registry");
            let denied = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
            assert!(!denied.succeeded);
            assert_eq!(replay.resources[0].last_error, first_reason);
            s3.head_bucket_error = None;
            let resolved = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
            assert!(resolved.succeeded && resolved.leftovers.is_empty());
            assert!(
                resolved
                    .attempts
                    .iter()
                    .all(|attempt| attempt.retry_count == super::CREATING_SETTLEMENT_ATTEMPTS)
            );
            assert!(s3.calls.lock().expect("calls").is_empty());
        }
    }

    #[tokio::test]
    async fn late_bucket_creation_after_first_absent_head_is_preserved_during_replay() {
        for with_prefix in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut registry =
                ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
            let s3 = FakeS3 {
                bucket_create_error: Some(ProtocolS3Error {
                    code: "Timeout".into(),
                    status: None,
                    request_id: None,
                }),
                create_after_absent_head: Arc::new(Mutex::new(Some("cases/case/sentinel".into()))),
                ..FakeS3::default()
            };
            assert!(
                create_s3_bucket("case", "late-bucket", &mut registry, &s3)
                    .await
                    .is_err()
            );
            if with_prefix {
                let bucket_id = registry.resources[0].id.clone();
                registry
                    .plan_object_prefix("late-bucket", "cases/case/", "case", vec![bucket_id])
                    .expect("prefix");
            }
            for replay_index in 0..2 {
                let mut replay = ResourceRegistry::load(dir.path()).expect("replay registry");
                let report = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
                assert!(!report.succeeded);
                assert_eq!(report.leftovers.len(), replay.resources.len());
                assert_eq!(
                    report.attempts[0].retry_count,
                    usize::from(replay_index == 0)
                );
                assert!(
                    replay.resources[0]
                        .last_error
                        .as_deref()
                        .is_some_and(|message| message.contains("Timeout"))
                );
                assert!(report.attempts.iter().all(|attempt| {
                    attempt
                        .error
                        .as_deref()
                        .is_some_and(|message| message.contains("bucket exists"))
                }));
                assert!(s3.calls.lock().expect("mutations").is_empty());
                s3.head_bucket("late-bucket")
                    .await
                    .expect("late bucket preserved");
                assert_eq!(
                    *s3.objects.lock().expect("objects"),
                    ["cases/case/sentinel"]
                );
            }
        }
    }

    #[tokio::test]
    async fn confirmed_bucket_ownership_survives_replayed_cleanup_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let s3 = FakeS3::default();
        create_s3_bucket("case", "owned", &mut registry, &s3)
            .await
            .expect("create");
        s3.objects
            .lock()
            .expect("objects")
            .push("owned-object".into());
        let path = dir.path().join(RESOURCE_REGISTRY_FILE);
        let mut legacy = serde_json::to_value(&registry).expect("serialize registry");
        legacy["resources"][0]
            .as_object_mut()
            .expect("resource")
            .remove("bucketCreationConfirmed");
        std::fs::write(&path, serde_json::to_vec(&legacy).expect("legacy JSON"))
            .expect("write old Created registry");
        let mut replay = ResourceRegistry::load(dir.path()).expect("reload old registry");
        let id = replay.resources[0].id.clone();
        replay
            .transition(&id, ResourceState::CleanupAttempted, None)
            .expect("begin cleanup");
        replay
            .transition(
                &id,
                ResourceState::Failed,
                Some("transient deletion failure".into()),
            )
            .expect("record failure");
        let mut replay = ResourceRegistry::load(dir.path()).expect("reload failed cleanup");
        let report = cleanup_registered_resources(&mut replay, &FakeAdmin, &s3).await;
        assert!(report.succeeded);
        assert!(s3.objects.lock().expect("objects").is_empty());
        assert!(
            s3.head_bucket("owned")
                .await
                .expect_err("bucket deleted")
                .is_head_bucket_not_found()
        );
    }

    #[tokio::test]
    async fn retries_only_transient_cleanup_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let policy = registry
            .plan(ResourceKind::BucketPolicy, "bucket", "case", Vec::new())
            .expect("policy");
        registry
            .transition(&policy.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&policy.id, ResourceState::Created, None)
            .expect("created");
        let s3 = FakeS3 {
            policy_failures: Arc::new(AtomicUsize::new(2)),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;
        assert!(report.succeeded);
        assert_eq!(report.attempts[0].retry_count, 2);
        assert_eq!(report.attempts[0].retry_history.len(), 2);
        assert!(
            report.attempts[0].retry_history.iter().all(
                |retry| retry.phase == "mutation" && retry.error.contains("ServiceUnavailable")
            )
        );
        assert_eq!(s3.calls.lock().expect("calls").len(), 3);
    }

    #[tokio::test]
    async fn empties_versions_delete_markers_and_current_objects_before_bucket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        registry
            .set_versioned_cleanup(true)
            .expect("enable versioned cleanup");
        let bucket = registry
            .plan(ResourceKind::Bucket, "bucket", "case", Vec::new())
            .expect("bucket");
        registry
            .transition(&bucket.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&bucket.id, ResourceState::Created, None)
            .expect("created");
        let s3 = FakeS3 {
            versions: Arc::new(Mutex::new(vec![
                ProtocolObjectVersion {
                    key: "key".to_string(),
                    version_id: "v1".to_string(),
                    delete_marker: false,
                },
                ProtocolObjectVersion {
                    key: "key".to_string(),
                    version_id: "marker".to_string(),
                    delete_marker: true,
                },
            ])),
            objects: Arc::new(Mutex::new(vec!["current".to_string()])),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;
        assert!(report.succeeded);
        assert_eq!(
            *s3.calls.lock().expect("calls"),
            vec![
                "delete-version:key:v1",
                "delete-version:key:marker",
                "delete-object:current",
                "delete-bucket:bucket",
            ]
        );
    }

    #[tokio::test]
    async fn recorded_multipart_upload_is_aborted_and_verified_by_upload_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let upload = registry
            .plan_multipart_upload("bucket", "cases/case/object", "case", Vec::new())
            .expect("multipart upload");
        registry
            .transition(&upload.id, ResourceState::Creating, None)
            .expect("creating multipart upload");
        registry
            .set_multipart_upload_id(&upload.id, "upload-1")
            .expect("record upload id");
        registry
            .transition(&upload.id, ResourceState::Created, None)
            .expect("created multipart upload");
        let s3 = FakeS3 {
            multipart_uploads: Arc::new(Mutex::new(vec![
                (
                    "bucket".to_string(),
                    "cases/case/object".to_string(),
                    "upload-1".to_string(),
                ),
                (
                    "bucket".to_string(),
                    "cases/case/object".to_string(),
                    "foreign-upload".to_string(),
                ),
            ])),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;

        assert!(report.succeeded, "{report:?}");
        assert!(registry.pending_cleanup().next().is_none());
        assert_eq!(
            *s3.multipart_uploads.lock().expect("uploads"),
            vec![(
                "bucket".to_string(),
                "cases/case/object".to_string(),
                "foreign-upload".to_string(),
            )]
        );
        assert_eq!(
            *s3.calls.lock().expect("calls"),
            vec!["abort-multipart:bucket:cases/case/object:upload-1"]
        );
    }

    #[tokio::test]
    async fn multipart_without_upload_id_refuses_unscoped_cleanup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let upload = registry
            .plan_multipart_upload("bucket", "shared/key", "case", Vec::new())
            .expect("multipart upload");
        registry
            .transition(&upload.id, ResourceState::Creating, None)
            .expect("creating multipart upload");
        let s3 = FakeS3 {
            multipart_uploads: Arc::new(Mutex::new(vec![(
                "bucket".to_string(),
                "shared/key".to_string(),
                "foreign-upload".to_string(),
            )])),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;

        assert!(!report.succeeded);
        assert!(
            report.attempts[0]
                .error
                .as_deref()
                .is_some_and(|error| error.contains("refusing unscoped cleanup"))
        );
        assert_eq!(s3.multipart_uploads.lock().expect("uploads").len(), 1);
        assert!(s3.calls.lock().expect("calls").is_empty());
    }

    #[tokio::test]
    async fn shared_bucket_prefix_cleanup_preserves_foreign_objects_and_versions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        registry
            .set_versioned_cleanup(true)
            .expect("enable versioned cleanup");
        let prefix = registry
            .plan_object_prefix("shared", "cases/owned/", "case", Vec::new())
            .expect("object prefix");
        registry
            .transition(&prefix.id, ResourceState::Creating, None)
            .expect("creating prefix");
        registry
            .transition(&prefix.id, ResourceState::Created, None)
            .expect("created prefix");
        let s3 = FakeS3 {
            objects: Arc::new(Mutex::new(vec![
                "cases/owned/current".to_string(),
                "foreign/current".to_string(),
            ])),
            versions: Arc::new(Mutex::new(vec![
                ProtocolObjectVersion {
                    key: "cases/owned/version".to_string(),
                    version_id: "v1".to_string(),
                    delete_marker: false,
                },
                ProtocolObjectVersion {
                    key: "cases/owned/marker".to_string(),
                    version_id: "m1".to_string(),
                    delete_marker: true,
                },
                ProtocolObjectVersion {
                    key: "foreign/version".to_string(),
                    version_id: "foreign-v1".to_string(),
                    delete_marker: false,
                },
                ProtocolObjectVersion {
                    key: "foreign/marker".to_string(),
                    version_id: "foreign-m1".to_string(),
                    delete_marker: true,
                },
            ])),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;

        assert!(report.succeeded, "{report:?}");
        assert_eq!(
            *s3.objects.lock().expect("objects"),
            vec!["foreign/current"]
        );
        assert_eq!(
            *s3.versions.lock().expect("versions"),
            vec![
                ProtocolObjectVersion {
                    key: "foreign/version".to_string(),
                    version_id: "foreign-v1".to_string(),
                    delete_marker: false,
                },
                ProtocolObjectVersion {
                    key: "foreign/marker".to_string(),
                    version_id: "foreign-m1".to_string(),
                    delete_marker: true,
                },
            ]
        );
        assert!(
            !s3.calls
                .lock()
                .expect("calls")
                .iter()
                .any(|call| call == "delete-bucket:shared")
        );
    }

    #[tokio::test]
    async fn retries_when_a_deleted_resource_remains_visible() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let bucket = registry
            .plan(ResourceKind::Bucket, "bucket", "case", Vec::new())
            .expect("bucket");
        registry
            .transition(&bucket.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&bucket.id, ResourceState::Created, None)
            .expect("created");
        let s3 = FakeS3 {
            bucket_visibility: Arc::new(AtomicUsize::new(2)),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;

        assert!(report.succeeded);
        assert_eq!(report.attempts[0].retry_count, 2);
        assert!(
            report.attempts[0]
                .retry_history
                .iter()
                .all(|retry| retry.phase == "verification")
        );
        assert_eq!(
            s3.calls
                .lock()
                .expect("calls")
                .iter()
                .filter(|call| call.as_str() == "delete-bucket:bucket")
                .count(),
            1
        );
        assert_eq!(s3.version_list_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unknown_http_404_does_not_prove_bucket_policy_absence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let policy = registry
            .plan(ResourceKind::BucketPolicy, "bucket", "case", Vec::new())
            .expect("policy");
        registry
            .transition(&policy.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&policy.id, ResourceState::Created, None)
            .expect("created");
        let s3 = FakeS3 {
            policy_readback_error: Arc::new(Mutex::new(Some(ProtocolS3Error {
                code: "RouteNotFound".to_string(),
                status: Some(404),
                request_id: None,
            }))),
            ..FakeS3::default()
        };

        let report = cleanup_registered_resources(&mut registry, &FakeAdmin, &s3).await;

        assert!(!report.succeeded);
        assert_eq!(report.leftovers, vec![policy.id]);
        assert!(
            report.attempts[0]
                .error
                .as_deref()
                .is_some_and(|error| error.contains("RouteNotFound"))
        );
    }

    #[tokio::test]
    async fn relationship_cleanup_waits_for_live_readback_convergence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let attachment = registry
            .plan_policy_attachment("policy", "user", false, "case", Vec::new())
            .expect("attachment");
        let membership = registry
            .plan_group_membership("group", "user", "case", Vec::new())
            .expect("membership");
        let session = registry
            .plan_sts_session("user", "case", Vec::new())
            .expect("session");
        for handle in [&attachment, &membership, &session] {
            registry
                .transition(&handle.id, ResourceState::Creating, None)
                .expect("creating");
            registry
                .transition(&handle.id, ResourceState::Created, None)
                .expect("created");
        }
        let admin = EventuallyConsistentAdmin {
            attachment_visibility: Arc::new(AtomicUsize::new(2)),
            membership_visibility: Arc::new(AtomicUsize::new(2)),
            session_visibility: Arc::new(AtomicUsize::new(2)),
        };

        let report = cleanup_registered_resources(&mut registry, &admin, &FakeS3::default()).await;

        assert!(report.succeeded, "{report:?}");
        assert!(
            report
                .attempts
                .iter()
                .all(|attempt| attempt.retry_count == 2)
        );
        assert!(registry.pending_cleanup().next().is_none());
    }

    #[tokio::test]
    async fn external_identity_cleanup_uses_the_registered_coordinates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let coordinates = external_identity_coordinates();
        let subject = registry
            .plan_external_identity_subject("oidc-user", coordinates.clone(), "case", Vec::new())
            .expect("subject");
        registry
            .transition(&subject.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&subject.id, ResourceState::Created, None)
            .expect("created");
        let external = FakeExternalIdentity {
            subjects: Arc::new(Mutex::new(BTreeSet::from(["oidc-user".to_string()]))),
            coordinates,
        };

        let report = cleanup_registered_resources_with_external(
            &mut registry,
            &FakeAdmin,
            &FakeS3::default(),
            Some(&external),
        )
        .await;

        assert!(report.succeeded, "{report:?}");
        assert!(external.subjects.lock().expect("subjects").is_empty());
    }

    #[tokio::test]
    async fn external_identity_cleanup_refuses_a_different_subject_namespace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let subject = registry
            .plan_external_identity_subject(
                "oidc-user",
                external_identity_coordinates(),
                "case",
                Vec::new(),
            )
            .expect("subject");
        registry
            .transition(&subject.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&subject.id, ResourceState::Created, None)
            .expect("created");
        let subjects = Arc::new(Mutex::new(BTreeSet::from(["oidc-user".to_string()])));
        let external = FakeExternalIdentity {
            subjects: subjects.clone(),
            coordinates: ProtocolExternalIdentityCoordinates {
                subject_namespace: "https://other.example/admin/realms/ci/users".to_string(),
                ..external_identity_coordinates()
            },
        };

        let report = cleanup_registered_resources_with_external(
            &mut registry,
            &FakeAdmin,
            &FakeS3::default(),
            Some(&external),
        )
        .await;

        assert!(!report.succeeded);
        assert!(subjects.lock().expect("subjects").contains("oidc-user"));
    }

    #[tokio::test]
    async fn oidc_provider_cleanup_deletes_provider_and_settles_canceled_creation() {
        #[derive(Clone, Default)]
        struct OidcCleanupAdmin {
            providers: Arc<Mutex<BTreeSet<String>>>,
            delete_calls: Arc<AtomicUsize>,
            visibility_remaining: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl ProtocolAdminCleanupPort for OidcCleanupAdmin {
            async fn users_with_prefix(
                &self,
                _prefix: &str,
            ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
                Ok(Vec::new())
            }
            async fn remove_user(
                &self,
                _access_key: &str,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn groups_with_prefix(
                &self,
                _prefix: &str,
            ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
                Ok(Vec::new())
            }
            async fn group_contains_member(
                &self,
                _group: &str,
                _member: &str,
            ) -> std::result::Result<bool, ProtocolAdminError> {
                Ok(false)
            }
            async fn update_group_members(
                &self,
                _group: &str,
                _members: &[String],
                _remove: bool,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn remove_group(
                &self,
                _group: &str,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn policies_with_prefix(
                &self,
                _prefix: &str,
            ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
                Ok(Vec::new())
            }
            async fn remove_policy(
                &self,
                _name: &str,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn detach_policy(
                &self,
                _policy: &str,
                _principal: &str,
                _is_group: bool,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn policy_attached(
                &self,
                _policy: &str,
                _principal: &str,
                _is_group: bool,
            ) -> std::result::Result<bool, ProtocolAdminError> {
                Ok(false)
            }
            async fn revoke_sts_sessions_for_provider(
                &self,
                _parent_access_key: &str,
                _provider: &str,
            ) -> std::result::Result<(), ProtocolAdminError> {
                Ok(())
            }
            async fn sts_sessions_with_parent_for_provider(
                &self,
                _parent_access_key: &str,
                _provider: &str,
            ) -> std::result::Result<Vec<String>, ProtocolAdminError> {
                Ok(Vec::new())
            }
            async fn oidc_provider_exists(
                &self,
                provider_id: &str,
            ) -> std::result::Result<bool, ProtocolAdminError> {
                if self
                    .providers
                    .lock()
                    .expect("providers")
                    .contains(provider_id)
                {
                    return Ok(true);
                }
                Ok(self
                    .visibility_remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .is_ok())
            }
            async fn delete_oidc_provider_config(
                &self,
                provider_id: &str,
            ) -> std::result::Result<(), ProtocolAdminError> {
                self.delete_calls.fetch_add(1, Ordering::SeqCst);
                let removed = self
                    .providers
                    .lock()
                    .expect("providers")
                    .remove(provider_id);
                if !removed {
                    return Err(ProtocolAdminError::service("NotFound", 404, None));
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let created = registry
            .plan(
                ResourceKind::OidcProvider,
                "oidc-created-provider",
                "case",
                Vec::new(),
            )
            .expect("created provider");
        registry
            .transition(&created.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&created.id, ResourceState::Created, None)
            .expect("created");
        let interrupted = registry
            .plan(
                ResourceKind::OidcProvider,
                "oidc-interrupted-provider",
                "case",
                Vec::new(),
            )
            .expect("interrupted provider");
        registry
            .transition(&interrupted.id, ResourceState::Creating, None)
            .expect("creating interrupted");

        let admin = OidcCleanupAdmin {
            providers: Arc::new(Mutex::new(BTreeSet::from([
                "oidc-created-provider".to_string()
            ]))),
            delete_calls: Arc::new(AtomicUsize::new(0)),
            visibility_remaining: Arc::new(AtomicUsize::new(1)),
        };

        let mut reloaded = ResourceRegistry::load(dir.path()).expect("reloaded registry");
        let report = cleanup_registered_resources(&mut reloaded, &admin, &FakeS3::default()).await;

        assert!(report.succeeded, "{report:?}");
        assert!(admin.providers.lock().expect("providers").is_empty());
        // 1 delete for the created provider + 1 initial delete + 3 creating-settlement replays.
        assert_eq!(admin.delete_calls.load(Ordering::SeqCst), 5);
        assert_eq!(report.attempts.len(), 2);
        assert!(
            report
                .attempts
                .iter()
                .all(|attempt| attempt.resource_kind == "oidc-provider")
        );
        assert!(reloaded.pending_cleanup().next().is_none());
    }

    #[tokio::test]
    async fn oidc_provider_cleanup_retries_and_settles_400_invalid_request_via_admin_client() {
        use crate::protocol::{
            clients::admin::RustfsAdminClient,
            credentials::{AdminCredentials, SecretString},
        };
        use axum::{
            Router,
            extract::Path as AxumPath,
            http::StatusCode,
            response::IntoResponse,
            routing::{delete, get},
        };

        let providers = Arc::new(Mutex::new(BTreeSet::from(["oidc-created-400".to_string()])));
        let delete_calls = Arc::new(AtomicUsize::new(0));

        let delete_providers = providers.clone();
        let delete_counter = delete_calls.clone();
        let get_providers = providers.clone();
        let app = Router::new()
            .route(
                "/rustfs/admin/v3/oidc/config/{id}",
                delete(move |AxumPath(id): AxumPath<String>| {
                    let delete_providers = delete_providers.clone();
                    let delete_counter = delete_counter.clone();
                    async move {
                        delete_counter.fetch_add(1, Ordering::SeqCst);
                        let removed = delete_providers.lock().expect("providers").remove(&id);
                        if removed {
                            (StatusCode::NO_CONTENT, "").into_response()
                        } else {
                            // Matches RustFS admin handler mapping ProviderNotFound to 400 InvalidRequest.
                            (
                                StatusCode::BAD_REQUEST,
                                r#"{"code":"InvalidRequest","message":"Provider not found"}"#,
                            )
                                .into_response()
                        }
                    }
                }),
            )
            .route(
                "/rustfs/admin/v3/oidc/config",
                get(move || {
                    let get_providers = get_providers.clone();
                    async move {
                        let rows: Vec<_> = get_providers
                            .lock()
                            .expect("providers")
                            .iter()
                            .map(|id| {
                                serde_json::json!({
                                    "provider_id": id,
                                    "enabled": true,
                                    "display_name": "Disposable",
                                    "config_url": "https://idp.example/.well-known/openid-configuration",
                                    "client_id": "cid",
                                })
                            })
                            .collect();
                        (
                            StatusCode::OK,
                            serde_json::json!({ "providers": rows }).to_string(),
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve axum");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let created = registry
            .plan(
                ResourceKind::OidcProvider,
                "oidc-created-400",
                "case",
                Vec::new(),
            )
            .expect("created provider");
        registry
            .transition(&created.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&created.id, ResourceState::Created, None)
            .expect("created");
        let interrupted = registry
            .plan(
                ResourceKind::OidcProvider,
                "oidc-interrupted-400",
                "case",
                Vec::new(),
            )
            .expect("interrupted provider");
        registry
            .transition(&interrupted.id, ResourceState::Creating, None)
            .expect("creating interrupted");

        let admin = RustfsAdminClient::new(
            format!("http://{addr}"),
            "us-east-1",
            AdminCredentials {
                access_key: SecretString::new("test-access").expect("ak"),
                secret_key: SecretString::new("test-secret").expect("sk"),
                session_token: None,
            },
        )
        .expect("admin client");

        let mut reloaded = ResourceRegistry::load(dir.path()).expect("reloaded registry");
        let report = cleanup_registered_resources(&mut reloaded, &admin, &FakeS3::default()).await;
        server.abort();

        assert!(report.succeeded, "{report:?}");
        assert!(providers.lock().expect("providers").is_empty());
        // 1 delete for created + 1 initial delete + 3 creating-settlement replays (all 400 InvalidRequest).
        assert_eq!(delete_calls.load(Ordering::SeqCst), 5);
        assert!(reloaded.pending_cleanup().next().is_none());
    }

    #[tokio::test]
    async fn oidc_cleanup_keeps_resource_pending_on_malformed_get_config_and_cleans_on_empty_list()
    {
        use crate::protocol::clients::admin::RustfsAdminClient;
        use crate::protocol::credentials::{AdminCredentials, SecretString};
        use axum::{
            Router,
            http::StatusCode,
            response::IntoResponse,
            routing::{delete, get},
        };
        use std::sync::atomic::AtomicU8;

        // 0 = {}, 1 = empty body, 2 = blank provider_id, 3 = valid {"providers":[]}
        let mode = Arc::new(AtomicU8::new(0));
        let get_mode = mode.clone();
        let app = Router::new()
            .route(
                "/rustfs/admin/v3/oidc/config/{id}",
                delete(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/rustfs/admin/v3/oidc/config",
                get(move || {
                    let current = get_mode.load(Ordering::SeqCst);
                    async move {
                        match current {
                            0 => (StatusCode::OK, "{}").into_response(),
                            1 => (StatusCode::OK, "").into_response(),
                            2 => (
                                StatusCode::OK,
                                r#"{"providers":[{"provider_id":"   ","enabled":true}]}"#,
                            )
                                .into_response(),
                            _ => (StatusCode::OK, r#"{"providers":[]}"#).into_response(),
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve axum");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let mut registry =
            ResourceRegistry::create(dir.path(), "run", fingerprint()).expect("registry");
        let created = registry
            .plan(
                ResourceKind::OidcProvider,
                "oidc-malformed-cleanup",
                "case",
                Vec::new(),
            )
            .expect("created provider");
        registry
            .transition(&created.id, ResourceState::Creating, None)
            .expect("creating");
        registry
            .transition(&created.id, ResourceState::Created, None)
            .expect("created");

        let admin = RustfsAdminClient::new(
            format!("http://{addr}"),
            "us-east-1",
            AdminCredentials {
                access_key: SecretString::new("test-access").expect("ak"),
                secret_key: SecretString::new("test-secret").expect("sk"),
                session_token: None,
            },
        )
        .expect("admin client");

        for malformed_mode in [0, 1, 2] {
            mode.store(malformed_mode, Ordering::SeqCst);
            let mut reloaded = ResourceRegistry::load(dir.path()).expect("reloaded registry");
            let report =
                cleanup_registered_resources(&mut reloaded, &admin, &FakeS3::default()).await;
            assert!(
                !report.succeeded,
                "malformed GET /oidc/config mode {malformed_mode} must not mark cleanup succeeded"
            );
            assert_eq!(reloaded.pending_cleanup().count(), 1);
            assert_ne!(reloaded.resources[0].state, ResourceState::Cleaned);
        }

        // Passing control: explicit {"providers":[]} confirms absence and marks Cleaned.
        mode.store(3, Ordering::SeqCst);
        let mut reloaded = ResourceRegistry::load(dir.path()).expect("reloaded registry");
        let report = cleanup_registered_resources(&mut reloaded, &admin, &FakeS3::default()).await;
        server.abort();

        assert!(report.succeeded, "{report:?}");
        assert!(reloaded.pending_cleanup().next().is_none());
        assert_eq!(reloaded.resources[0].state, ResourceState::Cleaned);
    }

    fn external_identity_coordinates() -> ProtocolExternalIdentityCoordinates {
        ProtocolExternalIdentityCoordinates {
            provider: "keycloak".to_string(),
            profile: "keycloak-ci".to_string(),
            issuer: "https://idp.example/realms/ci".to_string(),
            subject_namespace: "https://idp.example/admin/realms/ci/users".to_string(),
        }
    }
}
