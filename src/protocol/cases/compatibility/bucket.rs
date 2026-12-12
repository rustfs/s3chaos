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
        authz::{
            expect_eventual_ok, expect_eventual_value, expect_observed_s3_value, expect_s3_error,
        },
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{create_s3_bucket, mark_object_prefix_created, plan_object_prefix},
    },
    ports::{
        BucketSubresource, ProtocolBucketNotifications, ProtocolBucketPort,
        ProtocolCompatibilityRegressionPort, ProtocolListingPort, ProtocolObjectPort,
    },
    reporting::ProtocolAssertionClass,
};

pub(super) async fn run_head(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &impl ProtocolBucketPort,
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    create_s3_bucket(case_id, &bucket, registry, s3).await?;
    context.current_phase = "assertion".to_string();
    expect_eventual_ok(context, "admin", "head-bucket", &bucket, None, || {
        s3.head_bucket(&bucket)
    })
    .await
}

pub(super) async fn run_list_create_delete(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolListingPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    context.current_phase = "assertion".to_string();
    let before = expect_eventual_value(
        context,
        "admin",
        "list-buckets-before-create",
        &bucket,
        None,
        || s3.list_buckets_with_prefix(&bucket),
    )
    .await?;
    ensure!(
        before.is_empty(),
        "bucket unexpectedly existed before create"
    );

    context.current_phase = "setup".to_string();
    create_s3_bucket(case_id, &bucket, registry, s3).await?;
    context.current_phase = "assertion".to_string();
    let after = expect_eventual_value(
        context,
        "admin",
        "list-buckets-after-create",
        &bucket,
        None,
        || s3.list_buckets_with_prefix(&bucket),
    )
    .await?;
    ensure!(
        after == [bucket.as_str()],
        "created bucket was not listed exactly once"
    );
    let listing =
        expect_eventual_value(context, "admin", "list-empty-bucket", &bucket, None, || {
            s3.list_objects_v2_summary(&bucket)
        })
        .await?;
    ensure!(
        listing.keys.is_empty() && listing.key_count == 0,
        "new bucket returned objects or a non-zero KeyCount"
    );
    Ok(())
}

/// Checks configuration-only DELETE extensions and unsupported operations from rustfs/backlog#3473.
pub(super) async fn run_unsupported_subresource_delete(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolObjectPort + ProtocolCompatibilityRegressionPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let log_target = namer.bucket(case_id, 1)?;
    let log_bucket_fixture = create_s3_bucket(case_id, &log_target, registry, s3).await?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let key = format!("cases/{case_id}/sentinel");
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;

    context.current_phase = "assertion".to_string();
    expect_eventual_ok(
        context,
        "admin",
        "put-bucket-subresource-sentinel",
        &bucket,
        Some(&key),
        || s3.put_object(&bucket, &key, b"bucket-intact"),
    )
    .await?;
    mark_object_prefix_created(registry, &object_fixture)?;

    let log_fixture = plan_object_prefix(case_id, &log_target, &log_bucket_fixture, registry)?;
    let log_settings = (log_target, format!("cases/{case_id}/access/"));
    let enable_logging = || s3.enable_bucket_logging(&bucket, &log_settings.0, &log_settings.1);
    expect_observed_s3_value(
        context,
        "admin",
        "put-bucket-logging",
        &bucket,
        200,
        enable_logging,
    )
    .await?;
    mark_object_prefix_created(registry, &log_fixture)?;
    expect_observed_s3_value(
        context,
        "admin",
        "put-bucket-event-bridge",
        &bucket,
        200,
        || s3.enable_bucket_event_bridge(&bucket),
    )
    .await?;
    check_bucket_configs(
        context,
        s3,
        &bucket,
        "before-delete",
        Some(&log_settings),
        true,
    )
    .await?;

    for subresource in [
        BucketSubresource::Accelerate,
        BucketSubresource::RequestPayment,
    ] {
        let operation = format!("delete-bucket-subresource-{}", subresource.query_key());
        expect_s3_error(
            context,
            "admin",
            &operation,
            &bucket,
            None,
            501,
            ProtocolAssertionClass::NotImplemented,
            &["NotImplemented"],
            || s3.delete_bucket_subresource(&bucket, subresource),
        )
        .await?;
        check_bucket_configs(
            context,
            s3,
            &bucket,
            &format!("after-delete-{}", subresource.query_key()),
            Some(&log_settings),
            true,
        )
        .await?;
    }

    for operation in ["logging", "logging-repeat"] {
        delete_config(context, s3, &bucket, BucketSubresource::Logging, operation).await?;
        check_bucket_configs(
            context,
            s3,
            &bucket,
            &format!("after-delete-{operation}"),
            None,
            true,
        )
        .await?;
    }

    expect_observed_s3_value(
        context,
        "admin",
        "put-bucket-logging-again",
        &bucket,
        200,
        enable_logging,
    )
    .await?;
    check_bucket_configs(
        context,
        s3,
        &bucket,
        "before-delete-notification",
        Some(&log_settings),
        true,
    )
    .await?;
    for operation in ["notification", "notification-repeat"] {
        delete_config(
            context,
            s3,
            &bucket,
            BucketSubresource::Notification,
            operation,
        )
        .await?;
        check_bucket_configs(
            context,
            s3,
            &bucket,
            &format!("after-delete-{operation}"),
            Some(&log_settings),
            false,
        )
        .await?;
    }

    delete_config(
        context,
        s3,
        &bucket,
        BucketSubresource::Logging,
        "logging-final",
    )
    .await?;
    check_bucket_configs(
        context,
        s3,
        &bucket,
        "after-final-delete-logging",
        None,
        false,
    )
    .await?;

    expect_eventual_ok(
        context,
        "admin",
        "head-bucket-after-unsupported-subresource-delete",
        &bucket,
        None,
        || s3.head_bucket(&bucket),
    )
    .await?;
    let sentinel = expect_eventual_value(
        context,
        "admin",
        "get-sentinel-after-unsupported-subresource-delete",
        &bucket,
        Some(&key),
        || s3.get_object(&bucket, &key),
    )
    .await?;
    ensure!(
        sentinel == b"bucket-intact",
        "unsupported bucket subresource DELETE altered bucket contents"
    );
    Ok(())
}

async fn delete_config(
    context: &mut CaseContext,
    s3: &impl ProtocolCompatibilityRegressionPort,
    bucket: &str,
    subresource: BucketSubresource,
    operation: &str,
) -> Result<()> {
    expect_observed_s3_value(
        context,
        "admin",
        &format!("delete-bucket-subresource-{operation}"),
        bucket,
        204,
        || s3.delete_bucket_subresource(bucket, subresource),
    )
    .await
}

async fn check_bucket_configs(
    context: &mut CaseContext,
    s3: &impl ProtocolCompatibilityRegressionPort,
    bucket: &str,
    stage: &str,
    expected_logging: Option<&(String, String)>,
    event_bridge: bool,
) -> Result<()> {
    let logging = expect_observed_s3_value(
        context,
        "admin",
        &format!("get-bucket-logging-{stage}"),
        bucket,
        200,
        || s3.get_bucket_logging(bucket),
    )
    .await?;
    ensure!(
        logging.as_ref() == expected_logging,
        "{stage}: expected logging {expected_logging:?}, received {logging:?}"
    );
    let notifications = expect_observed_s3_value(
        context,
        "admin",
        &format!("get-bucket-notifications-{stage}"),
        bucket,
        200,
        || s3.get_bucket_notifications(bucket),
    )
    .await?;
    let expected = ProtocolBucketNotifications {
        event_bridge,
        other_destinations: 0,
    };
    ensure!(
        notifications == expected,
        "{stage}: expected notifications {expected:?}, received {notifications:?}"
    );
    Ok(())
}
