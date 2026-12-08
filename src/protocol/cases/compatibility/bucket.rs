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
        authz::{expect_eventual_ok, expect_eventual_value, expect_s3_error},
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{create_s3_bucket, mark_object_prefix_created, plan_object_prefix},
    },
    ports::{
        ProtocolBucketPort, ProtocolCompatibilityRegressionPort, ProtocolListingPort,
        ProtocolObjectPort, UnsupportedBucketSubresource,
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

/// Regression guard for `rustfs/backlog#3473`:
/// `DELETE` on unsupported bucket subresources (`accelerate`, `requestPayment`, `logging`,
/// `notification`) must return `501 NotImplemented` rather than `204 No Content`, and must
/// leave the bucket and its objects intact.
pub(super) async fn run_unsupported_subresource_delete(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolObjectPort + ProtocolCompatibilityRegressionPort),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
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

    for subresource in [
        UnsupportedBucketSubresource::Accelerate,
        UnsupportedBucketSubresource::RequestPayment,
        UnsupportedBucketSubresource::Logging,
        UnsupportedBucketSubresource::Notification,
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
    }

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
