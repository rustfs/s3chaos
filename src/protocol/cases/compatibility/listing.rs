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

use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;

use crate::protocol::{
    cases::{
        CaseContext,
        authz::{expect_eventual_ok, expect_eventual_value, expect_observed_s3_value},
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{create_s3_bucket, mark_object_prefix_created, plan_object_prefix},
    },
    ports::{
        ProtocolBucketPort, ProtocolCompatibilityRegressionPort, ProtocolListingPort,
        ProtocolObjectPort,
    },
};

pub(super) async fn run_objects_v2(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(
         impl ProtocolBucketPort
         + ProtocolListingPort
         + ProtocolObjectPort
         + ProtocolCompatibilityRegressionPort
     ),
    context: &mut CaseContext,
) -> Result<()> {
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    let fixture_prefix = format!("cases/{case_id}/");
    let keys = [
        "items/a",
        "items/b/1",
        "items/b/2",
        "items/c",
        "items/d/1",
        "items/e",
        "outside",
    ]
    .map(|suffix| format!("{fixture_prefix}{suffix}"));
    context.current_phase = "assertion".to_string();
    for key in keys.iter().rev() {
        expect_eventual_ok(
            context,
            "admin",
            "put-list-fixture",
            &bucket,
            Some(key),
            || s3.put_object(&bucket, key, key.as_bytes()),
        )
        .await?;
    }
    mark_object_prefix_created(registry, &object_fixture)?;
    let listing = expect_eventual_value(
        context,
        "admin",
        "list-objects-with-key-count",
        &bucket,
        None,
        || s3.list_objects_v2_summary(&bucket),
    )
    .await?;
    ensure!(
        listing.key_count == keys.len(),
        "ListObjectsV2 returned KeyCount={} for {} fixture objects",
        listing.key_count,
        keys.len()
    );
    ensure!(
        listing.keys == keys,
        "ListObjectsV2 returned keys in an unexpected order or with unexpected values: {:?}",
        listing.keys
    );
    check_delimited_pages(context, s3, &bucket, &format!("{fixture_prefix}items/")).await
}

async fn check_delimited_pages(
    context: &mut CaseContext,
    s3: &impl ProtocolCompatibilityRegressionPort,
    bucket: &str,
    prefix: &str,
) -> Result<()> {
    const MAX_KEYS: i32 = 2;
    let entries = ["a", "b/", "c", "d/", "e"].map(|name| format!("{prefix}{name}"));
    let mut remaining = entries.as_slice();
    let mut seen_tokens = BTreeSet::new();
    let mut continuation = None;
    loop {
        let number = seen_tokens.len() + 1;
        let operation = format!("list-objects-delimited-page-{number}");
        let page = expect_observed_s3_value(context, "admin", &operation, bucket, 200, || {
            s3.list_objects_v2_page(bucket, prefix, "/", MAX_KEYS, continuation.as_deref())
        })
        .await?;
        let count = page.keys.len() + page.common_prefixes.len();
        ensure!(
            count <= MAX_KEYS as usize,
            "{operation} returned {count} entries for MaxKeys={MAX_KEYS}"
        );
        ensure!(
            page.key_count == Some(count as i32),
            "{operation} returned KeyCount={:?} for {count} entries",
            page.key_count
        );
        let (expected_page, rest) = remaining.split_at_checked(count).with_context(|| {
            format!("{operation} returned more entries than remain in the fixture")
        })?;
        // Contents and CommonPrefixes are separate arrays in the response.
        let (expected_prefixes, expected_keys): (Vec<_>, Vec<_>) = expected_page
            .iter()
            .map(String::as_str)
            .partition(|name| name.ends_with('/'));
        ensure!(
            page.keys == expected_keys,
            "{operation} expected Contents {expected_keys:?}, received {:?}",
            page.keys
        );
        ensure!(
            page.common_prefixes == expected_prefixes,
            "{operation} expected CommonPrefixes {expected_prefixes:?}, received {:?}",
            page.common_prefixes
        );
        remaining = rest;
        if !page
            .is_truncated
            .with_context(|| format!("{operation} omitted IsTruncated"))?
        {
            break;
        }
        let next = page
            .next_continuation_token
            .filter(|value| !value.is_empty())
            .with_context(|| {
                format!("{operation} omitted NextContinuationToken for a truncated page")
            })?;
        ensure!(
            seen_tokens.insert(next.clone()),
            "{operation} repeated a continuation token"
        );
        continuation = Some(next);
    }
    ensure!(
        remaining.is_empty(),
        "ListObjectsV2 omitted entries {remaining:?}"
    );
    Ok(())
}
