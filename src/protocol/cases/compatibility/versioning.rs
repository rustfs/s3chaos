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
use std::collections::BTreeMap;

use crate::protocol::{
    cases::{
        CaseContext,
        authz::{expect_error_class, expect_eventual_ok, expect_ok},
    },
    fixture::{
        naming::ProtocolResourceNamer,
        registry::ResourceRegistry,
        resources::{
            create_s3_bucket, enable_versioned_cleanup, mark_object_prefix_created,
            plan_object_prefix,
        },
    },
    ports::{ProtocolBucketPort, ProtocolObjectPort, ProtocolVersioningPort},
    reporting::ProtocolAssertionClass,
};

pub(super) async fn run_head_removal(
    case_id: &str,
    namer: &ProtocolResourceNamer,
    registry: &mut ResourceRegistry,
    s3: &(impl ProtocolBucketPort + ProtocolObjectPort + ProtocolVersioningPort),
    context: &mut CaseContext,
) -> Result<()> {
    enable_versioned_cleanup(registry)?;
    let bucket = namer.bucket(case_id, 0)?;
    let bucket_fixture = create_s3_bucket(case_id, &bucket, registry, s3).await?;
    context.current_phase = "assertion".to_string();
    expect_eventual_ok(
        context,
        "admin",
        "enable-bucket-versioning",
        &bucket,
        None,
        || s3.put_bucket_versioning(&bucket, true),
    )
    .await?;
    let key = format!("cases/{case_id}/testobj");
    let object_fixture = plan_object_prefix(case_id, &bucket, &bucket_fixture, registry)?;
    for index in 0..5 {
        s3.put_object(&bucket, &key, format!("version-{index}").as_bytes())
            .await?;
    }
    mark_object_prefix_created(registry, &object_fixture)?;
    let versions = s3
        .list_object_versions(&bucket)
        .await?
        .into_iter()
        .filter(|version| version.key == key && !version.delete_marker)
        .collect::<Vec<_>>();
    ensure!(versions.len() == 5, "expected five object versions");
    let mut version_ids = BTreeMap::new();
    for version in versions {
        let body = s3
            .get_object_version(&bucket, &key, &version.version_id)
            .await?;
        version_ids.insert(body, version.version_id);
    }
    let latest_version_id = version_ids
        .remove(b"version-4".as_slice())
        .context("latest object version was not found")?;
    s3.delete_object_version(&bucket, &key, &latest_version_id)
        .await?;
    ensure!(
        s3.get_object(&bucket, &key).await? == b"version-3",
        "deleting the latest version did not expose its predecessor"
    );
    s3.delete_object(&bucket, &key).await?;
    expect_error_class(
        context,
        "admin",
        "get-object-after-delete-marker",
        &bucket,
        Some(&key),
        ProtocolAssertionClass::NoSuchKey,
        || async { s3.get_object(&bucket, &key).await.map(|_| ()) },
    )
    .await?;
    let after_delete = s3.list_object_versions(&bucket).await?;
    let mut reported_ids: Vec<_> = after_delete
        .iter()
        .filter(|version| version.key == key && !version.delete_marker)
        .map(|version| &version.version_id)
        .collect();
    let mut surviving_ids: Vec<_> = version_ids.values().collect();
    reported_ids.sort_unstable();
    surviving_ids.sort_unstable();
    ensure!(
        reported_ids == surviving_ids,
        "unexpected version history under delete marker"
    );
    let mut markers = after_delete
        .iter()
        .filter(|version| version.key == key && version.delete_marker);
    let marker = markers.next().context("missing delete marker")?;
    ensure!(
        markers.next().is_none(),
        "deleting the current object did not create exactly one delete marker"
    );
    for index in 0..4 {
        let expected = format!("version-{index}");
        let version_id = version_ids
            .get(expected.as_bytes())
            .with_context(|| format!("missing stored version for {expected}"))?;
        let body = expect_ok(
            context,
            "admin",
            &format!("get-version-{index}-under-delete-marker"),
            &bucket,
            Some(&key),
            || s3.get_object_version(&bucket, &key, version_id),
        )
        .await?;
        ensure!(
            body == expected.as_bytes(),
            "delete marker changed the bytes returned for {expected}"
        );
    }
    expect_ok(
        context,
        "admin",
        "delete-current-marker-by-version-id",
        &bucket,
        Some(&key),
        || s3.delete_object_version(&bucket, &key, &marker.version_id),
    )
    .await?;
    let restored = expect_ok(
        context,
        "admin",
        "get-object-after-marker-removal",
        &bucket,
        Some(&key),
        || s3.get_object(&bucket, &key),
    )
    .await?;
    ensure!(
        restored == b"version-3",
        "removing the delete marker did not restore the preceding version"
    );
    let history = expect_ok(
        context,
        "admin",
        "list-object-versions-after-marker-removal",
        &bucket,
        None,
        || s3.list_object_versions(&bucket),
    )
    .await?;
    let mut entries: Vec<_> = history
        .into_iter()
        .filter(|version| version.key == key)
        .map(|version| (version.version_id, version.delete_marker))
        .collect();
    let mut expected: Vec<_> = version_ids.into_values().map(|id| (id, false)).collect();
    entries.sort_unstable();
    expected.sort_unstable();
    ensure!(
        entries == expected,
        "unexpected version history after marker removal: expected {expected:?}, received {entries:?}"
    );
    Ok(())
}
