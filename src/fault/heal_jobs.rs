// Copyright 2026 RustFS Team
// SPDX-License-Identifier: Apache-2.0

//! Fault tests may cancel only their own traversal. Require a new admission and
//! keep its immutable revision and task digest across every status read.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

pub(super) const COLLECTION: &str = "/rustfs/admin/v5/healJobs";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Job {
    pub name: String,
    etag: String,
    task_id_digest: String,
    bucket: String,
    #[serde(default)]
    prefix: String,
}

pub(super) fn start(bucket: &str, prefix: &str, options: Value) -> Result<Vec<u8>> {
    let mut body = json!({"bucket":bucket,"options":options,"requireNew":true});
    if !prefix.is_empty() {
        body["prefix"] = json!(prefix);
    }
    Ok(serde_json::to_vec(&body)?)
}

pub(super) fn valid_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|v| !v.is_nil() && v.to_string() == value)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Job {
    pub fn accepted(raw: &str, bucket: &str, prefix: &str) -> Result<Self> {
        let doc: Value = serde_json::from_str(raw)?;
        ensure!(
            doc["progress"]["state"] == "ACCEPTED",
            "heal job was not accepted"
        );
        let job: Self = serde_json::from_value(doc)?;
        ensure!(
            !bucket.is_empty()
                && job.bucket == bucket
                && job.prefix == prefix
                && job.name.strip_prefix("healJobs/").is_some_and(valid_id)
                && job
                    .etag
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .is_some_and(digest)
                && digest(&job.task_id_digest),
            "invalid heal identity, scope or revision"
        );
        Ok(job)
    }

    pub fn path(&self) -> String {
        format!("/rustfs/admin/v5/{}", self.name)
    }

    pub fn status(&self, raw: &str) -> Result<Value> {
        let doc: Value = serde_json::from_str(raw)?;
        ensure!(
            serde_json::from_value::<Self>(doc.clone())? == *self,
            "observed a different heal job or task"
        );
        let progress = &doc["progress"];
        summary(progress)?;
        Ok(progress.clone())
    }

    pub fn cancel(&self) -> Result<(String, Vec<u8>)> {
        Ok((
            format!("{}:cancel", self.path()),
            serde_json::to_vec(&json!({"etag":self.etag,"requestId":Uuid::new_v4().to_string()}))?,
        ))
    }

    pub fn is_cancel(&self, body: &str) -> bool {
        serde_json::from_str::<Value>(body).is_ok_and(|v| {
            v["etag"] == self.etag
                && v["requestId"].as_str().is_some_and(valid_id)
                && v.as_object().is_some_and(|m| m.len() == 2)
        })
    }
}

pub(super) fn cancelled(raw: &[u8]) -> bool {
    serde_json::from_slice::<Value>(raw)
        .is_ok_and(|v| v["accepted"] == true && v["state"] == "CANCELLED")
}

pub(super) fn summary(progress: &Value) -> Result<&'static str> {
    match progress["state"].as_str() {
        Some("RUNNING") => Ok("running"),
        Some("SUCCEEDED")
            if progress["executionComplete"] == true && progress["coverageComplete"] == true =>
        {
            Ok("finished")
        }
        Some("PARTIAL" | "CANCELLED" | "FAILED") => Ok("stopped"),
        _ => bail!("missing or incomplete V5 heal outcome"),
    }
}

pub(super) fn counts(progress: &Value) -> Result<(u64, u64, u64)> {
    let count = |key: &str| -> Result<u64> {
        progress[key]
            .as_str()
            .context("missing heal counter")?
            .parse::<u64>()
            .context("invalid heal counter")
    };
    Ok((
        count("completed")?,
        count("objectsHealed")?,
        count("objectsFailed")?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_wrong_scope_job_revision_task_and_partial_coverage() {
        let mut doc = json!({"name":format!("healJobs/{}",Uuid::new_v4()),"etag":format!("\"{}\"","1".repeat(64)),"taskIdDigest":"2".repeat(64),"bucket":"dedicated","prefix":"a/b","progress":{"state":"ACCEPTED"}});
        let job = Job::accepted(&doc.to_string(), "dedicated", "a/b").unwrap();
        assert!(Job::accepted(&doc.to_string(), "dedicated", "a").is_err());
        doc["progress"] =
            json!({"state":"SUCCEEDED","executionComplete":true,"coverageComplete":false});
        assert!(job.status(&doc.to_string()).is_err());
        doc["progress"]["coverageComplete"] = json!(true);
        assert!(job.status(&doc.to_string()).is_ok());
        for field in ["bucket", "prefix", "name", "etag", "taskIdDigest"] {
            let mut other = doc.clone();
            other[field] = json!("unrelated");
            assert!(job.status(&other.to_string()).is_err());
        }
        let (path, body) = job.cancel().unwrap();
        assert_eq!(path, format!("{}:cancel", job.path()));
        assert!(job.is_cancel(std::str::from_utf8(&body).unwrap()));
        assert!(!job.is_cancel("{}"));
        assert!(counts(&doc["progress"]).is_err());
    }
}
