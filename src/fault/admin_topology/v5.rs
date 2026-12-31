// Copyright 2026 RustFS Team
// SPDX-License-Identifier: Apache-2.0

//! Preserve the exact wire exchange. Older transcripts use numeric selectors,
//! while V5 names and revisions are resolved against a fresh, signed inventory.

use super::*;
use serde_json::json;
use uuid::Uuid;

pub(super) const POOLS: &str = "/rustfs/admin/v5/pools";
const DECOMMISSIONS: &str = "/rustfs/admin/v5/decommissions";
const REBALANCE: &str = "/rustfs/admin/v5/rebalance";
const START: &str = "/rustfs/admin/v5/cluster:startRebalance";
const DETAIL: &[(&str, &str)] = &[("view", "DETAIL")];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Selection {
    index: usize,
    expression: String,
    resource: String,
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing V5 {key}"))
}

fn resource_id(name: &str, prefix: &str) -> Result<()> {
    ensure!(
        name.strip_prefix(prefix).is_some_and(|id| id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
        "invalid V5 resource identity"
    );
    Ok(())
}

fn operation_id(name: &str) -> Result<&str> {
    name.strip_prefix("operations/rebalance-")
        .filter(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .context("invalid rebalance operation identity")
}

fn row_for<'a>(doc: &'a Value, index: usize, expression: &str) -> Result<&'a Value> {
    validate_pool_expression(expression)?;
    let rows = doc["pools"]
        .as_array()
        .context("missing V5 pool inventory")?;
    let mut matches = rows.iter().filter(|row| row["id"] == index);
    let row = matches.next().context("pool not present in V5 snapshot")?;
    ensure!(
        matches.next().is_none() && row["cmdline"] == expression,
        "ambiguous or changed pool identity"
    );
    resource_id(field(row, "name")?, "pools/")?;
    Ok(row)
}

impl AdminRequestEvidence {
    // Scenario names are shared with historical transcripts. This translation
    // is confined to evidence checks and is never used to build an HTTP request.
    pub(crate) fn operation_path(&self) -> &str {
        match self.path.as_str() {
            POOLS => "/rustfs/admin/v3/pools/list",
            DECOMMISSIONS if self.method == "POST" => "/rustfs/admin/v3/pools/decommission",
            DECOMMISSIONS => "/rustfs/admin/v3/decommission/status",
            START => "/rustfs/admin/v3/rebalance/start",
            REBALANCE => "/rustfs/admin/v3/rebalance/status",
            path if path.starts_with("/rustfs/admin/v5/operations/rebalance-")
                && path.ends_with(":cancel") =>
            {
                "/rustfs/admin/v3/rebalance/stop"
            }
            path if path.starts_with("/rustfs/admin/v5/decommissions/")
                && path.ends_with(":cancel") =>
            {
                "/rustfs/admin/v3/pools/cancel"
            }
            path if path.starts_with("/rustfs/admin/v5/decommissions/")
                && path.ends_with(":clear") =>
            {
                "/rustfs/admin/v3/pools/clear"
            }
            path => path,
        }
    }

    pub(crate) fn matches_query(&self, index: Option<usize>) -> bool {
        if self.target.endpoint.remote_port == 9000 {
            return match index {
                Some(i) => {
                    self.query.len() == 2
                        && self.query.get("pool") == Some(&i.to_string())
                        && self.query.get("by-id").is_some_and(|v| v == "true")
                }
                None => self.query.is_empty(),
            };
        }
        self.selection.as_ref().map(|s| s.index) == index && self.validate_v5().is_ok()
    }

    pub(super) fn validate_v5(&self) -> Result<()> {
        if self.target.endpoint.remote_port == 9000 {
            ensure!(
                self.path.starts_with("/rustfs/admin/v3/")
                    && self.selection.is_none()
                    && self.request_body.is_none(),
                "unexpected V5 fields on a historical receipt"
            );
            return Ok(());
        }
        let detail = self.query.len() == 1 && self.query.get("view").is_some_and(|v| v == "DETAIL");
        let doc: Value = serde_json::from_str(
            self.response_body
                .as_deref()
                .context("missing V5 response")?,
        )?;
        let selected = self.selection.as_ref();
        let body = self.request_body.as_ref();
        match (self.method.as_str(), self.path.as_str(), selected, body) {
            ("GET", POOLS, None, None) if detail => {
                field(&doc, "snapshotEtag")?;
                ensure!(doc["pools"].is_array(), "missing V5 pool rows");
            }
            ("GET", DECOMMISSIONS, Some(s), None) if detail => {
                let row = row_for(&doc, s.index, &s.expression)?;
                ensure!(row["name"] == s.resource, "decommission selection changed");
            }
            ("POST", DECOMMISSIONS, Some(s), Some(payload)) => {
                resource_id(&s.resource, "pools/")?;
                let id = self
                    .query
                    .get("requestId")
                    .context("missing decommission request ID")?;
                ensure!(
                    self.query.len() == 1
                        && Uuid::parse_str(id)?.to_string() == *id
                        && payload == &json!({"pools":[s.resource],"etag":field(payload,"etag")?})
                        && doc["pools"] == payload["pools"],
                    "wrong V5 decommission receipt"
                );
                resource_id(field(&doc, "name")?, "decommissions/")?;
            }
            ("GET", REBALANCE, None, None) if detail => {
                ensure!(doc["name"] == "rebalance", "wrong rebalance resource");
                ensure!(
                    doc["state"] != "NOT_STARTED",
                    "no rebalance operation to observe"
                );
                ensure!(
                    operation_id(field(&doc, "operation")?)? == field(&doc["detail"], "id")?,
                    "rebalance status identity changed"
                );
            }
            ("POST", START, None, Some(payload))
                if self.query.is_empty() && *payload == json!({}) =>
            {
                operation_id(field(&doc, "name")?)?;
                ensure!(
                    doc["done"].is_boolean() && doc.get("error").is_none(),
                    "rebalance start failed"
                );
            }
            ("POST", path, None, Some(payload))
                if self.query.is_empty() && *payload == json!({}) =>
            {
                let resource = path
                    .strip_prefix("/rustfs/admin/v5/")
                    .and_then(|p| p.strip_suffix(":cancel"))
                    .context("unexpected operation cancel path")?;
                operation_id(resource)?;
                ensure!(
                    doc == json!({}) || doc["name"] == resource,
                    "rebalance cancel changed operation"
                );
            }
            ("POST", path, Some(s), Some(payload)) if self.query.is_empty() => {
                resource_id(&s.resource, "pools/")?;
                let (name, action) = path
                    .strip_prefix("/rustfs/admin/v5/")
                    .and_then(|p| p.split_once(':'))
                    .context("missing decommission action")?;
                resource_id(name, "decommissions/")?;
                let id = field(payload, "requestId")?;
                ensure!(
                    Uuid::parse_str(id)?.to_string() == id
                        && *payload == json!({"etag":field(payload,"etag")?,"requestId":id})
                        && ((action == "clear" && doc == json!({}))
                            || (action == "cancel"
                                && doc["name"] == name
                                && doc["pools"] == json!([s.resource]))),
                    "invalid decommission control response"
                );
            }
            _ => bail!("unexpected V5 topology request or selection"),
        }
        Ok(())
    }

    pub(crate) fn decode_response<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        self.validate_v5()?;
        let body = self
            .response_body
            .as_deref()
            .context("missing topology response")?;
        if self.target.endpoint.remote_port == 9000 {
            return Ok(serde_json::from_str(body)?);
        }
        let mut doc: Value = serde_json::from_str(body)?;
        let value = match (self.method.as_str(), self.path.as_str()) {
            ("GET", POOLS) => doc["pools"].take(),
            ("GET", DECOMMISSIONS) => {
                let s = self
                    .selection
                    .as_ref()
                    .context("missing decommission selection")?;
                row_for(&doc, s.index, &s.expression)?.clone()
            }
            ("GET", REBALANCE) => doc["detail"].take(),
            ("POST", START) => json!({"id":operation_id(field(&doc,"name")?)?}),
            _ => Value::Null,
        };
        Ok(serde_json::from_value(value)?)
    }
}

impl RustfsAdminTopologyAdapter {
    async fn exchange(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        payload: Option<Value>,
        selection: Option<Selection>,
    ) -> Result<AdminRequestEvidence> {
        let preflight = self.ensure_request_target(&method, path).await?;
        let started_at_ms = now_ms();
        let response = self
            .transport
            .request(
                method.clone(),
                path,
                query,
                payload
                    .as_ref()
                    .map(serde_json::to_vec)
                    .transpose()?
                    .unwrap_or_default(),
                payload.as_ref().map(|_| "application/json"),
            )
            .await?;
        let observed_at_ms = now_ms();
        require_success(&response, path)?;
        let mut request = request_evidence(
            preflight,
            method,
            path,
            query,
            &response,
            (started_at_ms, observed_at_ms),
            Some(&response.body),
        );
        request.selection = selection;
        request.request_body = payload;
        Ok(request)
    }

    async fn select_pool(&self, index: usize, expression: &str) -> Result<(Selection, String)> {
        let request = self
            .exchange(Method::GET, POOLS, DETAIL, None, None)
            .await?;
        request.validate()?;
        let snapshot: Value = serde_json::from_str(
            request
                .response_body
                .as_deref()
                .context("missing pool snapshot")?,
        )?;
        let row = row_for(&snapshot, index, expression)?;
        Ok((
            Selection {
                index,
                expression: expression.to_owned(),
                resource: field(row, "name")?.to_owned(),
            },
            field(&snapshot, "snapshotEtag")?.to_owned(),
        ))
    }

    async fn control_decommission(
        &self,
        index: usize,
        expression: &str,
        action: &str,
    ) -> Result<AdminCall<()>> {
        let (selection, etag) = self.select_pool(index, expression).await?;
        let id = Uuid::new_v4().to_string();
        let request = if action == "start" {
            let payload = json!({"pools":[selection.resource],"etag":etag});
            self.exchange(
                Method::POST,
                DECOMMISSIONS,
                &[("requestId", &id)],
                Some(payload),
                Some(selection),
            )
            .await?
        } else {
            let status = self
                .exchange(
                    Method::GET,
                    DECOMMISSIONS,
                    &[("pool", &selection.resource)],
                    None,
                    None,
                )
                .await?;
            let doc: Value = serde_json::from_str(
                status
                    .response_body
                    .as_deref()
                    .context("missing decommission list")?,
            )?;
            let [record] = doc["decommissions"]
                .as_array()
                .context("missing decommission records")?
                .as_slice()
            else {
                bail!("expected exactly one decommission for the target pool")
            };
            ensure!(
                record["pools"] == json!([selection.resource])
                    && doc["nextPageToken"].as_str().is_none_or(str::is_empty),
                "ambiguous decommission"
            );
            let name = field(record, "name")?;
            resource_id(name, "decommissions/")?;
            let payload = json!({"requestId":id,"etag":field(record,"etag")?});
            self.exchange(
                Method::POST,
                &format!("/rustfs/admin/v5/{name}:{action}"),
                &[],
                Some(payload),
                Some(selection),
            )
            .await?
        };
        checked(request)
    }
}

fn checked<T: for<'de> Deserialize<'de>>(request: AdminRequestEvidence) -> Result<AdminCall<T>> {
    request.validate()?;
    Ok(AdminCall {
        value: request.decode_response()?,
        request,
    })
}

#[async_trait]
impl AdminTopologyPort for RustfsAdminTopologyAdapter {
    async fn list_pools(&self) -> Result<AdminCall<Vec<AdminPool>>> {
        checked(
            self.exchange(Method::GET, POOLS, DETAIL, None, None)
                .await?,
        )
    }
    async fn start_decommission(&self, pool_id: usize, expression: &str) -> Result<AdminCall<()>> {
        self.control_decommission(pool_id, expression, "start")
            .await
    }
    async fn decommission_status(
        &self,
        pool_id: usize,
        expression: &str,
    ) -> Result<AdminCall<DecommissionPoolStatus>> {
        let (selection, _) = self.select_pool(pool_id, expression).await?;
        checked(
            self.exchange(Method::GET, DECOMMISSIONS, DETAIL, None, Some(selection))
                .await?,
        )
    }
    async fn cancel_decommission(&self, pool_id: usize, expression: &str) -> Result<AdminCall<()>> {
        self.control_decommission(pool_id, expression, "cancel")
            .await
    }
    async fn clear_decommission(&self, pool_id: usize, expression: &str) -> Result<AdminCall<()>> {
        self.control_decommission(pool_id, expression, "clear")
            .await
    }
    async fn start_rebalance(&self) -> Result<AdminCall<RebalanceStart>> {
        checked(
            self.exchange(Method::POST, START, &[], Some(json!({})), None)
                .await?,
        )
    }
    async fn rebalance_status(&self) -> Result<AdminCall<RebalanceStatus>> {
        checked(
            self.exchange(Method::GET, REBALANCE, DETAIL, None, None)
                .await?,
        )
    }
    async fn stop_rebalance(&self) -> Result<AdminCall<()>> {
        let status = self
            .exchange(Method::GET, REBALANCE, DETAIL, None, None)
            .await?;
        status.validate()?;
        let doc: Value = serde_json::from_str(
            status
                .response_body
                .as_deref()
                .context("missing rebalance status")?,
        )?;
        let name = field(&doc, "operation")?;
        operation_id(name)?;
        checked(
            self.exchange(
                Method::POST,
                &format!("/rustfs/admin/v5/{name}:cancel"),
                &[],
                Some(json!({})),
                None,
            )
            .await?,
        )
    }
}
