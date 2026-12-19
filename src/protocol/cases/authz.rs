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

use anyhow::{Result, bail, ensure};
use std::{collections::BTreeMap, fmt, time::Duration};
use tokio::time::Instant;

use crate::protocol::{
    authorization::ProtocolAuthorizationDimensions,
    cases::CaseContext,
    clients::s3::{Exchange, observe},
    ports::{ProtocolS3Error, ProtocolS3Response},
    reporting::{
        ProtocolAssertion, ProtocolAssertionClass, ProtocolEventualConsistencyObservation,
        ProtocolExchangeSummary,
    },
    runner::retry::{eventual_consistency_policy, wait_for_eventual_retry},
};

fn propagation_timeout() -> Duration {
    Duration::from_millis(eventual_consistency_policy().deadline_millis)
}

pub(crate) async fn expect_access_denied<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    mut invoke: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, ProtocolS3Error>>,
{
    let started = Instant::now();
    let (response, exchange) = observe(invoke()).await;
    match response {
        Err(error) if error.is_access_denied() => {
            let raw_code = error.code.clone();
            let status = error.status;
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    ProtocolAssertionClass::AccessDenied,
                    ProtocolAssertionClass::AccessDenied,
                    Some(error),
                    0,
                    started.elapsed(),
                ),
            );
            ensure_expected_http_status(
                operation,
                ProtocolAssertionClass::AccessDenied,
                Some(&raw_code),
                status,
            )?;
            Ok(())
        }
        Err(error) => {
            let actual = class_for_error(&error);
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    ProtocolAssertionClass::AccessDenied,
                    actual,
                    Some(error),
                    0,
                    started.elapsed(),
                ),
            );
            bail!("{operation}: expected AccessDenied, received {actual:?}")
        }
        Ok(_) => {
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    ProtocolAssertionClass::AccessDenied,
                    ProtocolAssertionClass::Ok,
                    None,
                    0,
                    started.elapsed(),
                ),
            );
            bail!("{operation}: operation unexpectedly succeeded")
        }
    }
}

/// A failed single-shot expectation, carrying the class the server actually returned so a caller
/// can explain a specific divergence without re-reading the recorded assertions.
#[derive(Debug)]
pub(crate) struct ExpectationFailure {
    pub(crate) operation: String,
    pub(crate) observed: ProtocolAssertionClass,
}

impl fmt::Display for ExpectationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: expected success, received {:?}",
            self.operation, self.observed
        )
    }
}

impl std::error::Error for ExpectationFailure {}

/// Single-shot success assertion for operations whose grant has already been proven to have
/// propagated. Unlike [`expect_eventual_ok`] it never retries an `AccessDenied`, so a denial is
/// reported as the assertion result instead of being absorbed as propagation delay.
pub(crate) async fn expect_ok<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    mut invoke: F,
) -> std::result::Result<T, ExpectationFailure>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, ProtocolS3Error>>,
{
    let started = Instant::now();
    let (response, exchange) = observe(invoke()).await;
    match response {
        Ok(value) => {
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    ProtocolAssertionClass::Ok,
                    ProtocolAssertionClass::Ok,
                    None,
                    0,
                    started.elapsed(),
                ),
            );
            Ok(value)
        }
        Err(error) => {
            let actual = class_for_error(&error);
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    ProtocolAssertionClass::Ok,
                    actual,
                    Some(error),
                    0,
                    started.elapsed(),
                ),
            );
            Err(ExpectationFailure {
                operation: operation.to_string(),
                observed: actual,
            })
        }
    }
}

pub(crate) async fn expect_eventual_access_denied<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    mut invoke: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, ProtocolS3Error>>,
{
    let started = Instant::now();
    let mut retries = 0;
    loop {
        let (response, exchange) = observe(invoke()).await;
        match response {
            Err(error) if error.is_access_denied() => {
                let raw_code = error.code.clone();
                let status = error.status;
                record_eventual(
                    context,
                    exchange,
                    assertion(
                        context.dimensions,
                        actor_id,
                        operation,
                        bucket,
                        object_key,
                        ProtocolAssertionClass::AccessDenied,
                        ProtocolAssertionClass::AccessDenied,
                        Some(error),
                        retries,
                        started.elapsed(),
                    ),
                );
                ensure_expected_http_status(
                    operation,
                    ProtocolAssertionClass::AccessDenied,
                    Some(&raw_code),
                    status,
                )?;
                return Ok(());
            }
            Ok(_) if started.elapsed() < propagation_timeout() => {
                retries += 1;
                wait_for_eventual_retry().await;
            }
            Ok(_) => {
                record_eventual(
                    context,
                    exchange,
                    assertion(
                        context.dimensions,
                        actor_id,
                        operation,
                        bucket,
                        object_key,
                        ProtocolAssertionClass::AccessDenied,
                        ProtocolAssertionClass::Ok,
                        None,
                        retries,
                        started.elapsed(),
                    ),
                );
                bail!("{operation}: operation remained allowed after grant removal")
            }
            Err(error) => {
                let actual = class_for_error(&error);
                record_eventual(
                    context,
                    exchange,
                    assertion(
                        context.dimensions,
                        actor_id,
                        operation,
                        bucket,
                        object_key,
                        ProtocolAssertionClass::AccessDenied,
                        actual,
                        Some(error),
                        retries,
                        started.elapsed(),
                    ),
                );
                bail!("{operation}: expected AccessDenied, received {actual:?}")
            }
        }
    }
}

pub(crate) async fn expect_error_class<F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    expected: ProtocolAssertionClass,
    mut invoke: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), ProtocolS3Error>>,
{
    let started = Instant::now();
    let (response, exchange) = observe(invoke()).await;
    match response {
        Err(error) => {
            let actual = class_for_error(&error);
            let raw_code = error.code.clone();
            let status = error.status;
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    expected,
                    actual,
                    Some(error),
                    0,
                    started.elapsed(),
                ),
            );
            ensure!(
                actual == expected,
                "{operation}: received unexpected error class {actual:?}"
            );
            ensure_expected_http_status(operation, expected, Some(&raw_code), status)?;
            Ok(())
        }
        Ok(()) => {
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    expected,
                    ProtocolAssertionClass::Ok,
                    None,
                    0,
                    started.elapsed(),
                ),
            );
            bail!("{operation}: expected error but operation succeeded")
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn expect_s3_error<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    expected_status: u16,
    expected_class: ProtocolAssertionClass,
    accepted_codes: &[&str],
    mut invoke: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, ProtocolS3Error>>,
{
    let started = Instant::now();
    let (response, exchange) = observe(invoke()).await;
    match response {
        Err(error) => {
            let actual = class_for_error(&error);
            let status_matches = error.status == Some(expected_status);
            let code_matches = accepted_codes.contains(&error.code.as_str());
            let observed_status = error.status;
            let observed_code = error.code.clone();
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    expected_class,
                    actual,
                    Some(error),
                    0,
                    started.elapsed(),
                ),
            );
            ensure!(
                status_matches && code_matches,
                "{operation}: expected HTTP {expected_status} with error code in {accepted_codes:?}, received status={observed_status:?} code={observed_code:?} (class={actual:?})"
            );
            Ok(())
        }
        Ok(_) => {
            record(
                context,
                exchange,
                assertion(
                    context.dimensions,
                    actor_id,
                    operation,
                    bucket,
                    object_key,
                    expected_class,
                    ProtocolAssertionClass::Ok,
                    None,
                    0,
                    started.elapsed(),
                ),
            );
            bail!(
                "{operation}: expected HTTP {expected_status} ({accepted_codes:?}), but operation succeeded"
            )
        }
    }
}

pub(crate) async fn expect_eventual_ok<F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    invoke: F,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), ProtocolS3Error>>,
{
    expect_eventual_value(context, actor_id, operation, bucket, object_key, invoke).await
}

pub(crate) async fn expect_observed_s3_value<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    expected_status: u16,
    invoke: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<ProtocolS3Response<T>, ProtocolS3Error>>,
{
    let started = Instant::now();
    let (response, exchange) = observe(invoke()).await;
    let observed = response.as_ref().err();
    let mut entry = assertion(
        context.dimensions,
        actor_id,
        operation,
        bucket,
        None,
        ProtocolAssertionClass::Ok,
        observed.map_or(ProtocolAssertionClass::Ok, class_for_error),
        observed.cloned(),
        0,
        started.elapsed(),
    );
    entry.expected_http_status = Some(expected_status);
    if let Ok(reply) = &response {
        entry.http_status = Some(reply.status);
        entry.exchange.status = entry.http_status;
        entry.request_id.clone_from(&reply.request_id);
        entry.exchange.request_id.clone_from(&reply.request_id);
        if let Some(request_id) = &reply.request_id {
            entry
                .exchange
                .allowed_response_headers
                .insert("x-amz-request-id".to_string(), request_id.clone());
        }
    }
    record(context, exchange, entry);
    let reply = response.map_err(|err| {
        anyhow::anyhow!(
            "{operation}: expected HTTP {expected_status}, received {:?} ({})",
            err.status,
            err.code
        )
    })?;
    ensure!(
        reply.status == expected_status,
        "{operation}: expected HTTP {expected_status}, received {}",
        reply.status
    );
    Ok(reply.value)
}

pub(crate) async fn expect_eventual_value<T, F, Fut>(
    context: &mut CaseContext,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    mut invoke: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, ProtocolS3Error>>,
{
    let started = Instant::now();
    let mut retries = 0;
    loop {
        let (response, exchange) = observe(invoke()).await;
        match response {
            Ok(value) => {
                record_eventual(
                    context,
                    exchange,
                    assertion(
                        context.dimensions,
                        actor_id,
                        operation,
                        bucket,
                        object_key,
                        ProtocolAssertionClass::Ok,
                        ProtocolAssertionClass::Ok,
                        None,
                        retries,
                        started.elapsed(),
                    ),
                );
                return Ok(value);
            }
            Err(error)
                if is_transient_propagation_error(context, &error)
                    && started.elapsed() < propagation_timeout() =>
            {
                retries += 1;
                wait_for_eventual_retry().await;
            }
            Err(error) => {
                let actual = class_for_error(&error);
                record_eventual(
                    context,
                    exchange,
                    assertion(
                        context.dimensions,
                        actor_id,
                        operation,
                        bucket,
                        object_key,
                        ProtocolAssertionClass::Ok,
                        actual,
                        Some(error),
                        retries,
                        started.elapsed(),
                    ),
                );
                bail!("{operation}: expected success, received {actual:?}")
            }
        }
    }
}

fn is_transient_propagation_error(context: &CaseContext, error: &ProtocolS3Error) -> bool {
    context.current_phase == "propagation"
        && (error.is_access_denied()
            || (matches!(
                context.dimensions.actor_source,
                crate::protocol::authorization::ProtocolActorSource::AssumedRole
                    | crate::protocol::authorization::ProtocolActorSource::StsSession
            ) && matches!(error.code.as_str(), "InvalidClientTokenId" | "InvalidToken")))
}

fn record(context: &mut CaseContext, exchange: Exchange, mut assertion: ProtocolAssertion) {
    context.last_backend = exchange.backend;
    if let Some(method) = exchange.method {
        assertion.exchange.method = method;
    }
    if let Some(path) = exchange.path {
        assertion.exchange.resource = path;
    }
    if let Some(status) = exchange.status {
        assertion.http_status = Some(status);
        assertion.exchange.status = Some(status);
    }
    if let Some(id) = exchange.request_id {
        assertion.request_id = Some(id.clone());
        assertion.exchange.request_id = Some(id.clone());
        assertion
            .exchange
            .allowed_response_headers
            .insert("x-amz-request-id".into(), id);
    }
    assertion.phase.clone_from(&context.current_phase);
    context.assertions.push(assertion);
}

fn record_eventual(
    context: &mut CaseContext,
    exchange: Exchange,
    mut assertion: ProtocolAssertion,
) {
    let policy = eventual_consistency_policy();
    assertion.eventual_consistency = Some(ProtocolEventualConsistencyObservation {
        deadline_millis: policy.deadline_millis,
        interval_millis: policy.interval_millis,
        last_observed: format!("{:?}", assertion.actual),
    });
    record(context, exchange, assertion);
}

#[allow(clippy::too_many_arguments)]
fn assertion(
    dimensions: ProtocolAuthorizationDimensions,
    actor_id: &str,
    operation: &str,
    bucket: &str,
    object_key: Option<&str>,
    expected: ProtocolAssertionClass,
    actual: ProtocolAssertionClass,
    error: Option<ProtocolS3Error>,
    retry_count: usize,
    elapsed: Duration,
) -> ProtocolAssertion {
    let raw_error_code = error.as_ref().map(|error| error.code.clone());
    let http_status = error.as_ref().and_then(|error| error.status);
    let request_id = error.as_ref().and_then(|error| error.request_id.clone());
    let mut allowed_response_headers = BTreeMap::new();
    if let Some(request_id) = &request_id {
        allowed_response_headers.insert("x-amz-request-id".to_string(), request_id.clone());
    }
    let resource = match object_key {
        Some(key) => format!("/{bucket}/{key}"),
        None => format!("/{bucket}"),
    };
    ProtocolAssertion {
        actor_id: actor_id.to_string(),
        actor_source: dimensions.actor_source,
        grant_source: dimensions.grant_source,
        policy_effect: dimensions.policy_effect,
        operation: operation.to_string(),
        bucket: bucket.to_string(),
        object_key: object_key.map(str::to_string),
        expected,
        actual,
        raw_error_code: raw_error_code.clone(),
        expected_http_status: None,
        http_status,
        request_id: request_id.clone(),
        retry_count,
        elapsed_millis: elapsed.as_millis(),
        phase: String::new(),
        eventual_consistency: None,
        exchange: ProtocolExchangeSummary {
            method: method_for_operation(operation).to_string(),
            resource,
            allowed_response_headers,
            status: http_status,
            s3_error_code: raw_error_code,
            request_id,
            duration_millis: elapsed.as_millis(),
        },
    }
}

fn method_for_operation(operation: &str) -> &'static str {
    if operation.starts_with("head-") {
        "HEAD"
    } else if operation.starts_with("get-") || operation.starts_with("list-") {
        "GET"
    } else if operation.starts_with("delete-objects") {
        "POST"
    } else if operation.starts_with("delete-") || operation.starts_with("abort-") {
        "DELETE"
    } else if operation == "update-object"
        || operation.starts_with("put-")
        || operation.starts_with("copy-")
        || operation.starts_with("upload-part")
    {
        "PUT"
    } else {
        "POST"
    }
}

fn ensure_expected_http_status(
    operation: &str,
    expected: ProtocolAssertionClass,
    raw_error_code: Option<&str>,
    status: Option<u16>,
) -> Result<()> {
    ensure!(
        expected.allows_http_status(operation, raw_error_code, status),
        "{operation}: expected HTTP status {} for {expected:?}, received {}",
        expected.expected_http_status_description(operation, raw_error_code),
        status
            .map(|code| code.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    Ok(())
}

fn class_for_error(error: &ProtocolS3Error) -> ProtocolAssertionClass {
    ProtocolAssertionClass::from_s3_error_code(&error.code)
}

#[cfg(test)]
mod tests {
    use super::{
        assertion, expect_access_denied, expect_error_class, expect_eventual_ok,
        method_for_operation,
    };
    use crate::protocol::{
        authorization::{
            ProtocolActorSource, ProtocolAuthorizationDimensions, ProtocolGrantSource,
            ProtocolPolicyEffect,
        },
        cases::CaseContext,
        ports::ProtocolS3Error,
        reporting::{ProtocolAssertionClass, ProtocolExchangeSummary},
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    fn dimensions() -> ProtocolAuthorizationDimensions {
        ProtocolAuthorizationDimensions {
            actor_source: ProtocolActorSource::IamUser,
            grant_source: ProtocolGrantSource::BucketPolicy,
            policy_effect: ProtocolPolicyEffect::Allow,
        }
    }

    #[tokio::test]
    async fn records_exact_success_status_and_request_id_for_configuration_requests() {
        for status in [204, 202] {
            let mut context = CaseContext::new("config", dimensions());
            let result = super::expect_observed_s3_value(
                &mut context,
                "admin",
                "delete-bucket-subresource-logging",
                "source",
                204,
                || async {
                    Ok(super::ProtocolS3Response {
                        value: (),
                        status,
                        request_id: Some("req-7".into()),
                    })
                },
            )
            .await;
            assert_eq!(result.is_ok(), status == 204);
            let entry = &context.assertions[0];
            assert_eq!(entry.expected_http_status, Some(204));
            assert_eq!(entry.http_status, Some(status));
            assert_eq!(entry.exchange.status, Some(status));
            assert_eq!(entry.request_id.as_deref(), Some("req-7"));
            assert_eq!(entry.exchange.request_id, entry.request_id);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_invalid_client_token_during_sts_propagation() {
        let mut context = CaseContext::new(
            "sts-propagation",
            ProtocolAuthorizationDimensions {
                actor_source: ProtocolActorSource::StsSession,
                grant_source: ProtocolGrantSource::ManagedPolicy,
                policy_effect: ProtocolPolicyEffect::Allow,
            },
        );
        context.current_phase = "propagation".to_string();
        let calls = AtomicUsize::new(0);

        expect_eventual_ok(
            &mut context,
            "sts-session",
            "get-object",
            "bucket",
            Some("key"),
            || async {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(ProtocolS3Error {
                        code: "InvalidClientTokenId".to_string(),
                        status: Some(403),
                        request_id: None,
                    })
                } else {
                    Ok(())
                }
            },
        )
        .await
        .expect("transient STS credential propagation should be retried");

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(context.assertions[0].retry_count, 1);
        let observation = context.assertions[0]
            .eventual_consistency
            .as_ref()
            .expect("eventual consistency observation");
        assert_eq!(observation.deadline_millis, 15_000);
        assert_eq!(observation.interval_millis, 500);
        assert_eq!(observation.last_observed, "Ok");
    }

    #[tokio::test]
    async fn records_bounded_request_and_response_diagnostics() {
        let mut context = CaseContext::new(
            "diagnostic",
            ProtocolAuthorizationDimensions {
                actor_source: ProtocolActorSource::IamUser,
                grant_source: ProtocolGrantSource::BucketPolicy,
                policy_effect: ProtocolPolicyEffect::ExplicitDeny,
            },
        );
        expect_access_denied::<(), _, _>(
            &mut context,
            "denied-user",
            "get-object",
            "bucket",
            Some("key"),
            || async {
                Err(ProtocolS3Error {
                    code: "AccessDenied".to_string(),
                    status: Some(403),
                    request_id: Some("request-123".to_string()),
                })
            },
        )
        .await
        .expect("expected denial");

        let exchange = &context.assertions[0].exchange;
        assert_eq!(exchange.method, "GET");
        assert_eq!(exchange.resource, "/bucket/key");
        assert_eq!(exchange.status, Some(403));
        assert_eq!(exchange.s3_error_code.as_deref(), Some("AccessDenied"));
        assert_eq!(exchange.request_id.as_deref(), Some("request-123"));
        assert_eq!(
            exchange
                .allowed_response_headers
                .get("x-amz-request-id")
                .map(String::as_str),
            Some("request-123")
        );
    }

    #[tokio::test]
    async fn admin_denial_in_assertion_is_immediate() {
        let mut context = CaseContext::new("admin", dimensions());
        context.current_phase = "assertion".into();
        let calls = AtomicUsize::new(0);
        let result = expect_eventual_ok(
            &mut context,
            "admin",
            "get-object",
            "bucket",
            Some("key"),
            || async {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(ProtocolS3Error {
                        code: "AccessDenied".into(),
                        status: Some(403),
                        request_id: None,
                    })
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(context.assertions[0].http_status, Some(403));
    }

    #[test]
    fn maps_protocol_operations_to_http_methods() {
        assert_eq!(method_for_operation("head-object"), "HEAD");
        assert_eq!(method_for_operation("delete-objects"), "POST");
        assert_eq!(method_for_operation("abort-multipart-upload"), "DELETE");
        assert_eq!(method_for_operation("upload-part"), "PUT");
    }

    #[test]
    fn successful_exchange_does_not_invent_an_http_status() {
        let recorded = assertion(
            dimensions(),
            "actor",
            "get-object",
            "bucket",
            Some("key"),
            ProtocolAssertionClass::Ok,
            ProtocolAssertionClass::Ok,
            None,
            0,
            Duration::from_millis(1),
        );

        assert_eq!(recorded.http_status, None);
        assert_eq!(recorded.exchange.status, None);
        assert_ne!(recorded.exchange, ProtocolExchangeSummary::default());
    }

    #[tokio::test]
    async fn expect_error_class_rejects_mismatched_http_status_while_recording_exchange() {
        let mut context = CaseContext::new("public-access-block-status", dimensions());
        let err = expect_error_class(
            &mut context,
            "admin",
            "get-public-access-block-after-delete",
            "bucket",
            None,
            ProtocolAssertionClass::NoSuchPublicAccessBlockConfiguration,
            || async {
                Err(ProtocolS3Error {
                    code: "NoSuchPublicAccessBlockConfiguration".to_string(),
                    status: Some(500),
                    request_id: Some("req-500".to_string()),
                })
            },
        )
        .await
        .expect_err("HTTP 500 must not satisfy a 404 S3 error expectation");

        assert!(
            err.to_string().contains(
                "expected HTTP status 404 for NoSuchPublicAccessBlockConfiguration, received 500"
            ),
            "unexpected error message: {err}"
        );
        assert_eq!(context.assertions.len(), 1);
        assert_eq!(context.assertions[0].http_status, Some(500));
        assert_eq!(context.assertions[0].exchange.status, Some(500));

        assert!(
            expect_error_class(
                &mut context,
                "actor",
                "get-object-invalid-token",
                "bucket",
                None,
                ProtocolAssertionClass::InvalidToken,
                || async {
                    Err(ProtocolS3Error {
                        code: "InvalidToken".to_string(),
                        status: Some(403),
                        request_id: None,
                    })
                },
            )
            .await
            .is_err(),
            "S3 InvalidToken must require HTTP 400 rather than 403"
        );
    }

    #[tokio::test]
    async fn expect_access_denied_allows_200_only_for_batch_delete_objects_and_rejects_500() {
        let mut context = CaseContext::new("access-denied-status", dimensions());
        expect_access_denied::<(), _, _>(
            &mut context,
            "actor",
            "delete-objects-with-readonly",
            "bucket",
            None,
            || async {
                Err(ProtocolS3Error {
                    code: "AccessDenied".to_string(),
                    status: Some(200),
                    request_id: None,
                })
            },
        )
        .await
        .expect("S3 DeleteObjects returns HTTP 200 with per-key AccessDenied XML entries");

        assert!(
            expect_access_denied::<(), _, _>(
                &mut context,
                "actor",
                "get-object",
                "bucket",
                Some("key"),
                || async {
                    Err(ProtocolS3Error {
                        code: "AccessDenied".to_string(),
                        status: Some(200),
                        request_id: None,
                    })
                },
            )
            .await
            .is_err(),
            "non-batch operations must require HTTP 403 for AccessDenied"
        );

        assert!(
            expect_access_denied::<(), _, _>(
                &mut context,
                "actor",
                "delete-objects-with-readonly",
                "bucket",
                None,
                || async {
                    Err(ProtocolS3Error {
                        code: "AccessDenied".to_string(),
                        status: Some(500),
                        request_id: None,
                    })
                },
            )
            .await
            .is_err(),
            "HTTP 500 must never satisfy AccessDenied"
        );
    }

    #[tokio::test]
    async fn expect_s3_error_requires_both_exact_http_status_and_error_code() {
        let mut context = CaseContext::new("expect-s3-error", dimensions());
        super::expect_s3_error::<(), _, _>(
            &mut context,
            "admin",
            "delete-bucket-subresource-notification",
            "bucket",
            None,
            501,
            ProtocolAssertionClass::NotImplemented,
            &["NotImplemented"],
            || async {
                Err(ProtocolS3Error {
                    code: "NotImplemented".to_string(),
                    status: Some(501),
                    request_id: Some("req-1".to_string()),
                })
            },
        )
        .await
        .expect("matching status and code must pass");
        assert_eq!(
            context.assertions[0].actual,
            ProtocolAssertionClass::NotImplemented
        );
        assert_eq!(context.assertions[0].http_status, Some(501));

        // 500 InternalError must never satisfy a 400 InvalidRequest expectation.
        let wrong_status = super::expect_s3_error::<(), _, _>(
            &mut context,
            "admin",
            "upload-part-missing-declared-checksum",
            "bucket",
            Some("key"),
            400,
            ProtocolAssertionClass::InvalidRequest,
            &["InvalidRequest", "BadDigest"],
            || async {
                Err(ProtocolS3Error {
                    code: "InternalError".to_string(),
                    status: Some(500),
                    request_id: None,
                })
            },
        )
        .await;
        assert!(wrong_status.is_err());

        // Unexpected 204/200 success must fail.
        let unexpected_ok = super::expect_s3_error::<(), _, _>(
            &mut context,
            "admin",
            "delete-bucket-subresource-accelerate",
            "bucket",
            None,
            501,
            ProtocolAssertionClass::NotImplemented,
            &["NotImplemented"],
            || async { Ok(()) },
        )
        .await;
        assert!(unexpected_ok.is_err());
    }
}
