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

use anyhow::{Context, Result};
use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_sdk_s3::{
    Client,
    config::{
        ConfigBag, Intercept, Region, RuntimeComponents,
        interceptors::{BeforeTransmitInterceptorContextMut, FinalizerInterceptorContextRef},
        timeout::TimeoutConfig,
    },
    error::{BoxError, ProvideErrorMetadata, SdkError},
    primitives::{ByteStream, DateTime},
    types::{
        BucketLoggingStatus, BucketVersioningStatus, ChecksumAlgorithm as AwsChecksumAlgorithm,
        CompletedMultipartUpload, CompletedPart as AwsCompletedPart, Delete,
        EventBridgeConfiguration, LoggingEnabled, NotificationConfiguration, ObjectIdentifier,
        PublicAccessBlockConfiguration,
    },
};
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use http::{Method, Request};
use std::{
    fmt::Debug,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime},
};

use crate::protocol::{
    clients::sts::extract_xml_tag,
    credentials::{ActorCredential, AdminCredentials},
    ports::{
        ActorS3ClientFactory, BucketSubresource, ExclusiveBucketOwnership, MISSING_S3_ERROR_CODE,
        ProtocolAuthorizationPort, ProtocolBucketConfigPort, ProtocolBucketNotifications,
        ProtocolBucketPort, ProtocolChecksumAlgorithm, ProtocolCompatibilityRegressionPort,
        ProtocolCompletedPart, ProtocolDeleteObjectEntry, ProtocolDeleteObjectError,
        ProtocolDeleteObjectsResult, ProtocolListObjectsPage, ProtocolListObjectsResult,
        ProtocolListingPort, ProtocolMultipartPort, ProtocolObjectMetadata, ProtocolObjectPort,
        ProtocolObjectVersion, ProtocolPartReadResult, ProtocolPublicAccessBlock,
        ProtocolRequestShape, ProtocolS3CleanupPort, ProtocolS3Error, ProtocolS3Response,
        ProtocolTimestamp, ProtocolVersioningPort, ProtocolWritePrecondition,
    },
};

#[derive(Debug, Clone)]
pub struct ProtocolS3Client {
    client: Client,
    endpoint: String,
    region: String,
    credentials: Credentials,
    http: reqwest::Client,
    shape: ProtocolRequestShape,
}

#[derive(Debug, Clone)]
pub struct AwsS3ClientFactory {
    endpoint: String,
    region: String,
    admin: AdminCredentials,
}

impl AwsS3ClientFactory {
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        admin: AdminCredentials,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.into(),
            admin,
        }
    }
}

/// Adds the case's extra headers before signing, so they travel inside the SigV4 signed-header
/// set the way a first-party client (for example the RustFS Console) sends them.
#[derive(Debug)]
struct RequestShapeInterceptor {
    shape: ProtocolRequestShape,
}

impl Intercept for RequestShapeInterceptor {
    fn name(&self) -> &'static str {
        "S3ChaosRequestShape"
    }

    fn modify_before_signing(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let headers = context.request_mut().headers_mut();
        for (name, value) in &self.shape.extra_headers {
            headers.try_insert(name.clone(), value.clone())?;
        }
        Ok(())
    }
}

// An assertion owns its request observations, even when other cases run concurrently.
#[derive(Default)]
pub(crate) struct Exchange {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub request_id: Option<String>,
    pub backend: Option<String>,
}

tokio::task_local! {
    static EXCHANGE: std::cell::RefCell<Exchange>;
}

pub(crate) async fn observe<F: std::future::Future>(operation: F) -> (F::Output, Exchange) {
    EXCHANGE
        .scope(Default::default(), async {
            let result = operation.await;
            (result, EXCHANGE.with(std::cell::RefCell::take))
        })
        .await
}

#[derive(Debug)]
struct ExchangeInterceptor;

impl Intercept for ExchangeInterceptor {
    fn name(&self) -> &'static str {
        "S3ChaosExchange"
    }

    fn modify_before_signing(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let request = context.request();
        let _ = EXCHANGE.try_with(|cell| {
            let mut exchange = cell.borrow_mut();
            exchange.method = Some(request.method().to_owned());
            // The query may contain signed parameters. Only persist the resource path.
            exchange.path = reqwest::Url::parse(request.uri())
                .ok()
                .map(|url| url.path().to_owned());
        });
        Ok(())
    }

    fn read_after_execution(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let _ = EXCHANGE.try_with(|cell| {
            let mut exchange = cell.borrow_mut();
            if let Some(response) = context.response() {
                exchange.status = Some(response.status().as_u16());
                exchange.request_id = response
                    .headers()
                    .get("x-amz-request-id")
                    .map(str::to_owned);
                let mut labels = response.headers().get_all("x-s3chaos-backend");
                exchange.backend = match (labels.next(), labels.next()) {
                    (Some(label), None) => Some(label.to_owned()),
                    _ => None,
                };
            }
        });
        Ok(())
    }
}

/// One capture per SDK invocation. The finalizer sees the response of the final attempt.
#[derive(Clone, Debug, Default)]
struct SdkResponseCapture(Arc<OnceLock<SdkResponseHeaders>>);

#[derive(Debug)]
struct SdkResponseHeaders {
    status: u16,
    request_id: Option<String>,
    backend: Option<String>,
    content_range: Option<String>,
}

impl Intercept for SdkResponseCapture {
    fn name(&self) -> &'static str {
        "S3ChaosResponseCapture"
    }

    fn read_after_execution(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(response) = context.response() {
            let mut backends = response.headers().get_all("x-s3chaos-backend");
            let headers = SdkResponseHeaders {
                status: response.status().as_u16(),
                request_id: response
                    .headers()
                    .get("x-amz-request-id")
                    .map(str::to_owned),
                backend: match (backends.next(), backends.next()) {
                    (Some(value), None) => Some(value.to_owned()),
                    _ => None,
                },
                content_range: response.headers().get("content-range").map(str::to_owned),
            };
            self.0
                .set(headers)
                .map_err(|_| "duplicate S3 SDK final response")?;
        }
        Ok(())
    }
}

impl SdkResponseCapture {
    fn response<T>(&self, value: T) -> Result<ProtocolS3Response<T>, ProtocolS3Error> {
        let headers = self
            .0
            .get()
            .ok_or_else(|| local_s3_error("MissingSdkHttpResponse"))?;
        Ok(ProtocolS3Response {
            value,
            status: headers.status,
            request_id: headers.request_id.clone(),
        })
    }
}

impl ProtocolS3Client {
    pub async fn for_admin(
        endpoint: &str,
        region: &str,
        credentials: &AdminCredentials,
    ) -> Result<Self> {
        Self::for_admin_with_shape(
            endpoint,
            region,
            credentials,
            &ProtocolRequestShape::default(),
        )
        .await
    }

    pub async fn for_admin_with_shape(
        endpoint: &str,
        region: &str,
        credentials: &AdminCredentials,
        shape: &ProtocolRequestShape,
    ) -> Result<Self> {
        Self::new(
            endpoint,
            region,
            credentials.access_key(),
            credentials.secret_key(),
            credentials.session_token(),
            "s3chaos-protocol-admin-env",
            shape,
        )
        .await
    }

    pub async fn for_actor(
        endpoint: &str,
        region: &str,
        credential: &ActorCredential,
    ) -> Result<Self> {
        Self::for_actor_with_shape(
            endpoint,
            region,
            credential,
            &ProtocolRequestShape::default(),
        )
        .await
    }

    pub async fn for_actor_with_shape(
        endpoint: &str,
        region: &str,
        credential: &ActorCredential,
        shape: &ProtocolRequestShape,
    ) -> Result<Self> {
        Self::new(
            endpoint,
            region,
            credential.access_key(),
            credential.secret_key(),
            credential.session_token(),
            "s3chaos-protocol-generated-actor",
            shape,
        )
        .await
    }

    async fn new(
        endpoint: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        provider_name: &'static str,
        shape: &ProtocolRequestShape,
    ) -> Result<Self> {
        shape.validate()?;
        let credentials = Credentials::new(
            access_key,
            secret_key,
            session_token.map(str::to_string),
            None,
            provider_name,
        );
        let shared = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(region.to_string()))
            .credentials_provider(credentials.clone())
            .endpoint_url(endpoint)
            .load()
            .await;
        let mut builder = aws_sdk_s3::config::Builder::from(&shared)
            .force_path_style(true)
            .interceptor(ExchangeInterceptor)
            .timeout_config(
                TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(15))
                    .operation_attempt_timeout(Duration::from_secs(10))
                    .build(),
            );
        if !shape.extra_headers.is_empty() {
            builder = builder.interceptor(RequestShapeInterceptor {
                shape: shape.clone(),
            });
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("build raw S3 HTTP client")?;
        Ok(Self {
            client: Client::from_conf(builder.build()),
            endpoint: endpoint.trim_end_matches('/').to_string(),
            region: region.to_string(),
            credentials,
            http,
            shape: shape.clone(),
        })
    }

    pub async fn list_buckets_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        let output = self
            .client
            .list_buckets()
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(output
            .buckets()
            .iter()
            .filter_map(|bucket| bucket.name())
            .filter(|name| name.starts_with(prefix))
            .map(str::to_string)
            .collect())
    }

    pub async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .create_bucket()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn delete_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .delete_bucket()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .head_bucket()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn put_bucket_policy(
        &self,
        bucket: &str,
        policy: &str,
    ) -> Result<(), ProtocolS3Error> {
        self.client
            .put_bucket_policy()
            .bucket(bucket)
            .policy(policy)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn get_bucket_policy(&self, bucket: &str) -> Result<String, ProtocolS3Error> {
        self.client
            .get_bucket_policy()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .policy()
            .map(str::to_string)
            .ok_or_else(|| ProtocolS3Error {
                code: "MissingBucketPolicyBody".to_string(),
                status: Some(200),
                request_id: None,
            })
    }

    pub async fn delete_bucket_policy(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .delete_bucket_policy()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, ProtocolS3Error> {
        Ok(self.list_objects_v2_summary(bucket).await?.keys)
    }

    pub async fn list_objects_v2_summary(
        &self,
        bucket: &str,
    ) -> Result<ProtocolListObjectsResult, ProtocolS3Error> {
        let mut continuation = None;
        let mut tokens = std::collections::BTreeSet::new();
        let mut keys = Vec::new();
        let mut key_count = 0usize;
        loop {
            let output = self
                .client
                .list_objects_v2()
                .bucket(bucket)
                .set_continuation_token(continuation)
                .send()
                .await
                .map_err(|error| protocol_s3_error(&error))?;
            keys.extend(
                output
                    .contents()
                    .iter()
                    .filter_map(|object| object.key().map(str::to_string)),
            );
            let page_key_count = output.key_count().ok_or_else(|| ProtocolS3Error {
                code: "MissingListObjectsV2KeyCount".to_string(),
                status: Some(200),
                request_id: None,
            })?;
            let page_key_count = usize::try_from(page_key_count).map_err(|_| ProtocolS3Error {
                code: "InvalidListObjectsV2KeyCount".to_string(),
                status: Some(200),
                request_id: None,
            })?;
            key_count = key_count
                .checked_add(page_key_count)
                .ok_or_else(|| ProtocolS3Error {
                    code: "InvalidListObjectsV2KeyCount".to_string(),
                    status: Some(200),
                    request_id: None,
                })?;
            let invalid_page = || ProtocolS3Error {
                code: "InvalidListObjectsV2Pagination".into(),
                status: Some(200),
                request_id: None,
            };
            if page_key_count != output.contents().len()
                || output.contents().iter().any(|o| o.key().is_none())
            {
                return Err(invalid_page());
            }
            match (output.is_truncated(), output.next_continuation_token()) {
                (Some(false), None) => break,
                (Some(true), Some(token))
                    if !token.is_empty() && tokens.insert(token.to_owned()) =>
                {
                    continuation = Some(token.to_owned());
                }
                _ => return Err(invalid_page()),
            }
        }
        Ok(ProtocolListObjectsResult { keys, key_count })
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
    ) -> Result<(), ProtocolS3Error> {
        self.client
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from(body.to_vec()))
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        let mut request = self
            .client
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from(body.to_vec()));
        request = match precondition {
            ProtocolWritePrecondition::IfNoneMatchAny => request.if_none_match("*"),
            ProtocolWritePrecondition::IfMatch(etag) => request.if_match(etag),
        };
        request
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .e_tag()
            .map(str::to_string)
            .filter(|etag| !etag.trim().is_empty())
            .ok_or_else(|| local_s3_error("MissingConditionalPutEtag"))
    }

    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, ProtocolS3Error> {
        self.read_object(bucket, key, None).await
    }

    async fn read_object(
        &self,
        bucket: &str,
        key: &str,
        capture: Option<SdkResponseCapture>,
    ) -> Result<Vec<u8>, ProtocolS3Error> {
        let request = self.client.get_object().bucket(bucket).key(key);
        let output = match capture {
            Some(capture) => request.customize().interceptor(capture).send().await,
            None => request.send().await,
        }
        .map_err(|error| protocol_s3_error(&error))?;
        output
            .body
            .collect()
            .await
            .map(|body| body.into_bytes().to_vec())
            .map_err(|_| ProtocolS3Error {
                code: "ResponseBodyError".to_string(),
                status: Some(200),
                request_id: None,
            })
    }

    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .delete_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn copy_object(
        &self,
        bucket: &str,
        source_key: &str,
        destination_key: &str,
    ) -> Result<(), ProtocolS3Error> {
        self.client
            .copy_object()
            .bucket(bucket)
            .key(destination_key)
            .copy_source(format!("{bucket}/{source_key}"))
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<Vec<String>, ProtocolS3Error> {
        let objects = keys
            .iter()
            .map(|key| {
                ObjectIdentifier::builder()
                    .key(key)
                    .build()
                    .map_err(|_| local_s3_error("BuildObjectIdentifier"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let delete = Delete::builder()
            .set_objects(Some(objects))
            .build()
            .map_err(|_| local_s3_error("BuildDeleteObjectsRequest"))?;
        let output = self
            .client
            .delete_objects()
            .bucket(bucket)
            .delete(delete)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        if let Some(error) = output.errors().first() {
            return Err(ProtocolS3Error {
                code: error
                    .code()
                    .unwrap_or("DeleteObjectsEntryFailed")
                    .to_string(),
                status: Some(200),
                request_id: None,
            });
        }
        Ok(output
            .deleted()
            .iter()
            .filter_map(|deleted| deleted.key().map(str::to_string))
            .collect())
    }

    pub async fn head_object_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<ProtocolObjectMetadata, ProtocolS3Error> {
        let output = self
            .client
            .head_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let etag = output
            .e_tag()
            .map(str::to_string)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| local_s3_error("MissingHeadObjectEtag"))?;
        let last_modified = output
            .last_modified()
            .map(|dt| ProtocolTimestamp::from_secs_and_nanos(dt.secs(), dt.subsec_nanos()))
            .ok_or_else(|| local_s3_error("MissingHeadObjectLastModified"))?;
        let size = output
            .content_length()
            .ok_or_else(|| local_s3_error("MissingHeadObjectContentLength"))?;
        Ok(ProtocolObjectMetadata {
            etag,
            last_modified,
            size,
        })
    }

    pub async fn delete_objects_conditional(
        &self,
        bucket: &str,
        entries: &[ProtocolDeleteObjectEntry],
    ) -> Result<ProtocolDeleteObjectsResult, ProtocolS3Error> {
        let objects =
            entries
                .iter()
                .map(|entry| {
                    ObjectIdentifier::builder()
                        .key(&entry.key)
                        .set_e_tag(entry.etag.clone())
                        .set_last_modified_time(entry.last_modified.map(|ts| {
                            DateTime::from_secs_and_nanos(ts.epoch_secs, ts.subsec_nanos)
                        }))
                        .set_size(entry.size)
                        .build()
                        .map_err(|_| local_s3_error("BuildConditionalDeleteObjectIdentifier"))
                })
                .collect::<Result<Vec<_>, _>>()?;
        let delete = Delete::builder()
            .set_objects(Some(objects))
            .build()
            .map_err(|_| local_s3_error("BuildConditionalDeleteObjectsRequest"))?;
        let output = self
            .client
            .delete_objects()
            .bucket(bucket)
            .delete(delete)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let deleted = output
            .deleted()
            .iter()
            .filter_map(|item| item.key().map(str::to_string))
            .collect();
        let errors = output
            .errors()
            .iter()
            .map(|error| ProtocolDeleteObjectError {
                key: error.key().unwrap_or_default().to_string(),
                code: error
                    .code()
                    .map(str::trim)
                    .filter(|code| !code.is_empty())
                    .unwrap_or(MISSING_S3_ERROR_CODE)
                    .to_string(),
            })
            .collect();
        Ok(ProtocolDeleteObjectsResult { deleted, errors })
    }

    pub async fn head_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let output = self
            .client
            .head_object()
            .bucket(bucket)
            .key(key)
            .part_number(part_number)
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let headers = capture
            .0
            .get()
            .ok_or_else(|| local_s3_error("MissingSdkHttpResponse"))?;
        let status = headers.status;
        let content_range = headers.content_range.clone();
        let content_length = output
            .content_length()
            .ok_or_else(|| local_s3_error("MissingHeadObjectPartContentLength"))?;
        Ok(ProtocolPartReadResult {
            status,
            content_length,
            content_range,
            parts_count: output.parts_count(),
            body: Vec::new(),
        })
    }

    pub async fn get_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let output = self
            .client
            .get_object()
            .bucket(bucket)
            .key(key)
            .part_number(part_number)
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let headers = capture
            .0
            .get()
            .ok_or_else(|| local_s3_error("MissingSdkHttpResponse"))?;
        let status = headers.status;
        let content_range = headers
            .content_range
            .clone()
            .or_else(|| output.content_range().map(str::to_string));
        let content_length = output
            .content_length()
            .ok_or_else(|| local_s3_error("MissingGetObjectPartContentLength"))?;
        let parts_count = output.parts_count();
        let body = output
            .body
            .collect()
            .await
            .map(|collected| collected.into_bytes().to_vec())
            .map_err(|_| ProtocolS3Error {
                code: "ResponseBodyError".to_string(),
                status: Some(status),
                request_id: None,
            })?;
        Ok(ProtocolPartReadResult {
            status,
            content_length,
            content_range,
            parts_count,
            body,
        })
    }

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<String, ProtocolS3Error> {
        self.client
            .create_multipart_upload()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .upload_id()
            .map(str::to_string)
            .ok_or_else(|| local_s3_error("MissingMultipartUploadId"))
    }

    pub async fn create_multipart_upload_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        algorithm: ProtocolChecksumAlgorithm,
    ) -> Result<String, ProtocolS3Error> {
        let aws_algorithm = match algorithm {
            ProtocolChecksumAlgorithm::Crc32 => AwsChecksumAlgorithm::Crc32,
            ProtocolChecksumAlgorithm::Sha256 => AwsChecksumAlgorithm::Sha256,
        };
        self.client
            .create_multipart_upload()
            .bucket(bucket)
            .key(key)
            .checksum_algorithm(aws_algorithm)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .upload_id()
            .map(str::to_string)
            .ok_or_else(|| local_s3_error("MissingMultipartUploadId"))
    }

    pub async fn upload_part_with_explicit_checksum(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
        checksum: Option<(ProtocolChecksumAlgorithm, &str)>,
    ) -> Result<String, ProtocolS3Error> {
        if bucket.contains(['/', '?', '#']) || key.contains(['?', '#']) || part_number <= 0 {
            return Err(local_s3_error("InvalidMultipartUploadCoordinates"));
        }
        let query = serde_urlencoded::to_string([
            ("partNumber", part_number.to_string()),
            ("uploadId", upload_id.to_string()),
        ])
        .map_err(|_| local_s3_error("EncodeMultipartQuery"))?;
        let url = format!("{}/{bucket}/{key}?{query}", self.endpoint);
        let extra_headers = checksum
            .map(|(algorithm, digest)| vec![(algorithm.header_name(), digest)])
            .unwrap_or_default();
        let response = self
            .send_raw_signed_s3_request(Method::PUT, &url, &extra_headers, body.to_vec())
            .await?;
        if response.status != 200 {
            return Err(ProtocolS3Error {
                code: "UnexpectedUploadPartStatus".into(),
                status: Some(response.status),
                request_id: response.request_id,
            });
        }
        response
            .etag
            .filter(|etag| !etag.trim().is_empty())
            .ok_or_else(|| local_s3_error("MissingMultipartPartEtag"))
    }

    pub async fn complete_multipart_upload_conditional(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        let parts = parts
            .iter()
            .map(|part| {
                AwsCompletedPart::builder()
                    .part_number(part.part_number)
                    .e_tag(&part.etag)
                    .build()
            })
            .collect::<Vec<_>>();
        let upload = CompletedMultipartUpload::builder()
            .set_parts(Some(parts))
            .build();
        let mut request = self
            .client
            .complete_multipart_upload()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(upload);
        request = match precondition {
            ProtocolWritePrecondition::IfNoneMatchAny => request.if_none_match("*"),
            ProtocolWritePrecondition::IfMatch(etag) => request.if_match(etag),
        };
        request
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .e_tag()
            .map(str::to_string)
            .filter(|etag| !etag.trim().is_empty())
            .ok_or_else(|| local_s3_error("MissingConditionalCompleteMultipartEtag"))
    }

    pub async fn delete_bucket_subresource(
        &self,
        bucket: &str,
        subresource: BucketSubresource,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        if bucket.contains(['/', '?', '#']) {
            return Err(local_s3_error("InvalidBucketName"));
        }
        let url = format!("{}/{bucket}?{}", self.endpoint, subresource.query_key());
        let response = self
            .send_raw_signed_s3_request(Method::DELETE, &url, &[], Vec::new())
            .await?;
        if response.status != 204 {
            return Err(ProtocolS3Error {
                code: "UnexpectedDeleteBucketSubresourceStatus".to_string(),
                status: Some(response.status),
                request_id: response.request_id,
            });
        }
        Ok(ProtocolS3Response {
            value: (),
            status: response.status,
            request_id: response.request_id,
        })
    }

    async fn send_raw_signed_s3_request(
        &self,
        method: Method,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<RawS3Response, ProtocolS3Error> {
        let mut builder = Request::builder().method(method.clone()).uri(url);
        for (name, value) in &self.shape.extra_headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let mut request = builder
            .body(body)
            .map_err(|_| local_s3_error("BuildRawS3Request"))?;
        self.sign_raw_s3_request(&mut request)?;
        let (parts, body) = request.into_parts();
        let _ = EXCHANGE.try_with(|cell| {
            let mut exchange = cell.borrow_mut();
            exchange.method = Some(parts.method.to_string());
            exchange.path = Some(parts.uri.path().to_owned());
        });
        let response = self
            .http
            .request(parts.method, url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|error| {
                let code = if error.is_timeout() {
                    "Timeout"
                } else {
                    "DispatchFailure"
                };
                local_s3_error(code)
            })?;
        let status = response.status();
        let request_id = response
            .headers()
            .get("x-amz-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let _ = EXCHANGE.try_with(|cell| {
            let mut exchange = cell.borrow_mut();
            exchange.status = Some(status.as_u16());
            exchange.request_id.clone_from(&request_id);
        });
        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let response_body = response
            .bytes()
            .await
            .map_err(|_| local_s3_error("ResponseBodyError"))?;
        if !status.is_success() {
            let code = extract_xml_tag(&response_body, "Code")
                .map(|raw| raw.trim().to_string())
                .filter(|raw| !raw.is_empty())
                .unwrap_or_else(|| MISSING_S3_ERROR_CODE.to_string());
            return Err(ProtocolS3Error {
                code,
                status: Some(status.as_u16()),
                request_id,
            });
        }
        Ok(RawS3Response {
            etag,
            status: status.as_u16(),
            request_id,
        })
    }

    fn sign_raw_s3_request(&self, request: &mut Request<Vec<u8>>) -> Result<(), ProtocolS3Error> {
        let identity = self.credentials.clone().into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|_| local_s3_error("BuildRawS3SigningParameters"))?
            .into();
        let headers = request
            .headers()
            .iter()
            .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str(), value)));
        let signable = SignableRequest::new(
            request.method().as_str(),
            request.uri().to_string(),
            headers,
            SignableBody::Bytes(request.body()),
        )
        .map_err(|_| local_s3_error("BuildSignableRawS3Request"))?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|_| local_s3_error("SignRawS3Request"))?
            .into_parts();
        instructions.apply_to_request_http1x(request);
        Ok(())
    }

    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> Result<String, ProtocolS3Error> {
        self.client
            .upload_part()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .part_number(part_number)
            .body(ByteStream::from(body.to_vec()))
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?
            .e_tag()
            .map(str::to_string)
            .ok_or_else(|| local_s3_error("MissingMultipartPartEtag"))
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
    ) -> Result<(), ProtocolS3Error> {
        let parts = parts
            .iter()
            .map(|part| {
                AwsCompletedPart::builder()
                    .part_number(part.part_number)
                    .e_tag(&part.etag)
                    .build()
            })
            .collect::<Vec<_>>();
        let upload = CompletedMultipartUpload::builder()
            .set_parts(Some(parts))
            .build();
        self.client
            .complete_multipart_upload()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(upload)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error> {
        self.client
            .abort_multipart_upload()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn list_multipart_uploads(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<String>, ProtocolS3Error> {
        let mut key_marker = None;
        let mut upload_id_marker = None;
        let mut upload_ids = Vec::new();
        loop {
            let output = self
                .client
                .list_multipart_uploads()
                .bucket(bucket)
                .prefix(key)
                .set_key_marker(key_marker)
                .set_upload_id_marker(upload_id_marker)
                .send()
                .await
                .map_err(|error| protocol_s3_error(&error))?;
            upload_ids.extend(output.uploads().iter().filter_map(|upload| {
                (upload.key() == Some(key))
                    .then(|| upload.upload_id().map(str::to_string))
                    .flatten()
            }));
            if !output.is_truncated().unwrap_or(false) {
                break;
            }
            key_marker = output.next_key_marker().map(str::to_string);
            upload_id_marker = output.next_upload_id_marker().map(str::to_string);
            if key_marker.is_none() && upload_id_marker.is_none() {
                return Err(local_s3_error("InvalidMultipartUploadListing"));
            }
        }
        Ok(upload_ids)
    }

    pub async fn put_bucket_versioning(
        &self,
        bucket: &str,
        enabled: bool,
    ) -> Result<(), ProtocolS3Error> {
        self.client
            .put_bucket_versioning()
            .bucket(bucket)
            .versioning_configuration(
                aws_sdk_s3::types::VersioningConfiguration::builder()
                    .status(if enabled {
                        BucketVersioningStatus::Enabled
                    } else {
                        BucketVersioningStatus::Suspended
                    })
                    .build(),
            )
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, ProtocolS3Error> {
        let output = self
            .client
            .get_object()
            .bucket(bucket)
            .key(key)
            .version_id(version_id)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        output
            .body
            .collect()
            .await
            .map(|body| body.into_bytes().to_vec())
            .map_err(|_| local_s3_error("ResponseBodyError"))
    }

    pub async fn put_public_access_block(
        &self,
        bucket: &str,
        configuration: ProtocolPublicAccessBlock,
    ) -> Result<(), ProtocolS3Error> {
        let configuration = PublicAccessBlockConfiguration::builder()
            .block_public_acls(configuration.block_public_acls)
            .ignore_public_acls(configuration.ignore_public_acls)
            .block_public_policy(configuration.block_public_policy)
            .restrict_public_buckets(configuration.restrict_public_buckets)
            .build();
        self.client
            .put_public_access_block()
            .bucket(bucket)
            .public_access_block_configuration(configuration)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<ProtocolPublicAccessBlock, ProtocolS3Error> {
        let output = self
            .client
            .get_public_access_block()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let configuration = output
            .public_access_block_configuration()
            .ok_or_else(|| local_s3_error("MissingPublicAccessBlockConfiguration"))?;
        Ok(ProtocolPublicAccessBlock {
            block_public_acls: configuration.block_public_acls().unwrap_or(false),
            ignore_public_acls: configuration.ignore_public_acls().unwrap_or(false),
            block_public_policy: configuration.block_public_policy().unwrap_or(false),
            restrict_public_buckets: configuration.restrict_public_buckets().unwrap_or(false),
        })
    }

    pub async fn delete_public_access_block(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.client
            .delete_public_access_block()
            .bucket(bucket)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }

    pub async fn list_object_versions(
        &self,
        bucket: &str,
    ) -> std::result::Result<Vec<ProtocolObjectVersion>, ProtocolS3Error> {
        let mut key_marker = None;
        let mut version_id_marker = None;
        let mut entries = Vec::new();
        loop {
            let output = self
                .client
                .list_object_versions()
                .bucket(bucket)
                .set_key_marker(key_marker)
                .set_version_id_marker(version_id_marker)
                .send()
                .await
                .map_err(|error| protocol_s3_error(&error))?;
            for version in output.versions() {
                let Some(key) = version.key() else {
                    return Err(invalid_version_listing());
                };
                let Some(version_id) = version.version_id() else {
                    return Err(invalid_version_listing());
                };
                entries.push(ProtocolObjectVersion {
                    key: key.to_string(),
                    version_id: version_id.to_string(),
                    delete_marker: false,
                });
            }
            for marker in output.delete_markers() {
                let Some(key) = marker.key() else {
                    return Err(invalid_version_listing());
                };
                let Some(version_id) = marker.version_id() else {
                    return Err(invalid_version_listing());
                };
                entries.push(ProtocolObjectVersion {
                    key: key.to_string(),
                    version_id: version_id.to_string(),
                    delete_marker: true,
                });
            }
            if !output.is_truncated().unwrap_or(false) {
                break;
            }
            key_marker = output.next_key_marker().map(str::to_string);
            version_id_marker = output.next_version_id_marker().map(str::to_string);
            if key_marker.is_none() && version_id_marker.is_none() {
                return Err(invalid_version_listing());
            }
        }
        Ok(entries)
    }

    pub async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        self.client
            .delete_object()
            .bucket(bucket)
            .key(key)
            .version_id(version_id)
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl ProtocolBucketPort for ProtocolS3Client {
    async fn list_buckets_with_prefix(
        &self,
        prefix: &str,
    ) -> std::result::Result<Vec<String>, ProtocolS3Error> {
        ProtocolS3Client::list_buckets_with_prefix(self, prefix).await
    }

    async fn create_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::create_bucket(self, bucket).await
    }

    async fn delete_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_bucket(self, bucket).await
    }

    async fn head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::head_bucket(self, bucket).await
    }
}

#[async_trait::async_trait]
impl ProtocolAuthorizationPort for ProtocolS3Client {
    async fn put_bucket_policy(&self, bucket: &str, policy: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::put_bucket_policy(self, bucket, policy).await
    }

    async fn get_bucket_policy(&self, bucket: &str) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::get_bucket_policy(self, bucket).await
    }

    async fn delete_bucket_policy(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_bucket_policy(self, bucket).await
    }
}

#[async_trait::async_trait]
impl ProtocolListingPort for ProtocolS3Client {
    async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, ProtocolS3Error> {
        ProtocolS3Client::list_objects(self, bucket).await
    }

    async fn list_objects_v2_summary(
        &self,
        bucket: &str,
    ) -> Result<ProtocolListObjectsResult, ProtocolS3Error> {
        ProtocolS3Client::list_objects_v2_summary(self, bucket).await
    }
}

#[async_trait::async_trait]
impl ProtocolObjectPort for ProtocolS3Client {
    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::put_object(self, bucket, key, body).await
    }

    async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, ProtocolS3Error> {
        ProtocolS3Client::get_object(self, bucket, key).await
    }
    async fn get_object_with_backend(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(Vec<u8>, Option<String>), ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let body = self.read_object(bucket, key, Some(capture.clone())).await?;
        Ok((
            body,
            capture.0.get().and_then(|headers| headers.backend.clone()),
        ))
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_object(self, bucket, key).await
    }

    async fn copy_object(
        &self,
        bucket: &str,
        source_key: &str,
        destination_key: &str,
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::copy_object(self, bucket, source_key, destination_key).await
    }

    async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<Vec<String>, ProtocolS3Error> {
        ProtocolS3Client::delete_objects(self, bucket, keys).await
    }
}

#[async_trait::async_trait]
impl ProtocolMultipartPort for ProtocolS3Client {
    async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::create_multipart_upload(self, bucket, key).await
    }

    async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        body: &[u8],
    ) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::upload_part(self, bucket, key, upload_id, part_number, body).await
    }

    async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::complete_multipart_upload(self, bucket, key, upload_id, parts).await
    }

    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::abort_multipart_upload(self, bucket, key, upload_id).await
    }

    async fn list_multipart_uploads(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<String>, ProtocolS3Error> {
        ProtocolS3Client::list_multipart_uploads(self, bucket, key).await
    }
}

#[async_trait::async_trait]
impl ProtocolVersioningPort for ProtocolS3Client {
    async fn put_bucket_versioning(
        &self,
        bucket: &str,
        enabled: bool,
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::put_bucket_versioning(self, bucket, enabled).await
    }

    async fn get_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, ProtocolS3Error> {
        ProtocolS3Client::get_object_version(self, bucket, key, version_id).await
    }

    async fn list_object_versions(
        &self,
        bucket: &str,
    ) -> std::result::Result<Vec<ProtocolObjectVersion>, ProtocolS3Error> {
        ProtocolS3Client::list_object_versions(self, bucket).await
    }

    async fn delete_object_version(
        &self,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> std::result::Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_object_version(self, bucket, key, version_id).await
    }
}

#[async_trait::async_trait]
impl ProtocolBucketConfigPort for ProtocolS3Client {
    async fn put_public_access_block(
        &self,
        bucket: &str,
        configuration: ProtocolPublicAccessBlock,
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::put_public_access_block(self, bucket, configuration).await
    }

    async fn get_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<ProtocolPublicAccessBlock, ProtocolS3Error> {
        ProtocolS3Client::get_public_access_block(self, bucket).await
    }

    async fn delete_public_access_block(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_public_access_block(self, bucket).await
    }
}

#[async_trait::async_trait]
impl ProtocolCompatibilityRegressionPort for ProtocolS3Client {
    async fn list_objects_v2_page(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: &str,
        max_keys: i32,
        continuation_token: Option<&str>,
    ) -> Result<ProtocolS3Response<ProtocolListObjectsPage>, ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let output = self
            .client
            .list_objects_v2()
            .bucket(bucket)
            .prefix(prefix)
            .delimiter(delimiter)
            .max_keys(max_keys)
            .set_continuation_token(continuation_token.map(str::to_owned))
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        let keys = output
            .contents()
            .iter()
            .map(|object| object.key().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| local_s3_error("MissingListObjectsV2Key"))?;
        let common_prefixes = output
            .common_prefixes()
            .iter()
            .map(|entry| entry.prefix().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| local_s3_error("MissingListObjectsV2CommonPrefix"))?;
        capture.response(ProtocolListObjectsPage {
            keys,
            common_prefixes,
            key_count: output.key_count(),
            is_truncated: output.is_truncated(),
            next_continuation_token: output.next_continuation_token,
        })
    }

    async fn enable_bucket_logging(
        &self,
        bucket: &str,
        target: &str,
        prefix: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        let logging = LoggingEnabled::builder()
            .target_bucket(target)
            .target_prefix(prefix)
            .build()
            .map_err(|_| local_s3_error("BuildBucketLogging"))?;
        let capture = SdkResponseCapture::default();
        self.client
            .put_bucket_logging()
            .bucket(bucket)
            .bucket_logging_status(
                BucketLoggingStatus::builder()
                    .logging_enabled(logging)
                    .build(),
            )
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        capture.response(())
    }

    async fn get_bucket_logging(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<Option<(String, String)>>, ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let output = self
            .client
            .get_bucket_logging()
            .bucket(bucket)
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        capture.response(output.logging_enabled().map(|settings| {
            (
                settings.target_bucket().to_string(),
                settings.target_prefix().to_string(),
            )
        }))
    }

    async fn enable_bucket_event_bridge(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        let settings = NotificationConfiguration::builder()
            .event_bridge_configuration(EventBridgeConfiguration::builder().build())
            .build();
        let capture = SdkResponseCapture::default();
        self.client
            .put_bucket_notification_configuration()
            .bucket(bucket)
            .notification_configuration(settings)
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        capture.response(())
    }

    async fn get_bucket_notifications(
        &self,
        bucket: &str,
    ) -> Result<ProtocolS3Response<ProtocolBucketNotifications>, ProtocolS3Error> {
        let capture = SdkResponseCapture::default();
        let output = self
            .client
            .get_bucket_notification_configuration()
            .bucket(bucket)
            .customize()
            .interceptor(capture.clone())
            .send()
            .await
            .map_err(|error| protocol_s3_error(&error))?;
        capture.response(ProtocolBucketNotifications {
            event_bridge: output.event_bridge_configuration().is_some(),
            other_destinations: output.queue_configurations().len()
                + output.topic_configurations().len()
                + output.lambda_function_configurations().len(),
        })
    }

    async fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        body: &[u8],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::put_object_conditional(self, bucket, key, body, precondition).await
    }

    async fn complete_multipart_upload_conditional(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[ProtocolCompletedPart],
        precondition: &ProtocolWritePrecondition,
    ) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::complete_multipart_upload_conditional(
            self,
            bucket,
            key,
            upload_id,
            parts,
            precondition,
        )
        .await
    }

    async fn create_multipart_upload_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        algorithm: ProtocolChecksumAlgorithm,
    ) -> Result<String, ProtocolS3Error> {
        ProtocolS3Client::create_multipart_upload_with_checksum(self, bucket, key, algorithm).await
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
        ProtocolS3Client::upload_part_with_explicit_checksum(
            self,
            bucket,
            key,
            upload_id,
            part_number,
            body,
            checksum,
        )
        .await
    }

    async fn delete_bucket_subresource(
        &self,
        bucket: &str,
        subresource: BucketSubresource,
    ) -> Result<ProtocolS3Response<()>, ProtocolS3Error> {
        ProtocolS3Client::delete_bucket_subresource(self, bucket, subresource).await
    }

    async fn head_object_metadata(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<ProtocolObjectMetadata, ProtocolS3Error> {
        ProtocolS3Client::head_object_metadata(self, bucket, key).await
    }

    async fn delete_objects_conditional(
        &self,
        bucket: &str,
        entries: &[ProtocolDeleteObjectEntry],
    ) -> Result<ProtocolDeleteObjectsResult, ProtocolS3Error> {
        ProtocolS3Client::delete_objects_conditional(self, bucket, entries).await
    }

    async fn head_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        ProtocolS3Client::head_object_part(self, bucket, key, part_number).await
    }

    async fn get_object_part(
        &self,
        bucket: &str,
        key: &str,
        part_number: i32,
    ) -> Result<ProtocolPartReadResult, ProtocolS3Error> {
        ProtocolS3Client::get_object_part(self, bucket, key, part_number).await
    }
}

#[async_trait::async_trait]
impl ProtocolS3CleanupPort for ProtocolS3Client {
    async fn cleanup_head_bucket(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        self.head_bucket(bucket).await
    }

    async fn cleanup_bucket_names(&self, prefix: &str) -> Result<Vec<String>, ProtocolS3Error> {
        ProtocolS3Client::list_buckets_with_prefix(self, prefix).await
    }

    async fn cleanup_exclusive_bucket(
        &self,
        ownership: ExclusiveBucketOwnership<'_>,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error> {
        let bucket = ownership.bucket();
        if include_versions {
            for version in ProtocolS3Client::list_object_versions(self, bucket).await? {
                ProtocolS3Client::delete_object_version(
                    self,
                    bucket,
                    &version.key,
                    &version.version_id,
                )
                .await?;
            }
        }
        for key in ProtocolS3Client::list_objects(self, bucket).await? {
            ProtocolS3Client::delete_object(self, bucket, &key).await?;
        }
        ProtocolBucketPort::delete_bucket(self, bucket).await
    }

    async fn cleanup_object_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<(), ProtocolS3Error> {
        if include_versions {
            for version in ProtocolS3Client::list_object_versions(self, bucket)
                .await?
                .into_iter()
                .filter(|version| version.key.starts_with(prefix))
            {
                ProtocolS3Client::delete_object_version(
                    self,
                    bucket,
                    &version.key,
                    &version.version_id,
                )
                .await?;
            }
        }
        for key in ProtocolS3Client::list_objects(self, bucket)
            .await?
            .into_iter()
            .filter(|key| key.starts_with(prefix))
        {
            ProtocolS3Client::delete_object(self, bucket, &key).await?;
        }
        Ok(())
    }

    async fn cleanup_object_prefix_exists(
        &self,
        bucket: &str,
        prefix: &str,
        include_versions: bool,
    ) -> Result<bool, ProtocolS3Error> {
        if ProtocolS3Client::list_objects(self, bucket)
            .await?
            .iter()
            .any(|key| key.starts_with(prefix))
        {
            return Ok(true);
        }
        if !include_versions {
            return Ok(false);
        }
        Ok(ProtocolS3Client::list_object_versions(self, bucket)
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
        ProtocolMultipartPort::abort_multipart_upload(self, bucket, key, upload_id).await
    }

    async fn cleanup_multipart_upload_exists(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<bool, ProtocolS3Error> {
        Ok(
            ProtocolMultipartPort::list_multipart_uploads(self, bucket, key)
                .await?
                .iter()
                .any(|candidate| candidate == upload_id),
        )
    }

    async fn cleanup_delete_bucket_policy(&self, bucket: &str) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_bucket_policy(self, bucket).await
    }

    async fn cleanup_bucket_policy_exists(&self, bucket: &str) -> Result<bool, ProtocolS3Error> {
        match ProtocolS3Client::get_bucket_policy(self, bucket).await {
            Ok(_) => Ok(true),
            Err(error) if matches!(error.code.as_str(), "NoSuchBucketPolicy" | "NoSuchBucket") => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    async fn cleanup_delete_public_access_block(
        &self,
        bucket: &str,
    ) -> Result<(), ProtocolS3Error> {
        ProtocolS3Client::delete_public_access_block(self, bucket).await
    }

    async fn cleanup_public_access_block_exists(
        &self,
        bucket: &str,
    ) -> Result<bool, ProtocolS3Error> {
        match ProtocolS3Client::get_public_access_block(self, bucket).await {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    error.code.as_str(),
                    "NoSuchPublicAccessBlockConfiguration" | "NoSuchBucket"
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}

#[async_trait::async_trait]
impl ActorS3ClientFactory for AwsS3ClientFactory {
    type Client = ProtocolS3Client;

    async fn for_actor(&self, credential: &ActorCredential) -> Result<Self::Client> {
        ProtocolS3Client::for_actor(&self.endpoint, &self.region, credential).await
    }

    async fn for_actor_with_shape(
        &self,
        credential: &ActorCredential,
        shape: &ProtocolRequestShape,
    ) -> Result<Self::Client> {
        ProtocolS3Client::for_actor_with_shape(&self.endpoint, &self.region, credential, shape)
            .await
    }

    async fn for_admin_with_shape(&self, shape: &ProtocolRequestShape) -> Result<Self::Client> {
        ProtocolS3Client::for_admin_with_shape(&self.endpoint, &self.region, &self.admin, shape)
            .await
    }
}

fn protocol_s3_error<E>(error: &SdkError<E>) -> ProtocolS3Error
where
    E: ProvideErrorMetadata + Debug,
{
    let code = error
        .as_service_error()
        .and_then(ProvideErrorMetadata::code)
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .unwrap_or(match error {
            SdkError::TimeoutError(_) => "Timeout",
            SdkError::DispatchFailure(_) => "DispatchFailure",
            SdkError::ResponseError(_) => "ResponseError",
            SdkError::ConstructionFailure(_) => "ConstructionFailure",
            SdkError::ServiceError(_) => MISSING_S3_ERROR_CODE,
            _ => "S3RequestFailed",
        })
        .to_string();
    let (status, request_id) = match error {
        SdkError::ServiceError(context) => (
            Some(context.raw().status().as_u16()),
            context
                .raw()
                .headers()
                .get("x-amz-request-id")
                .map(str::to_string),
        ),
        SdkError::ResponseError(context) => (
            Some(context.raw().status().as_u16()),
            context
                .raw()
                .headers()
                .get("x-amz-request-id")
                .map(str::to_string),
        ),
        _ => (None, None),
    };
    ProtocolS3Error {
        code,
        status,
        request_id,
    }
}

fn invalid_version_listing() -> ProtocolS3Error {
    ProtocolS3Error {
        code: "InvalidVersionListing".to_string(),
        status: Some(200),
        request_id: None,
    }
}

struct RawS3Response {
    etag: Option<String>,
    status: u16,
    request_id: Option<String>,
}

fn local_s3_error(code: &str) -> ProtocolS3Error {
    ProtocolS3Error {
        code: code.to_string(),
        status: None,
        request_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ProtocolS3Client, ProtocolS3Error};
    use crate::protocol::{
        credentials::ActorCredential,
        ports::{
            BucketSubresource, ProtocolChecksumAlgorithm, ProtocolRequestShape,
            ProtocolS3CleanupPort, ProtocolWritePrecondition,
        },
    };
    use sha2::Digest;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// Accepts one HTTP/1.1 request, returns its head, and answers with `response`.
    async fn capture_one_request_head_and_body(
        listener: TcpListener,
        response: Vec<u8>,
    ) -> (String, String) {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let read = socket.read(&mut chunk).await.expect("read request");
            assert!(read > 0, "client closed before sending a request head");
            raw.extend_from_slice(&chunk[..read]);
            if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8(raw[..head_end].to_vec()).expect("ascii request head");
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().expect("content-length"))
            })
            .unwrap_or(0);
        let body_start = head_end + 4;
        while raw.len() < body_start + content_length {
            let read = socket.read(&mut chunk).await.expect("read request body");
            assert!(read > 0, "client closed before finishing request body");
            raw.extend_from_slice(&chunk[..read]);
        }
        socket.write_all(&response).await.expect("write response");
        socket.shutdown().await.expect("shutdown");
        let body = String::from_utf8(raw[body_start..body_start + content_length].to_vec())
            .expect("utf8 request body");
        (head, body)
    }

    async fn capture_one_request_with_response(listener: TcpListener, response: Vec<u8>) -> String {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = socket.read(&mut chunk).await.expect("read request");
            assert!(read > 0, "client closed before sending a request head");
            raw.extend_from_slice(&chunk[..read]);
            if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        socket.write_all(&response).await.expect("write response");
        socket.shutdown().await.expect("shutdown");
        let head_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("header terminator");
        String::from_utf8(raw[..head_end].to_vec()).expect("ascii request head")
    }

    /// Accepts one HTTP/1.1 request, returns its head, and answers 204 so the SDK treats the
    /// exchange as a completed DeleteObject.
    async fn capture_one_request(listener: TcpListener) -> String {
        capture_one_request_with_response(
            listener,
            b"HTTP/1.1 204 No Content\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".to_vec(),
        )
        .await
    }

    #[tokio::test]
    async fn list_rejects_broken_pagination_and_records_the_wire_exchange() {
        for (flag, valid) in [
            ("<IsTruncated>false</IsTruncated>", true),
            ("<IsTruncated>true</IsTruncated>", false),
            ("", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let body = format!(
                "<ListBucketResult><KeyCount>1</KeyCount>{flag}<Contents><Key>key</Key></Contents></ListBucketResult>"
            );
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-S3Chaos-Backend: n1\r\nx-amz-request-id: rid\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let capture = tokio::spawn(capture_one_request_with_response(
                listener,
                reply.into_bytes(),
            ));
            let credential = ActorCredential::generated("actor", "read-user", "resource").unwrap();
            let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
                .await
                .unwrap();
            let (result, exchange) = super::observe(client.list_objects("bucket")).await;
            assert_eq!(result.is_ok(), valid, "{result:?}");
            assert_eq!(exchange.method.as_deref(), Some("GET"));
            assert_eq!(exchange.path.as_deref(), Some("/bucket/"));
            assert_eq!(exchange.status, Some(200));
            assert_eq!(exchange.request_id.as_deref(), Some("rid"));
            assert_eq!(exchange.backend.as_deref(), Some("n1"));
            assert!(capture.await.unwrap().starts_with("GET /bucket/?"));
        }
    }

    #[tokio::test]
    async fn backend_evidence_comes_from_one_get_response_header() {
        use crate::protocol::ports::ProtocolObjectPort;
        for (extra, expected) in [
            ("X-S3Chaos-Backend: n1\r\n", Some("n1")),
            ("", None),
            ("X-S3Chaos-Backend: n1\r\nX-S3Chaos-Backend: n2\r\n", None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let reply = format!(
                "HTTP/1.1 200 OK\r\n{extra}content-length: 4\r\nconnection: close\r\n\r\nseed"
            );
            let capture = tokio::spawn(capture_one_request_with_response(
                listener,
                reply.into_bytes(),
            ));
            let credential = ActorCredential::generated("actor", "read-user", "resource").unwrap();
            let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
                .await
                .unwrap();
            let (body, node) = client
                .get_object_with_backend("bucket", "key")
                .await
                .unwrap();
            assert_eq!(body, b"seed");
            assert_eq!(node.as_deref(), expected);
            assert!(capture.await.unwrap().starts_with("GET /bucket/key"));
        }
    }

    #[tokio::test]
    async fn delimited_listing_sends_opaque_token_and_reads_page_metadata() {
        use crate::protocol::ports::ProtocolCompatibilityRegressionPort;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let xml = "<ListBucketResult><KeyCount>2</KeyCount><IsTruncated>true</IsTruncated>
            <Contents><Key>items/a</Key></Contents><CommonPrefixes><Prefix>items/b/</Prefix></CommonPrefixes>
            <NextContinuationToken>next+/=</NextContinuationToken></ListBucketResult>";
        let response = format!(
            "HTTP/1.1 200 OK\r\nconnection: close\r\nx-amz-request-id: page-id\r\ncontent-length: {}\r\n\r\n{xml}",
            xml.len()
        );
        let capture = tokio::spawn(capture_one_request_with_response(
            listener,
            response.into_bytes(),
        ));
        let credential =
            ActorCredential::generated("actor", "list-user", "resource-1").expect("credential");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let reply = client
            .list_objects_v2_page("bucket", "items/", "/", 2, Some("first+/="))
            .await
            .expect("list page");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.request_id.as_deref(), Some("page-id"));
        assert_eq!(reply.value.keys, ["items/a"]);
        assert_eq!(reply.value.common_prefixes, ["items/b/"]);
        assert_eq!(reply.value.is_truncated, Some(true));
        assert_eq!(reply.value.key_count, Some(2));
        assert_eq!(
            reply.value.next_continuation_token.as_deref(),
            Some("next+/=")
        );

        let request = capture.await.expect("request");
        let uri: http::Uri = request
            .split_whitespace()
            .nth(1)
            .expect("request target")
            .parse()
            .expect("URI");
        let query: std::collections::BTreeMap<String, String> =
            serde_urlencoded::from_str(uri.query().expect("query")).expect("parameters");
        for (name, value) in [
            ("list-type", "2"),
            ("prefix", "items/"),
            ("delimiter", "/"),
            ("max-keys", "2"),
            ("continuation-token", "first+/="),
        ] {
            assert_eq!(query.get(name).map(String::as_str), Some(value), "{name}");
        }
    }

    #[tokio::test]
    async fn cleanup_head_bucket_distinguishes_absence_from_denied_or_unknown() {
        let credential = ActorCredential::generated("actor", "head-bucket-user", "resource-1")
            .expect("credential");
        for (status, expected) in [
            ("200 OK", 200),
            ("403 Forbidden", 403),
            ("404 Not Found", 404),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let endpoint = format!("http://{}", listener.local_addr().expect("address"));
            let response =
                format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n");
            let capture = tokio::spawn(capture_one_request_with_response(
                listener,
                response.into_bytes(),
            ));
            let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
                .await
                .expect("client");
            let result = client.cleanup_head_bucket("bucket").await;
            if expected == 200 {
                result.expect("present bucket");
            } else {
                let error = result.expect_err("unsuccessful HEAD");
                assert_eq!(error.status, Some(expected));
                assert_eq!(error.is_head_bucket_not_found(), expected == 404, "{error}");
            }
            assert!(capture.await.expect("request").starts_with("HEAD /bucket"));
        }
        for (code, status) in [
            ("DispatchFailure", None),
            ("ResponseError", Some(404)),
            ("AccessDenied", Some(404)),
        ] {
            let error = ProtocolS3Error {
                code: code.into(),
                status,
                request_id: None,
            };
            assert!(!error.is_head_bucket_not_found());
        }
    }

    #[tokio::test]
    async fn request_shape_headers_reach_the_wire_inside_the_signed_header_set() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let capture = tokio::spawn(capture_one_request(listener));
        let credential =
            ActorCredential::generated("actor", "shaped-user", "resource-1").expect("credential");
        let shape =
            ProtocolRequestShape::with_header("X-Rustfs-Force-Delete", "true").expect("shape");
        let client =
            ProtocolS3Client::for_actor_with_shape(&endpoint, "us-east-1", &credential, &shape)
                .await
                .expect("client");

        client
            .delete_object("bucket", "prefix/")
            .await
            .expect("204 completes DeleteObject");

        let head = capture.await.expect("capture task");
        let mut lines = head.lines();
        let request_line = lines.next().expect("request line");
        assert!(
            request_line.starts_with("DELETE /bucket/prefix/?x-id=DeleteObject HTTP/1.1")
                || request_line.starts_with("DELETE /bucket/prefix/ HTTP/1.1"),
            "{request_line}"
        );
        let headers = lines
            .map(|line| line.split_once(':').unwrap_or((line, "")))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
            .collect::<Vec<_>>();
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "x-rustfs-force-delete" && value == "true"),
            "force-delete header missing from wire request: {head}"
        );
        let authorization = headers
            .iter()
            .find(|(name, _)| name == "authorization")
            .map(|(_, value)| value.as_str())
            .expect("SigV4 authorization header");
        let signed = authorization
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .expect("SignedHeaders list");
        assert!(
            signed
                .split(';')
                .any(|name| name == "x-rustfs-force-delete"),
            "force-delete header is not signed: {authorization}"
        );
    }

    #[tokio::test]
    async fn plain_clients_never_emit_request_shape_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let capture = tokio::spawn(capture_one_request(listener));
        let credential =
            ActorCredential::generated("actor", "plain-user", "resource-1").expect("credential");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        client
            .delete_object("bucket", "key")
            .await
            .expect("204 completes DeleteObject");

        let head = capture.await.expect("capture task").to_ascii_lowercase();
        assert!(!head.contains("x-rustfs-force-delete"), "{head}");
        assert!(!head.contains("x-minio-force-delete"), "{head}");
    }

    #[tokio::test]
    async fn invalid_request_shape_is_rejected_before_any_request() {
        let credential =
            ActorCredential::generated("actor", "shaped-user", "resource-1").expect("credential");
        let shape = ProtocolRequestShape {
            extra_headers: [("authorization".to_string(), "forged".to_string())].into(),
        };
        assert!(
            ProtocolS3Client::for_actor_with_shape(
                "http://127.0.0.1:9",
                "us-east-1",
                &credential,
                &shape
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn access_denied_requires_an_authorization_error_code() {
        assert!(
            ProtocolS3Error {
                code: "AccessDenied".to_string(),
                status: None,
                request_id: None,
            }
            .is_access_denied()
        );
        assert!(
            ProtocolS3Error {
                code: "Forbidden".to_string(),
                status: Some(403),
                request_id: None,
            }
            .is_access_denied()
        );
        for code in ["InvalidToken", "ExpiredToken", "SignatureDoesNotMatch"] {
            assert!(
                !ProtocolS3Error {
                    code: code.to_string(),
                    status: Some(403),
                    request_id: None,
                }
                .is_access_denied(),
                "{code} must not satisfy an authorization assertion"
            );
        }
    }

    #[tokio::test]
    async fn raw_upload_part_omits_checksum_header_when_none_and_parses_400_xml() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let xml = "<Error><Code>InvalidRequest</Code><Message>missing checksum</Message></Error>";
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nconnection: close\r\nx-amz-request-id: req-400\r\ncontent-length: {}\r\n\r\n{xml}",
            xml.len()
        )
        .into_bytes();
        let capture = tokio::spawn(capture_one_request_with_response(listener, response));
        let credential =
            ActorCredential::generated("actor", "checksum-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let error = client
            .upload_part_with_explicit_checksum(
                "bucket",
                "cases/part",
                "upload+id/1",
                1,
                b"payload",
                None,
            )
            .await
            .expect_err("400 InvalidRequest expected");
        assert_eq!(error.status, Some(400));
        assert_eq!(error.code, "InvalidRequest");
        assert_eq!(error.request_id.as_deref(), Some("req-400"));

        let head = capture.await.expect("capture");
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with(
                "PUT /bucket/cases/part?partNumber=1&uploadId=upload%2Bid%2F1 HTTP/1.1"
            ),
            "{head}"
        );
        assert!(
            !lower.contains("x-amz-checksum-"),
            "SDK or raw client must not inject any x-amz-checksum-* header when None: {head}"
        );
        let sha256_headers = lower
            .lines()
            .filter(|line| line.starts_with("x-amz-content-sha256:"))
            .collect::<Vec<_>>();
        assert_eq!(
            sha256_headers.len(),
            1,
            "x-amz-content-sha256 must appear exactly once: {head}"
        );
        assert!(
            sha256_headers[0].ends_with(&hex::encode(sha2::Sha256::digest(b"payload"))),
            "unexpected x-amz-content-sha256 digest: {head}"
        );
        assert!(lower.contains("authorization: aws4-hmac-sha256"), "{head}");
    }

    #[tokio::test]
    async fn raw_upload_part_signs_explicit_checksum_header_and_returns_etag() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let response = b"HTTP/1.1 200 OK\r\nconnection: close\r\nx-amz-request-id: upload-123\r\netag: \"part-etag-1\"\r\ncontent-length: 0\r\n\r\n".to_vec();
        let capture = tokio::spawn(capture_one_request_with_response(listener, response));
        let credential =
            ActorCredential::generated("actor", "checksum-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let (result, exchange) = super::observe(client.upload_part_with_explicit_checksum(
            "bucket",
            "cases/part",
            "upload-1",
            1,
            b"payload",
            Some((ProtocolChecksumAlgorithm::Sha256, "AAAA")),
        ))
        .await;
        assert_eq!(exchange.status, Some(200));
        assert_eq!(exchange.method.as_deref(), Some("PUT"));
        assert_eq!(exchange.path.as_deref(), Some("/bucket/cases/part"));
        assert_eq!(exchange.request_id.as_deref(), Some("upload-123"));
        let etag = result.expect("200 OK with ETag");
        assert_eq!(etag, "\"part-etag-1\"");

        let head = capture.await.expect("capture");
        let lower = head.to_ascii_lowercase();
        assert!(lower.contains("x-amz-checksum-sha256: aaaa"), "{head}");
        let signed = head
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .expect("SignedHeaders list");
        assert!(
            signed
                .split(';')
                .any(|name| name == "x-amz-checksum-sha256"),
            "explicit checksum header must be in SignedHeaders: {head}"
        );
    }

    #[tokio::test]
    async fn delete_bucket_subresource_parses_501_not_implemented_and_sends_signed_delete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let xml = "<Error><Code>NotImplemented</Code><Message>not implemented</Message></Error>";
        let response = format!(
            "HTTP/1.1 501 Not Implemented\r\nconnection: close\r\nx-amz-request-id: req-501\r\ncontent-length: {}\r\n\r\n{xml}",
            xml.len()
        )
        .into_bytes();
        let capture = tokio::spawn(capture_one_request_with_response(listener, response));
        let credential =
            ActorCredential::generated("actor", "subresource-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let error = client
            .delete_bucket_subresource("bucket", BucketSubresource::Accelerate)
            .await
            .expect_err("501 NotImplemented expected");
        assert_eq!(error.status, Some(501));
        assert_eq!(error.code, "NotImplemented");
        assert_eq!(error.request_id.as_deref(), Some("req-501"));

        let head = capture.await.expect("capture");
        assert!(
            head.starts_with("DELETE /bucket?accelerate HTTP/1.1"),
            "{head}"
        );
    }

    #[tokio::test]
    async fn sdk_bucket_configuration_preserves_wire_status_and_request_id() {
        use crate::protocol::ports::{ProtocolCompatibilityRegressionPort, ProtocolS3Response};

        fn check<T>(response: ProtocolS3Response<T>, status: u16, request_id: &str) -> T {
            assert_eq!(response.status, status);
            assert_eq!(response.request_id.as_deref(), Some(request_id));
            response.value
        }

        let logging = "<BucketLoggingStatus><LoggingEnabled><TargetBucket>sink</TargetBucket><TargetPrefix>access/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>";
        let notification =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        let credential =
            ActorCredential::generated("actor", "config-user", "resource-1").expect("cred");
        for (status, phrase) in [(200, "OK"), (202, "Accepted")] {
            for (method, kind, xml) in [
                ("PUT", "logging", ""),
                ("GET", "logging", logging),
                ("PUT", "notification", ""),
                ("GET", "notification", notification),
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
                let id = format!("req-{method}-{kind}-{status}");
                let raw = format!(
                    "HTTP/1.1 {status} {phrase}\r\nconnection: close\r\nx-amz-request-id: {id}\r\ncontent-type: application/xml\r\ncontent-length: {}\r\n\r\n{xml}",
                    xml.len()
                );
                let capture = tokio::spawn(capture_one_request_with_response(
                    listener,
                    raw.into_bytes(),
                ));
                let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
                    .await
                    .expect("client");
                match (method, kind) {
                    ("PUT", "logging") => check(
                        client
                            .enable_bucket_logging("bucket", "sink", "access/")
                            .await
                            .expect("PUT logging"),
                        status,
                        &id,
                    ),
                    ("GET", "logging") => {
                        let logging = check(
                            client
                                .get_bucket_logging("bucket")
                                .await
                                .expect("GET logging"),
                            status,
                            &id,
                        );
                        assert_eq!(logging, Some(("sink".to_owned(), "access/".to_owned())));
                    }
                    ("PUT", "notification") => check(
                        client
                            .enable_bucket_event_bridge("bucket")
                            .await
                            .expect("PUT notification"),
                        status,
                        &id,
                    ),
                    ("GET", "notification") => {
                        let config = check(
                            client
                                .get_bucket_notifications("bucket")
                                .await
                                .expect("GET notification"),
                            status,
                            &id,
                        );
                        assert!(config.event_bridge);
                        assert_eq!(config.other_destinations, 0);
                    }
                    _ => unreachable!(),
                }
                let head = capture.await.expect("request");
                let line = head.lines().next().expect("request line");
                assert!(
                    line.starts_with(&format!("{method} /bucket/?{kind}")),
                    "{line}"
                );
            }
        }
    }

    #[tokio::test]
    async fn configuration_delete_requires_http_204() {
        for (status, phrase) in [(200, "OK"), (202, "Accepted"), (204, "No Content")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
            let response = format!(
                "HTTP/1.1 {status} {phrase}\r\nconnection: close\r\nx-amz-request-id: req-delete\r\ncontent-length: 0\r\n\r\n"
            );
            let capture = tokio::spawn(capture_one_request_with_response(
                listener,
                response.into_bytes(),
            ));
            let credential = ActorCredential::generated("actor", "subresource-user", "resource-1")
                .expect("cred");
            let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
                .await
                .expect("client");
            let result = client
                .delete_bucket_subresource("bucket", BucketSubresource::Notification)
                .await;
            if status == 204 {
                let response = result.expect("204 accepted");
                assert_eq!(response.status, status);
                assert_eq!(response.request_id.as_deref(), Some("req-delete"));
            } else {
                let error = result.expect_err("wrong success status");
                assert_eq!(error.status, Some(status));
                assert_eq!(error.request_id.as_deref(), Some("req-delete"));
            }
            assert!(
                capture
                    .await
                    .expect("capture")
                    .starts_with("DELETE /bucket?notification HTTP/1.1")
            );
        }
    }

    #[tokio::test]
    async fn conditional_put_sends_if_none_match_and_parses_412_precondition_failed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let xml = "<Error><Code>PreconditionFailed</Code><Message>conflict</Message></Error>";
        let response = format!(
            "HTTP/1.1 412 Precondition Failed\r\nconnection: close\r\nx-amz-request-id: req-412\r\ncontent-length: {}\r\n\r\n{xml}",
            xml.len()
        )
        .into_bytes();
        let capture = tokio::spawn(capture_one_request_with_response(listener, response));
        let credential =
            ActorCredential::generated("actor", "cond-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let error = client
            .put_object_conditional(
                "bucket",
                "key",
                b"data",
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
            .await
            .expect_err("412 expected");
        assert_eq!(error.status, Some(412));
        assert_eq!(error.code, "PreconditionFailed");

        let head = capture.await.expect("capture").to_ascii_lowercase();
        assert!(head.contains("if-none-match: *"), "{head}");
    }

    #[tokio::test]
    async fn raw_s3_error_preserves_missing_code_instead_of_synthesizing_from_status() {
        // 1. Empty-body HTTP 501 must NOT synthesize `NotImplemented`.
        let listener_501 = TcpListener::bind("127.0.0.1:0").await.expect("bind 501");
        let endpoint_501 = format!("http://{}", listener_501.local_addr().expect("addr 501"));
        let response_501 =
            b"HTTP/1.1 501 Not Implemented\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
                .to_vec();
        let capture_501 = tokio::spawn(capture_one_request_with_response(
            listener_501,
            response_501,
        ));
        let credential =
            ActorCredential::generated("actor", "missing-code-user", "resource-1").expect("cred");
        let client_501 = ProtocolS3Client::for_actor(&endpoint_501, "us-east-1", &credential)
            .await
            .expect("client 501");

        let error_501 = client_501
            .delete_bucket_subresource("bucket", BucketSubresource::Notification)
            .await
            .expect_err("empty 501 must return error");
        assert_eq!(error_501.status, Some(501));
        assert_eq!(error_501.code, super::MISSING_S3_ERROR_CODE);
        assert_ne!(error_501.code, "NotImplemented");
        let _ = capture_501.await.expect("capture 501");

        // 2. Non-XML proxy HTML HTTP 400 and blank XML <Code></Code> HTTP 412 must also
        // preserve the missing-code marker instead of synthesizing S3 error codes.
        let listener_400 = TcpListener::bind("127.0.0.1:0").await.expect("bind 400");
        let endpoint_400 = format!("http://{}", listener_400.local_addr().expect("addr 400"));
        let html = "<html><body>400 Bad Request</body></html>";
        let response_400 = format!(
            "HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{html}",
            html.len()
        )
        .into_bytes();
        let capture_400 = tokio::spawn(capture_one_request_with_response(
            listener_400,
            response_400,
        ));
        let client_400 = ProtocolS3Client::for_actor(&endpoint_400, "us-east-1", &credential)
            .await
            .expect("client 400");
        let error_400 = client_400
            .upload_part_with_explicit_checksum("bucket", "k", "u1", 1, b"abc", None)
            .await
            .expect_err("non-xml 400 must return error");
        assert_eq!(error_400.status, Some(400));
        assert_eq!(error_400.code, super::MISSING_S3_ERROR_CODE);
        assert_ne!(error_400.code, "BadRequest");
        let _ = capture_400.await.expect("capture 400");

        let listener_412 = TcpListener::bind("127.0.0.1:0").await.expect("bind 412");
        let endpoint_412 = format!("http://{}", listener_412.local_addr().expect("addr 412"));
        let blank_xml = "<Error><Code>   </Code><Message>blank</Message></Error>";
        let response_412 = format!(
            "HTTP/1.1 412 Precondition Failed\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{blank_xml}",
            blank_xml.len()
        )
        .into_bytes();
        let capture_412 = tokio::spawn(capture_one_request_with_response(
            listener_412,
            response_412,
        ));
        let client_412 = ProtocolS3Client::for_actor(&endpoint_412, "us-east-1", &credential)
            .await
            .expect("client 412");
        let error_412 = client_412
            .put_object_conditional(
                "bucket",
                "k",
                b"abc",
                &ProtocolWritePrecondition::IfNoneMatchAny,
            )
            .await
            .expect_err("blank-code 412 must return error");
        assert_eq!(error_412.status, Some(412));
        assert_eq!(error_412.code, super::MISSING_S3_ERROR_CODE);
        assert_ne!(error_412.code, "PreconditionFailed");
        let _ = capture_412.await.expect("capture 412");

        // 3. Raw signed client with blank XML <Code>   </Code> HTTP 501 must also preserve
        // `MissingS3ErrorCode` instead of whitespace or synthesized `NotImplemented`.
        let listener_blank_501 = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blank 501");
        let endpoint_blank_501 = format!(
            "http://{}",
            listener_blank_501.local_addr().expect("addr blank 501")
        );
        let response_blank_501 = format!(
            "HTTP/1.1 501 Not Implemented\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{blank_xml}",
            blank_xml.len()
        )
        .into_bytes();
        let capture_blank_501 = tokio::spawn(capture_one_request_with_response(
            listener_blank_501,
            response_blank_501,
        ));
        let client_blank_501 =
            ProtocolS3Client::for_actor(&endpoint_blank_501, "us-east-1", &credential)
                .await
                .expect("client blank 501");
        let error_blank_501 = client_blank_501
            .delete_bucket_subresource("bucket", BucketSubresource::Notification)
            .await
            .expect_err("blank-code 501 must return error");
        assert_eq!(error_blank_501.status, Some(501));
        assert_eq!(error_blank_501.code, super::MISSING_S3_ERROR_CODE);
        assert_ne!(error_blank_501.code, "NotImplemented");
        let _ = capture_blank_501.await.expect("capture blank 501");
    }

    #[tokio::test]
    async fn delete_objects_conditional_parses_deleted_and_precondition_failed_entries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let xml = "<DeleteResult>\
            <Deleted><Key>keep-match</Key></Deleted>\
            <Error><Key>mismatch</Key><Code>PreconditionFailed</Code><Message>mismatch</Message></Error>\
            </DeleteResult>";
        let response = format!(
            "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/xml\r\ncontent-length: {}\r\n\r\n{xml}",
            xml.len()
        )
        .into_bytes();
        let capture = tokio::spawn(capture_one_request_head_and_body(listener, response));
        let credential =
            ActorCredential::generated("actor", "del-cond-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let result = client
            .delete_objects_conditional(
                "bucket",
                &[
                    crate::protocol::ports::ProtocolDeleteObjectEntry {
                        key: "keep-match".to_string(),
                        etag: None,
                        last_modified: Some(
                            crate::protocol::ports::ProtocolTimestamp::from_secs_and_nanos(
                                1_700_000_000,
                                456_000_000,
                            ),
                        ),
                        size: Some(21),
                    },
                    crate::protocol::ports::ProtocolDeleteObjectEntry {
                        key: "mismatch".to_string(),
                        etag: None,
                        last_modified: Some(
                            crate::protocol::ports::ProtocolTimestamp::from_secs_and_nanos(
                                1_700_000_001,
                                0,
                            ),
                        ),
                        size: Some(99),
                    },
                ],
            )
            .await
            .expect("200 DeleteResult expected");
        assert_eq!(result.deleted, vec!["keep-match".to_string()]);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].key, "mismatch");
        assert_eq!(result.errors[0].code, "PreconditionFailed");
        let (head, body) = capture.await.expect("capture");
        let line = head.lines().next().expect("request line");
        assert!(
            line.starts_with("POST /bucket") && line.contains("delete"),
            "unexpected DeleteObjects request line: {line}"
        );
        assert!(
            body.contains("<LastModifiedTime>Tue, 14 Nov 2023 22:13:20 GMT</LastModifiedTime>")
                && body.contains("<Size>21</Size>")
                && body
                    .contains("<LastModifiedTime>Tue, 14 Nov 2023 22:13:21 GMT</LastModifiedTime>")
                && body.contains("<Size>99</Size>"),
            "DeleteObjects XML missing expected LastModifiedTime/Size preconditions: {body}"
        );
    }

    #[tokio::test]
    async fn head_object_metadata_preserves_subsecond_last_modified() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let response = b"HTTP/1.1 200 OK\r\nconnection: close\r\netag: \"abc123\"\r\ncontent-length: 42\r\nlast-modified: Tue, 14 Nov 2023 22:13:20.456 GMT\r\n\r\n".to_vec();
        let capture = tokio::spawn(capture_one_request_with_response(listener, response));
        let credential =
            ActorCredential::generated("actor", "head-meta-user", "resource-1").expect("cred");
        let client = ProtocolS3Client::for_actor(&endpoint, "us-east-1", &credential)
            .await
            .expect("client");

        let meta = client
            .head_object_metadata("bucket", "subsec-key")
            .await
            .expect("HeadObject metadata");
        let _ = capture.await.expect("capture");
        assert_eq!(meta.etag, "\"abc123\"");
        assert_eq!(meta.size, 42);
        assert_eq!(
            meta.last_modified,
            crate::protocol::ports::ProtocolTimestamp::from_secs_and_nanos(
                1_700_000_000,
                456_000_000,
            )
        );
    }

    #[tokio::test]
    async fn head_and_get_object_part_send_part_number_and_read_parts_count() {
        let credential =
            ActorCredential::generated("actor", "part-user", "resource-1").expect("cred");

        let head_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let head_endpoint = format!("http://{}", head_listener.local_addr().expect("addr"));
        let head_response = b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\nx-amz-mp-parts-count: 2\r\n\r\n".to_vec();
        let head_capture = tokio::spawn(capture_one_request_with_response(
            head_listener,
            head_response,
        ));
        let head_client = ProtocolS3Client::for_actor(&head_endpoint, "us-east-1", &credential)
            .await
            .expect("client");
        let head_res = head_client
            .head_object_part("bucket", "sparse-key", 5)
            .await
            .expect("HEAD partNumber=5");
        assert_eq!(head_res.status, 200);
        assert_eq!(head_res.content_length, 0);
        assert_eq!(head_res.content_range, None);
        assert_eq!(head_res.parts_count, Some(2));
        assert!(head_res.body.is_empty());
        let head_req = head_capture.await.expect("capture");
        let head_line = head_req.lines().next().expect("head request line");
        assert!(
            head_line.starts_with("HEAD /bucket/sparse-key?") && head_line.contains("partNumber=5"),
            "unexpected HeadObject part request line: {head_line}"
        );

        let get_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let get_endpoint = format!("http://{}", get_listener.local_addr().expect("addr"));
        let get_response = b"HTTP/1.1 206 Partial Content\r\nconnection: close\r\ncontent-length: 5\r\ncontent-range: bytes 0-4/5\r\nx-amz-mp-parts-count: 2\r\n\r\nhello".to_vec();
        let get_capture = tokio::spawn(capture_one_request_with_response(
            get_listener,
            get_response,
        ));
        let get_client = ProtocolS3Client::for_actor(&get_endpoint, "us-east-1", &credential)
            .await
            .expect("client");
        let get_res = get_client
            .get_object_part("bucket", "sparse-key", 2)
            .await
            .expect("GET partNumber=2");
        assert_eq!(get_res.status, 206);
        assert_eq!(get_res.content_length, 5);
        assert_eq!(get_res.content_range.as_deref(), Some("bytes 0-4/5"));
        assert_eq!(get_res.parts_count, Some(2));
        assert_eq!(get_res.body, b"hello");
        let get_req = get_capture.await.expect("capture");
        let get_line = get_req.lines().next().expect("get request line");
        assert!(
            get_line.starts_with("GET /bucket/sparse-key?") && get_line.contains("partNumber=2"),
            "unexpected GetObject part request line: {get_line}"
        );
    }
}
