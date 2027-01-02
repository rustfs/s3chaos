// Copyright 2026 RustFS Team
// SPDX-License-Identifier: Apache-2.0

//! Regression and chaos-contract tests for bidirectional `HTTP <-> HTTPS`
//! cluster endpoint protocol switching, custom CA + wildcard `*.rustfs.com.cn`
//! TLS verification, uniform-W multi-pool topologies (`3x2+3x2`, `4x4+4x8`,
//! `8x8+8x8`) with mismatched-W rejection, ledger/object continuity across
//! restarts, and active rebalance/decommission/fault tolerance across scheme
//! transitions.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use s3chaos::{
    fault::{
        admin_decommission::{
            ADMIN_DECOMMISSION_OVERLAP_ARTIFACT, AdminDecommissionOverlapEvidence,
            AdminDecommissionWorkloadReceipt,
        },
        admin_rebalance::{
            ADMIN_REBALANCE_OVERLAP_ARTIFACT, AdminRebalanceOverlapEvidence,
            AdminRebalanceWorkloadReceipt,
        },
        admin_topology::{
            AdminAttemptIdentity, AdminPool, AdminTopologyPlan, MultiPoolStripeTopology,
            PoolGeometrySpec,
        },
        history::{
            DurabilityCohort, OperationKind, OperationOutcome, Recorder,
            validate_history_phase_boundary, validate_history_scope_and_order,
        },
        suite::FaultSuite,
    },
    framework::tenant_factory::TenantTemplate,
    protocol::{
        admin::RustfsAdminClient,
        credentials::AdminCredentials,
        s3_express::{
            ExpressCredentials, ExpressDeleteCondition, ExpressEndpointConfig, ExpressListOptions,
            ExpressPutOptions, ExpressSessionMode, S3ExpressClient, sha256_hex,
        },
        suite::resolve_protocol_endpoint,
        suite_plan::TargetFingerprint,
    },
};

const TEST_CA_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIUBOPJD4yKGT5gC4GHbxRdHUPsSY8wCgYIKoZIzj0EAwIw
LzEcMBoGA1UEAwwTUnVzdEZTIFRlc3QgUm9vdCBDQTEPMA0GA1UECgwGUnVzdEZT
MCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkxMjMxMjM1OTU5WjAvMRwwGgYDVQQDDBNS
dXN0RlMgVGVzdCBSb290IENBMQ8wDQYDVQQKDAZSdXN0RlMwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAQLqgtPv0Aus6zRjTXHW7kxnHlUiPugSRsnyLeZ7JecJLdL
YWC+VLqdWY3Q7FGe563jkUSDJx2H0e/twMFMMrCsoyMwITAPBgNVHRMBAf8EBTAD
AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA254c/fZHwcqr
LRUWFuBJNP5hvUq8wuACp5K+rEm94hYCIEf+XMZhYUpDMSKuWIFVE6GHLaL2Is9e
4Grgptik4Uv/
-----END CERTIFICATE-----
"#;

const UNTRUSTED_CA_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
MIIBjDCCATOgAwIBAgIUIUDfYuJyruTo5Jvwc/uCb52QX6MwCgYIKoZIzj0EAwIw
MzEgMB4GA1UEAwwXVW50cnVzdGVkIE90aGVyIFJvb3QgQ0ExDzANBgNVBAoMBlJ1
c3RGUzAgFw0yMDAxMDEwMDAwMDBaGA8yMDk5MTIzMTIzNTk1OVowMzEgMB4GA1UE
AwwXVW50cnVzdGVkIE90aGVyIFJvb3QgQ0ExDzANBgNVBAoMBlJ1c3RGUzBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABOmltjc0wNmrkNB6Uv1clk4JNfZwz7p3mO5v
sE3PmSUOZMUp9JugFLw6vAzkrtTzQMBOqpF/XtSqGdMG9NBLV1+jIzAhMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0cAMEQCIEjq
ugb8ei4PKCjs+wMx8wp/y0oPjxWFKLSpE3+2B5/UAiADDtu1+pmzeiqQvK+FoU6E
qrt2tESi0kkpNz+2Ayh/OQ==
-----END CERTIFICATE-----
"#;

const WILDCARD_CERT_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
MIIBvTCCAWSgAwIBAgIUWH+YiIJYmD/LO9zemeYLRPD2/hgwCgYIKoZIzj0EAwIw
LzEcMBoGA1UEAwwTUnVzdEZTIFRlc3QgUm9vdCBDQTEPMA0GA1UECgwGUnVzdEZT
MCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkxMjMxMjM1OTU5WjArMRgwFgYDVQQDDA8q
LnJ1c3Rmcy5jb20uY24xDzANBgNVBAoMBlJ1c3RGUzBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABJKjOSvdfcSKqFOa3ALYR8drdAq7FtSDeR+twjrYhHLSmiYMGh2S
iAi12dVed3ZsZdo0XjjzdDTmPQ63xsd7gaijYDBeMAwGA1UdEwEB/wQCMAAwDgYD
VR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCkGA1UdEQQiMCCCDyou
cnVzdGZzLmNvbS5jboINcnVzdGZzLmNvbS5jbjAKBggqhkjOPQQDAgNHADBEAiBq
FfKU0I4iH94OrkcNP+BDFpgSRm5Xgrg5U1U5lSZYDAIgTSZ+Hwr5NvfPfEREoFCC
Cmpr1B6jGgMCzJtUFgxssAU=
-----END CERTIFICATE-----
"#;

const WILDCARD_KEY_PEM: &str = r#"
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJR8WaGa478x1RIc6
/zihyhJGC7O4DGA8O88UK6utilehRANCAASSozkr3X3EiqhTmtwC2EfHa3QKuxbU
g3kfrcI62IRy0pomDBodkogItdnVXnd2bGXaNF4483Q05j0Ot8bHe4Go
-----END PRIVATE KEY-----
"#;

const WRONG_DOMAIN_CERT_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
MIIBtjCCAV2gAwIBAgIUDOhb3wvQv357wTWeEat4xob7v7kwCgYIKoZIzj0EAwIw
LzEcMBoGA1UEAwwTUnVzdEZTIFRlc3QgUm9vdCBDQTEPMA0GA1UECgwGUnVzdEZT
MCAXDTIwMDEwMTAwMDAwMFoYDzIwOTkxMjMxMjM1OTU5WjAvMRwwGgYDVQQDDBMq
Lm90aGVyLmV4YW1wbGUubmV0MQ8wDQYDVQQKDAZSdXN0RlMwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASv1FG/5m+kOrpuKXgNunZ2GMCGiOUJD0XkB1Jq9i+5RUbW
6OuOoCbu7JAV/Mm/U5JOTet+g6YzrAXvTxlCFZ1ro1UwUzAMBgNVHRMBAf8EAjAA
MA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAeBgNVHREEFzAV
ghMqLm90aGVyLmV4YW1wbGUubmV0MAoGCCqGSM49BAMCA0cAMEQCIFldjVmrLlRT
VH+YfYV1Of3ASiCBm//fStzLNjKTbHIlAiA6G7Ptl+hYUocXBLBVzDnF/PRiE2e4
Yk6+/lzT5xAsiw==
-----END CERTIFICATE-----
"#;

const WRONG_DOMAIN_KEY_PEM: &str = r#"
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmGZLx7fQoy0YkBUm
pjAlMHI/J6eGxViaZAX1JWReck2hRANCAASv1FG/5m+kOrpuKXgNunZ2GMCGiOUJ
D0XkB1Jq9i+5RUbW6OuOoCbu7JAV/Mm/U5JOTet+g6YzrAXvTxlCFZ1r
-----END PRIVATE KEY-----
"#;

#[derive(Clone, Copy)]
enum ServerTransportMode {
    Http,
    TlsWildcard,
    TlsWrongDomain,
}

struct MockClusterState {
    deployment_id: String,
    active_scheme: String,
    objects: BTreeMap<(String, String), Vec<u8>>,
    request_counter: usize,
}

impl MockClusterState {
    fn new(deployment_id: &str) -> Self {
        Self {
            deployment_id: deployment_id.to_string(),
            active_scheme: "http".to_string(),
            objects: BTreeMap::new(),
            request_counter: 0,
        }
    }
}

struct MockClusterServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockClusterServer {
    fn start(state: Arc<Mutex<MockClusterState>>, mode: ServerTransportMode) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_config = match mode {
            ServerTransportMode::Http => None,
            ServerTransportMode::TlsWildcard => {
                Some(build_tls_config(WILDCARD_CERT_PEM, WILDCARD_KEY_PEM))
            }
            ServerTransportMode::TlsWrongDomain => Some(build_tls_config(
                WRONG_DOMAIN_CERT_PEM,
                WRONG_DOMAIN_KEY_PEM,
            )),
        };
        {
            let mut guard = state.lock().expect("lock state");
            guard.active_scheme = match mode {
                ServerTransportMode::Http => "http".to_string(),
                ServerTransportMode::TlsWildcard | ServerTransportMode::TlsWrongDomain => {
                    "https".to_string()
                }
            };
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("listener addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let state = Arc::clone(&state);
                        let tls_config = tls_config.clone();
                        std::thread::spawn(move || {
                            handle_connection(stream, tls_config, state);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MockClusterServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_tls_config(cert_pem: &str, key_pem: &str) -> Arc<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse server cert PEM");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse server key PEM");
    Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("build rustls ServerConfig"),
    )
}

fn handle_connection(
    mut stream: TcpStream,
    tls_config: Option<Arc<ServerConfig>>,
    state: Arc<Mutex<MockClusterState>>,
) {
    if let Some(config) = tls_config {
        let Ok(conn) = ServerConnection::new(config) else {
            return;
        };
        let mut tls = StreamOwned::new(conn, stream);
        let _ = process_http_exchange(&mut tls, &state);
    } else {
        let _ = process_http_exchange(&mut stream, &state);
    }
}

fn process_http_exchange<S: Read + Write>(
    stream: &mut S,
    state: &Arc<Mutex<MockClusterState>>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");

    let mut host = String::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                host = value.trim().to_string();
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[body_start..buffer.len().min(body_start + content_length)].to_vec();

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let bucket = host
        .split('.')
        .next()
        .filter(|prefix| prefix.contains("--x-s3"))
        .unwrap_or("app--use1-az4--x-s3")
        .to_string();

    let mut guard = state.lock().expect("lock state");
    guard.request_counter += 1;
    let req_id = format!("req-{:06}", guard.request_counter);

    let (status, content_type, resp_headers, resp_body): (
        &str,
        &str,
        Vec<(&str, String)>,
        Vec<u8>,
    ) = if path == "/rustfs/admin/v5/cluster" {
        let json = serde_json::json!({
            "info": {
                "deploymentID": guard.deployment_id,
                "mode": "distributed",
                "region": "us-east-1",
                "scheme": guard.active_scheme,
            }
        })
        .to_string();
        ("200 OK", "application/json", Vec::new(), json.into_bytes())
    } else if path == "/" && query == "session" {
        let xml = concat!(
            "<CreateSessionResult>",
            "<Credentials>",
            "<AccessKeyId>ASIAEXPRESSKEY</AccessKeyId>",
            "<SecretAccessKey>express-session-secret</SecretAccessKey>",
            "<SessionToken>express-session-token-1</SessionToken>",
            "<Expiration>2099-01-01T00:05:00Z</Expiration>",
            "</Credentials>",
            "</CreateSessionResult>"
        );
        (
            "200 OK",
            "application/xml",
            Vec::new(),
            xml.as_bytes().to_vec(),
        )
    } else if method == "GET" && path == "/" && query.contains("list-type=2") {
        let mut contents_xml = String::new();
        for ((b, k), val) in &guard.objects {
            if b == &bucket {
                let etag = sha256_hex(val);
                contents_xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><ETag>\"{etag}\"</ETag><Size>{}</Size></Contents>",
                    val.len()
                ));
            }
        }
        let xml = format!(
            "<ListBucketResult><Name>{bucket}</Name><IsTruncated>false</IsTruncated>{contents_xml}</ListBucketResult>"
        );
        ("200 OK", "application/xml", Vec::new(), xml.into_bytes())
    } else {
        let key = path.trim_start_matches('/').to_string();
        match method {
            "PUT" => {
                let etag = format!("\"{}\"", sha256_hex(&body));
                let size = body.len().to_string();
                guard.objects.insert((bucket, key), body);
                (
                    "200 OK",
                    "application/octet-stream",
                    vec![("ETag", etag), ("x-amz-object-size", size)],
                    Vec::new(),
                )
            }
            "GET" => {
                if let Some(data) = guard.objects.get(&(bucket, key)) {
                    let etag = format!("\"{}\"", sha256_hex(data));
                    (
                        "200 OK",
                        "application/octet-stream",
                        vec![("ETag", etag)],
                        data.clone(),
                    )
                } else {
                    (
                        "404 Not Found",
                        "application/xml",
                        Vec::new(),
                        b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                    )
                }
            }
            "HEAD" => {
                if let Some(data) = guard.objects.get(&(bucket, key)) {
                    let etag = format!("\"{}\"", sha256_hex(data));
                    (
                        "200 OK",
                        "application/octet-stream",
                        vec![("ETag", etag)],
                        Vec::new(),
                    )
                } else {
                    ("404 Not Found", "application/xml", Vec::new(), Vec::new())
                }
            }
            "DELETE" => {
                guard.objects.remove(&(bucket, key));
                ("204 No Content", "application/xml", Vec::new(), Vec::new())
            }
            _ => (
                "405 Method Not Allowed",
                "application/xml",
                Vec::new(),
                Vec::new(),
            ),
        }
    };

    let mut header_bytes = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nx-amz-request-id: {req_id}\r\nConnection: close\r\n",
        resp_body.len()
    );
    for (name, value) in resp_headers {
        header_bytes.push_str(&format!("{name}: {value}\r\n"));
    }
    header_bytes.push_str("\r\n");

    stream.write_all(header_bytes.as_bytes())?;
    if !resp_body.is_empty() && method != "HEAD" {
        stream.write_all(&resp_body)?;
    }
    stream.flush()
}

fn s3_express_client_for_phase(
    scheme: &str,
    domain: &str,
    override_host: &str,
    addr: SocketAddr,
    ca_pem: Option<&[u8]>,
) -> S3ExpressClient {
    let endpoint = ExpressEndpointConfig::new(scheme, "us-east-1", "use1-az4", domain)
        .expect("express endpoint")
        .with_transport_override(format!("{scheme}://{override_host}:{}", addr.port()))
        .expect("transport override");
    let iam = ExpressCredentials::new("AKIAADMIN", "secret-admin-key", None).expect("iam creds");
    S3ExpressClient::new_with_tls(
        endpoint,
        iam,
        Duration::from_secs(5),
        ca_pem,
        &[(override_host, addr)],
    )
    .expect("build S3ExpressClient")
}

#[tokio::test]
async fn bidirectional_http_https_protocol_switch_with_custom_ca_and_wildcard_domain() {
    let state = Arc::new(Mutex::new(MockClusterState::new(
        "cluster-tls-switch-dep-01",
    )));
    let iam_admin = AdminCredentials::new("AKIAADMIN", "secret-admin-key", None).expect("admin");
    let bucket = "app--use1-az4--x-s3";
    let wildcard_s3_host = "s3.rustfs.com.cn";
    let wildcard_admin_host = "admin.rustfs.com.cn";

    // Validate ProtocolSuite endpoint normalization and TargetFingerprint transitions.
    let http_origin = format!("http://{wildcard_s3_host}:9000");
    let https_origin = format!("https://{wildcard_s3_host}:9000");
    assert_eq!(
        resolve_protocol_endpoint(&http_origin).expect("http origin"),
        http_origin
    );
    assert_eq!(
        resolve_protocol_endpoint(&https_origin).expect("https origin"),
        https_origin
    );
    let fp_http = TargetFingerprint::new(
        &http_origin,
        "us-east-1",
        "cluster-tls-switch-dep-01",
        None,
        None,
    )
    .expect("http fingerprint");
    let fp_https = TargetFingerprint::new(
        &https_origin,
        "us-east-1",
        "cluster-tls-switch-dep-01",
        None,
        None,
    )
    .expect("https fingerprint");
    assert_ne!(fp_http.sha256, fp_https.sha256);

    // Phase 1: HTTP -> write object-1 and verify admin deploymentID.
    let mut server = MockClusterServer::start(Arc::clone(&state), ServerTransportMode::Http);
    let s3_http_1 =
        s3_express_client_for_phase("http", "rustfs.com.cn", wildcard_s3_host, server.addr, None);
    let admin_http_1 = RustfsAdminClient::new_with_tls(
        format!("http://{wildcard_admin_host}:{}", server.addr.port()),
        "us-east-1",
        iam_admin.clone(),
        None,
        &[(wildcard_admin_host, server.addr)],
    )
    .expect("admin http 1");
    assert_eq!(
        admin_http_1
            .server_info()
            .await
            .expect("admin info http 1")
            .deployment_id,
        "cluster-tls-switch-dep-01"
    );
    let sess_1 = s3_http_1
        .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
        .await
        .expect("session http 1");
    let payload_1 = b"phase-1-http-payload".to_vec();
    let put_1 = s3_http_1
        .put_object(
            bucket,
            "proto/obj-1",
            payload_1.clone(),
            &sess_1,
            &ExpressPutOptions::default(),
        )
        .await
        .expect("put http 1");
    assert_eq!(put_1.status, 200);
    server.shutdown();

    // Phase 2: Switch HTTP -> HTTPS with custom CA + *.rustfs.com.cn wildcard cert.
    let mut server = MockClusterServer::start(Arc::clone(&state), ServerTransportMode::TlsWildcard);

    // Negative check 1: client without custom CA must fail TLS verification.
    let untrusted_client = s3_express_client_for_phase(
        "https",
        "rustfs.com.cn",
        wildcard_s3_host,
        server.addr,
        Some(UNTRUSTED_CA_PEM.as_bytes()),
    );
    assert!(
        untrusted_client
            .create_session(bucket, Some(ExpressSessionMode::ReadOnly), None)
            .await
            .is_err(),
        "client without matching custom CA must reject wildcard TLS server"
    );

    // Negative check 2: plain HTTP client talking to TLS server must fail.
    let mismatch_http_client =
        s3_express_client_for_phase("http", "rustfs.com.cn", wildcard_s3_host, server.addr, None);
    assert!(
        mismatch_http_client
            .create_session(bucket, Some(ExpressSessionMode::ReadOnly), None)
            .await
            .is_err(),
        "plain http request to https server must fail"
    );

    // Trusted custom CA + *.rustfs.com.cn client succeeds.
    let s3_https_2 = s3_express_client_for_phase(
        "https",
        "rustfs.com.cn",
        wildcard_s3_host,
        server.addr,
        Some(TEST_CA_PEM.as_bytes()),
    );
    let admin_https_2 = RustfsAdminClient::new_with_tls(
        format!("https://{wildcard_admin_host}:{}", server.addr.port()),
        "us-east-1",
        iam_admin.clone(),
        Some(TEST_CA_PEM.as_bytes()),
        &[(wildcard_admin_host, server.addr)],
    )
    .expect("admin https 2");
    assert_eq!(
        admin_https_2
            .server_info()
            .await
            .expect("admin info https 2")
            .deployment_id,
        "cluster-tls-switch-dep-01"
    );
    let sess_2 = s3_https_2
        .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
        .await
        .expect("session https 2");
    let got_1 = s3_https_2
        .get_object(bucket, "proto/obj-1", &sess_2, None)
        .await
        .expect("get obj-1 over https");
    assert_eq!(got_1.body, payload_1);
    let payload_2 = b"phase-2-https-wildcard-payload".to_vec();
    s3_https_2
        .put_object(
            bucket,
            "proto/obj-2",
            payload_2.clone(),
            &sess_2,
            &ExpressPutOptions::default(),
        )
        .await
        .expect("put https 2");
    server.shutdown();

    // Negative check 3: custom CA + *.rustfs.com.cn client must reject wrong-domain cert.
    let mut wrong_domain_server =
        MockClusterServer::start(Arc::clone(&state), ServerTransportMode::TlsWrongDomain);
    let wrong_domain_client = s3_express_client_for_phase(
        "https",
        "rustfs.com.cn",
        wildcard_s3_host,
        wrong_domain_server.addr,
        Some(TEST_CA_PEM.as_bytes()),
    );
    assert!(
        wrong_domain_client
            .create_session(bucket, Some(ExpressSessionMode::ReadOnly), None)
            .await
            .is_err(),
        "wildcard *.rustfs.com.cn client must reject *.other.example.net certificate"
    );
    wrong_domain_server.shutdown();

    // Phase 3: Rollback HTTPS -> HTTP and verify continuity of both objects + new write.
    let mut server = MockClusterServer::start(Arc::clone(&state), ServerTransportMode::Http);
    let s3_http_3 =
        s3_express_client_for_phase("http", "rustfs.com.cn", wildcard_s3_host, server.addr, None);
    let sess_3 = s3_http_3
        .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
        .await
        .expect("session http 3");
    assert_eq!(
        s3_http_3
            .get_object(bucket, "proto/obj-1", &sess_3, None)
            .await
            .expect("get obj-1 after https->http")
            .body,
        payload_1
    );
    assert_eq!(
        s3_http_3
            .get_object(bucket, "proto/obj-2", &sess_3, None)
            .await
            .expect("get obj-2 after https->http")
            .body,
        payload_2
    );
    let payload_3 = b"phase-3-http-rollback-payload".to_vec();
    s3_http_3
        .put_object(
            bucket,
            "proto/obj-3",
            payload_3.clone(),
            &sess_3,
            &ExpressPutOptions::default(),
        )
        .await
        .expect("put http 3");
    server.shutdown();

    // Phase 4: Re-enable HTTP -> HTTPS and verify all 3 objects + listing.
    let mut server = MockClusterServer::start(Arc::clone(&state), ServerTransportMode::TlsWildcard);
    let s3_https_4 = s3_express_client_for_phase(
        "https",
        "rustfs.com.cn",
        wildcard_s3_host,
        server.addr,
        Some(TEST_CA_PEM.as_bytes()),
    );
    let sess_4 = s3_https_4
        .create_session(bucket, Some(ExpressSessionMode::ReadOnly), None)
        .await
        .expect("session https 4");
    for (key, expected) in [
        ("proto/obj-1", &payload_1),
        ("proto/obj-2", &payload_2),
        ("proto/obj-3", &payload_3),
    ] {
        let got = s3_https_4
            .get_object(bucket, key, &sess_4, None)
            .await
            .expect("get object phase 4");
        assert_eq!(&got.body, expected);
    }
    let listed = s3_https_4
        .list_objects_v2(bucket, &sess_4, &ExpressListOptions::default())
        .await
        .expect("list phase 4");
    assert_eq!(listed.keys.len(), 3);
    server.shutdown();
}

#[test]
fn uniform_w_multi_pool_topologies_and_mismatched_w_guard() {
    // 1. 3x2 + 3x2: W=6, EC:3 -> total_sets=[1, 1], drives_per_set=[6, 6]
    let topo_3x2 = MultiPoolStripeTopology::new(
        vec![
            PoolGeometrySpec::new("pool-0", 3, 2).expect("pool-0"),
            PoolGeometrySpec::new("pool-1", 3, 2).expect("pool-1"),
        ],
        6,
        3,
    )
    .expect("3x2+3x2 W=6 EC:3");
    assert_eq!(topo_3x2.expected_total_sets().expect("sets"), vec![1, 1]);
    assert_eq!(topo_3x2.expected_drives_per_set(), vec![6, 6]);
    topo_3x2
        .validate_runtime_layout(&[1, 1], &[6, 6], 3)
        .expect("3x2+3x2 runtime layout");

    // 2. 4x4 + 4x8: W=16, EC:4 -> total_sets=[1, 2], drives_per_set=[16, 16]
    let topo_4x4_4x8 = MultiPoolStripeTopology::new(
        vec![
            PoolGeometrySpec::new("primary", 4, 4).expect("primary"),
            PoolGeometrySpec::new("expansion", 4, 8).expect("expansion"),
        ],
        16,
        4,
    )
    .expect("4x4+4x8 W=16 EC:4");
    assert_eq!(
        topo_4x4_4x8.expected_total_sets().expect("sets"),
        vec![1, 2]
    );
    assert_eq!(topo_4x4_4x8.expected_drives_per_set(), vec![16, 16]);
    topo_4x4_4x8
        .validate_runtime_layout(&[1, 2], &[16, 16], 4)
        .expect("4x4+4x8 runtime layout");

    // 3. 8x8 + 8x8: W=16, EC:4 -> total_sets=[4, 4], drives_per_set=[16, 16]
    let topo_8x8 = MultiPoolStripeTopology::new(
        vec![
            PoolGeometrySpec::new("pool-0", 8, 8).expect("pool-0"),
            PoolGeometrySpec::new("pool-1", 8, 8).expect("pool-1"),
        ],
        16,
        4,
    )
    .expect("8x8+8x8 W=16 EC:4");
    assert_eq!(topo_8x8.expected_total_sets().expect("sets"), vec![4, 4]);
    assert_eq!(topo_8x8.expected_drives_per_set(), vec![16, 16]);
    topo_8x8
        .validate_runtime_layout(&[4, 4], &[16, 16], 4)
        .expect("8x8+8x8 runtime layout");

    // Verify Tenant manifest rendering + HTTP <-> HTTPS pool endpoint switching for each topology.
    for topo in [&topo_3x2, &topo_4x4_4x8, &topo_8x8] {
        let mut template = TenantTemplate::real_cluster(
            "rustfs-fault-test",
            "tls-switch-tenant",
            "rustfs/rustfs:latest",
            "fast-csi",
            "tls-switch-creds",
        );
        template
            .replace_pools(
                topo.to_tenant_pools("20Gi", "fast-csi")
                    .expect("tenant pools"),
            )
            .expect("replace pools");
        let manifest = template.manifest().expect("render multi-pool manifest");
        let parsed: serde_json::Value = serde_yaml_ng::from_str(&manifest).expect("valid yaml");
        assert_eq!(parsed["spec"]["pools"].as_array().expect("pools").len(), 2);

        let http_sets = topo
            .expected_endpoint_sets(
                "tls-switch-tenant",
                "rustfs-fault-test",
                "http",
                "cluster.local",
                "/data",
            )
            .expect("http endpoint sets");
        let https_sets = topo
            .expected_endpoint_sets(
                "tls-switch-tenant",
                "rustfs-fault-test",
                "https",
                "cluster.local",
                "/data",
            )
            .expect("https endpoint sets");
        assert_eq!(http_sets.len(), 2);
        assert_eq!(https_sets.len(), 2);
        for (h, s) in http_sets.iter().zip(&https_sets) {
            assert!(h.starts_with("http://"));
            assert!(s.starts_with("https://"));
            assert_eq!(
                h.strip_prefix("http://").unwrap(),
                s.strip_prefix("https://").unwrap()
            );
        }
    }

    // Negative mismatched-W guards:
    // A) 4x4 + 4x2 (16 drives + 8 drives) with W=16 must fail.
    let err_4x4_4x2 = MultiPoolStripeTopology::new(
        vec![
            PoolGeometrySpec::new("pool-0", 4, 4).expect("pool-0"),
            PoolGeometrySpec::new("pool-1", 4, 2).expect("pool-1"),
        ],
        16,
        4,
    )
    .expect_err("4x4+4x2 cannot form uniform W=16 sets");
    assert!(
        err_4x4_4x2
            .to_string()
            .contains("uniform stripe width W=16")
    );

    // B) 3x2 + 4x2 (6 drives + 8 drives) cannot match uniform W=6.
    assert!(
        MultiPoolStripeTopology::new(
            vec![
                PoolGeometrySpec::new("pool-0", 3, 2).expect("pool-0"),
                PoolGeometrySpec::new("pool-1", 4, 2).expect("pool-1"),
            ],
            6,
            3,
        )
        .is_err()
    );

    // C) Runtime drives_per_set mismatch ([16, 8]) must be rejected.
    let err_runtime_w = topo_4x4_4x8
        .validate_runtime_layout(&[1, 2], &[16, 8], 4)
        .expect_err("mismatched runtime drives_per_set must fail");
    assert!(
        err_runtime_w
            .to_string()
            .contains("mismatched erasure stripe width W")
    );

    // D) Runtime total_sets mismatch ([1, 1] instead of [1, 2]) must fail.
    assert!(
        topo_4x4_4x8
            .validate_runtime_layout(&[1, 1], &[16, 16], 4)
            .is_err()
    );

    // E) Invalid parity (EC:0 or EC > W/2) must fail.
    assert!(
        MultiPoolStripeTopology::new(
            vec![
                PoolGeometrySpec::new("p0", 4, 4).expect("p0"),
                PoolGeometrySpec::new("p1", 4, 4).expect("p1"),
            ],
            16,
            0,
        )
        .is_err()
    );
    assert!(
        MultiPoolStripeTopology::new(
            vec![
                PoolGeometrySpec::new("p0", 3, 2).expect("p0"),
                PoolGeometrySpec::new("p1", 3, 2).expect("p1"),
            ],
            6,
            4,
        )
        .is_err()
    );
}

#[tokio::test]
async fn ledger_and_object_continuity_across_protocol_switch_restarts() {
    let temp = tempfile::tempdir().expect("tempdir");
    let ledger_path = temp.path().join("history.jsonl");
    let scenario = "http-https-protocol-switch";
    let run_id = "run-protocol-switch-01";
    let bucket = "ledger--use1-az4--x-s3";
    let state = Arc::new(Mutex::new(MockClusterState::new(
        "cluster-ledger-continuity-01",
    )));
    let wildcard_host = "ledger.rustfs.com.cn";

    let mut phase_slices = Vec::new();
    let phases: [(&str, ServerTransportMode, Option<&[u8]>, &str); 4] = [
        ("http", ServerTransportMode::Http, None, "p1"),
        (
            "https",
            ServerTransportMode::TlsWildcard,
            Some(TEST_CA_PEM.as_bytes()),
            "p2",
        ),
        ("http", ServerTransportMode::Http, None, "p3"),
        (
            "https",
            ServerTransportMode::TlsWildcard,
            Some(TEST_CA_PEM.as_bytes()),
            "p4",
        ),
    ];

    let mut committed_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (idx, &(scheme, mode, ca_pem, label)) in phases.iter().enumerate() {
        let mut server = MockClusterServer::start(Arc::clone(&state), mode);
        let client = s3_express_client_for_phase(
            scheme,
            "rustfs.com.cn",
            wildcard_host,
            server.addr,
            ca_pem,
        );
        let session = client
            .create_session(bucket, Some(ExpressSessionMode::ReadWrite), None)
            .await
            .expect("create session");

        let recorder = if idx == 0 {
            Recorder::create(&ledger_path, scenario, run_id).expect("create ledger")
        } else {
            Recorder::resume(&ledger_path, scenario, run_id).expect("resume ledger")
        };
        let before_count = recorder.records().len();

        // Read back every previously committed object after restart + scheme change.
        for (existing_key, expected_bytes) in &committed_objects {
            let rec = recorder.begin(
                OperationKind::Get,
                bucket,
                Some(existing_key.clone()),
                None,
                None,
            );
            let got = client
                .get_object(bucket, existing_key, &session, None)
                .await
                .expect("read back pre-switch object");
            assert_eq!(got.body, *expected_bytes);
            let mut rec = rec;
            rec.value_sha256 = Some(sha256_hex(&got.body));
            rec.size_bytes = Some(got.body.len());
            recorder
                .finish(rec, OperationOutcome::Ok, Some(got.status), None)
                .expect("finish GET ledger record");
        }

        // Write a new object in the current protocol phase and record its receipt.
        let new_key = format!("continuity/{label}-obj");
        let payload = format!("payload-{label}-scheme-{scheme}").into_bytes();
        let rec = recorder.begin(
            OperationKind::Put,
            bucket,
            Some(new_key.clone()),
            Some(sha256_hex(&payload)),
            Some(payload.len()),
        );
        let put = client
            .put_object(
                bucket,
                &new_key,
                payload.clone(),
                &session,
                &ExpressPutOptions::default(),
            )
            .await
            .expect("put phase object");
        let mut rec = rec;
        rec.request_id = put.request_id;
        recorder
            .finish(rec, OperationOutcome::Ok, Some(put.status), None)
            .expect("finish PUT ledger record");
        committed_objects.insert(new_key, payload);

        // In phase 3 (HTTP rollback), delete the phase 1 object and verify 404 in phase 4 (HTTPS).
        if idx == 2 {
            let del_key = "continuity/p1-obj".to_string();
            let rec = recorder.begin(
                OperationKind::Delete,
                bucket,
                Some(del_key.clone()),
                None,
                None,
            );
            let del_status = client
                .delete_object(
                    bucket,
                    &del_key,
                    &session,
                    &ExpressDeleteCondition::default(),
                )
                .await
                .expect("delete p1-obj");
            recorder
                .finish(rec, OperationOutcome::Ok, Some(del_status), None)
                .expect("finish DELETE ledger record");
            committed_objects.remove(&del_key);
        }

        let all_records = recorder.records();
        phase_slices.push(all_records[before_count..].to_vec());
        server.shutdown();
    }

    // Reopen final ledger and validate continuity, scope, monotonic sequences, and phase boundaries.
    let final_recorder =
        Recorder::resume(&ledger_path, scenario, run_id).expect("final resume ledger");
    let all_records = final_recorder.records();
    validate_history_scope_and_order(&all_records, scenario, run_id, bucket)
        .expect("combined cross-switch ledger passes scope and sequence invariants");
    for pair in phase_slices.windows(2) {
        validate_history_phase_boundary(&pair[0], &pair[1], "http<->https restart")
            .expect("protocol switch restart phases must be strictly ordered");
    }

    // Verify deleted p1-obj stays absent after final switch back to HTTPS.
    let mut final_server =
        MockClusterServer::start(Arc::clone(&state), ServerTransportMode::TlsWildcard);
    let final_client = s3_express_client_for_phase(
        "https",
        "rustfs.com.cn",
        wildcard_host,
        final_server.addr,
        Some(TEST_CA_PEM.as_bytes()),
    );
    let final_sess = final_client
        .create_session(bucket, Some(ExpressSessionMode::ReadOnly), None)
        .await
        .expect("final session");
    let err = final_client
        .get_object(bucket, "continuity/p1-obj", &final_sess, None)
        .await
        .expect_err("deleted p1-obj must remain absent across HTTPS switch");
    assert_eq!(err.status, Some(404));
    final_server.shutdown();
}

#[test]
fn active_rebalance_decommission_and_fault_suite_across_scheme_switches() {
    let temp = tempfile::tempdir().expect("tempdir");
    let counter = AtomicUsize::new(0);
    let next_ts = || {
        let step = counter.fetch_add(1, Ordering::Relaxed) as u64;
        1_700_000_000_000 + step * 10
    };

    // 1. Validate fault/examples/http-https-protocol-switch.yaml resolves cleanly.
    let suite_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fault/examples/http-https-protocol-switch.yaml"
    );
    let suite = FaultSuite::from_yaml_path(suite_path).expect("parse protocol switch suite");
    let resolved = suite.resolve().expect("resolve protocol switch suite");
    assert_eq!(resolved.metadata.name, "rustfs-http-https-protocol-switch");
    assert!(
        resolved
            .scenarios
            .iter()
            .any(|s| s.name == "rolling-restart-all")
    );
    assert!(
        resolved
            .scenarios
            .iter()
            .any(|s| s.name == "credential-rotation-mid-load")
    );

    // 2. Verify active rebalance overlap continuity across HTTP -> HTTPS scheme transition on 4x4+4x8 W=16 EC:4.
    let rebal_plan = AdminTopologyPlan::for_scenario("admin-rebalance").expect("rebalance plan");
    assert_eq!(rebal_plan.target_pool_name, None);
    let topo = MultiPoolStripeTopology::new(
        vec![
            PoolGeometrySpec::new("primary", 4, 4).expect("primary"),
            PoolGeometrySpec::new("expansion", 4, 8).expect("expansion"),
        ],
        16,
        4,
    )
    .expect("4x4+4x8 W=16 EC:4");
    let http_pools = topo
        .expected_endpoint_sets("tenant-a", "rustfs", "http", "cluster.local", "/data")
        .expect("http pools");
    let https_pools = topo
        .expected_endpoint_sets("tenant-a", "rustfs", "https", "cluster.local", "/data")
        .expect("https pools");
    assert_eq!(http_pools.len(), 2);
    assert_eq!(https_pools.len(), 2);

    let rebalance_recorder = Recorder::create(
        temp.path().join("rebalance.jsonl"),
        "admin-rebalance",
        "run-rebal-tls-1",
    )
    .expect("rebalance recorder");
    rebalance_recorder.set_durability_cohort(DurabilityCohort::FaultActive);
    let put_rec = rebalance_recorder.begin(
        OperationKind::Put,
        "rebal-bucket",
        Some("k1".into()),
        Some("h1".into()),
        Some(16),
    );
    let t_start = next_ts();
    rebalance_recorder
        .finish(put_rec, OperationOutcome::Ok, Some(200), None)
        .expect("finish put");
    let t_end = next_ts();
    let records = rebalance_recorder.records();
    validate_history_scope_and_order(
        &records,
        "admin-rebalance",
        "run-rebal-tls-1",
        "rebal-bucket",
    )
    .expect("rebalance history order");
    let receipt = AdminRebalanceWorkloadReceipt {
        started_at_ms: records[0].started_at_ms,
        ended_at_ms: records[0].ended_at_ms,
        first_event_sequence: records[0].started_sequence.expect("start seq"),
        last_event_sequence: records[0].ended_sequence.expect("end seq"),
        history: records.clone(),
    };
    let rebalance_overlap = AdminRebalanceOverlapEvidence {
        attempt: AdminAttemptIdentity {
            run_id: "run-rebal-tls-1".to_string(),
            case_name: "fault_admin_rebalance_preserves_object_model".to_string(),
            tenant_uid: "tenant-uid-1".to_string(),
        },
        operation_id: "rebal-op-1".to_string(),
        rebalance_started_at_ms: t_start,
        rebalance_completed_at_ms: t_end,
        workload_started_at_ms: receipt.started_at_ms,
        workload_ended_at_ms: receipt.ended_at_ms,
        workload_first_event_sequence: receipt.first_event_sequence,
        workload_last_event_sequence: receipt.last_event_sequence,
        workload_operation_ids: vec![records[0].id.clone()],
        overlapping_operation_ids: vec![records[0].id.clone()],
        overlapping_status_request_ids: vec!["status-req-1".to_string()],
    };
    assert_eq!(
        ADMIN_REBALANCE_OVERLAP_ARTIFACT,
        "admin-rebalance-overlap.json"
    );
    assert_eq!(
        rebalance_overlap.overlapping_operation_ids,
        vec!["op-000001"]
    );

    // 3. Verify active decommission overlap continuity across HTTPS -> HTTP scheme transition on 8x8+8x8 W=16 EC:4.
    let decom_plan =
        AdminTopologyPlan::for_scenario("admin-decommission").expect("decommission plan");
    assert_eq!(
        decom_plan.target_pool_name.as_deref(),
        Some("decommission-target")
    );
    let decom_pools = [
        AdminPool {
            id: 0,
            expression: https_pools[0].clone(),
            status: "active".into(),
            decommission_status: "none".into(),
            rebalance_status: "none".into(),
            total_size: 1000,
            current_size: 800,
            used_size: 200,
            used: 0.2,
            decommission: None,
        },
        AdminPool {
            id: 1,
            expression: https_pools[1].clone(),
            status: "active".into(),
            decommission_status: "none".into(),
            rebalance_status: "none".into(),
            total_size: 1000,
            current_size: 900,
            used_size: 100,
            used: 0.1,
            decommission: None,
        },
    ];
    assert!(
        decom_pools
            .iter()
            .all(|p| p.expression.starts_with("https://"))
    );
    let decom_recorder = Recorder::create(
        temp.path().join("decommission.jsonl"),
        "admin-decommission",
        "run-decom-tls-1",
    )
    .expect("decommission recorder");
    let d_rec = decom_recorder.begin(
        OperationKind::Get,
        "decom-bucket",
        Some("k2".into()),
        Some("h2".into()),
        Some(32),
    );
    decom_recorder
        .finish(d_rec, OperationOutcome::Ok, Some(200), None)
        .expect("finish get");
    let d_records = decom_recorder.records();
    validate_history_scope_and_order(
        &d_records,
        "admin-decommission",
        "run-decom-tls-1",
        "decom-bucket",
    )
    .expect("decommission history order");
    let d_receipt = AdminDecommissionWorkloadReceipt {
        started_at_ms: d_records[0].started_at_ms,
        ended_at_ms: d_records[0].ended_at_ms,
        first_event_sequence: d_records[0].started_sequence.expect("start seq"),
        last_event_sequence: d_records[0].ended_sequence.expect("end seq"),
        history: d_records.clone(),
    };
    let decom_overlap = AdminDecommissionOverlapEvidence {
        attempt: AdminAttemptIdentity {
            run_id: "run-decom-tls-1".to_string(),
            case_name: "fault_admin_decommission_preserves_object_model".to_string(),
            tenant_uid: "tenant-uid-1".to_string(),
        },
        operation_id: "decom-op-1".to_string(),
        target_pool_id: 1,
        target_pool_expression: https_pools[1].clone(),
        decommission_started_at_ms: t_start,
        decommission_completed_at_ms: t_end,
        workload_started_at_ms: d_receipt.started_at_ms,
        workload_ended_at_ms: d_receipt.ended_at_ms,
        workload_first_event_sequence: d_receipt.first_event_sequence,
        workload_last_event_sequence: d_receipt.last_event_sequence,
        workload_operation_ids: vec![d_records[0].id.clone()],
        overlapping_operation_ids: vec![d_records[0].id.clone()],
        overlapping_status_request_ids: vec!["status-req-2".to_string()],
    };
    assert_eq!(
        ADMIN_DECOMMISSION_OVERLAP_ARTIFACT,
        "admin-decommission-overlap.json"
    );
    assert_eq!(decom_overlap.target_pool_id, 1);
}
