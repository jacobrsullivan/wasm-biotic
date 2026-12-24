use super::*;

use crate::http_transport::{
    HttpCredentialBindingV1, HttpCredentialPlacementV1, HttpCtConstraintsV2, HttpDnsConstraintsV1,
    HttpDnsPolicyV1, HttpOperatorCapacity, HttpOriginV1, HttpOriginV2, HttpRedirectPolicyV1,
    HttpRequestHeaderConstraintsV1, HttpResponseHeaderConstraintsV1, HttpTlsConstraintsV1,
    HttpTlsConstraintsV2, HttpTlsVersionV1, HttpTransportConstraintsV1, HttpTransportConstraintsV2,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

static NEXT_HTTP_TEMP: AtomicUsize = AtomicUsize::new(0);

struct HttpTestDirectory {
    root: PathBuf,
    state: PathBuf,
    materials: PathBuf,
}

impl HttpTestDirectory {
    fn new(name: &str, trust_root: &[u8]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "wasm-biotic-http-{name}-{}-{}",
            std::process::id(),
            NEXT_HTTP_TEMP.fetch_add(1, Ordering::SeqCst)
        ));
        let state = root.join("state");
        let materials = root.join("materials");
        let tls_roots = materials.join("tls-roots");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&tls_roots).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&materials, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&tls_roots, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let trust_path = tls_roots.join("test.der");
        fs::write(&trust_path, trust_root).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            root,
            state,
            materials,
        }
    }
}

impl Drop for HttpTestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct LocalTlsServer {
    port: u16,
    certificate: Vec<u8>,
    captured: Arc<Mutex<Vec<u8>>>,
    dispatches: Arc<AtomicUsize>,
    worker: Option<thread::JoinHandle<()>>,
}

impl LocalTlsServer {
    fn one(response_body: Vec<u8>) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let certificate = certified.cert.der().to_vec();
        let private_key = certified.signing_key.serialize_der();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key)),
            )
            .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let dispatches = Arc::new(AtomicUsize::new(0));
        let captured_worker = captured.clone();
        let dispatches_worker = dispatches.clone();
        let worker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            dispatches_worker.fetch_add(1, Ordering::SeqCst);
            serve_one_tls(socket, Arc::new(config), &response_body, &captured_worker);
        });
        Self {
            port,
            certificate,
            captured,
            dispatches,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.worker.take().unwrap().join().unwrap();
        self.captured.lock().unwrap().clone()
    }
}

fn serve_one_tls(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    response_body: &[u8],
    captured: &Mutex<Vec<u8>>,
) {
    let connection = rustls::ServerConnection::new(config).unwrap();
    let mut stream = rustls::StreamOwned::new(connection, socket);
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    *captured.lock().unwrap() = request;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    )
    .unwrap();
    stream.write_all(response_body).unwrap();
    stream.flush().unwrap();
}

fn operator(port: u16, credential_handles: Vec<String>) -> HttpOperatorCapacity {
    HttpOperatorCapacity {
        enabled: true,
        allowed_origins: vec![format!("https://127.0.0.1:{port}")],
        allowed_methods: vec!["get".to_string()],
        allowed_request_headers: if credential_handles.is_empty() {
            Vec::new()
        } else {
            vec!["authorization".to_string()]
        },
        allowed_response_headers: vec!["content-type".to_string()],
        allowed_cidrs: vec!["127.0.0.0/8".to_string()],
        credential_handles,
        max_url_bytes: 2048,
        max_request_body_bytes: 1024,
        max_response_body_bytes: 1024,
        max_request_header_count: 8,
        max_request_header_bytes: 4096,
        max_response_header_count: 8,
        max_response_header_bytes: 4096,
        max_timeout_ms: 2_000,
        max_concurrency: 2,
        max_requests_per_hour: None,
        max_total_bytes_per_hour: None,
    }
}

fn constraints(
    port: u16,
    certificate: &[u8],
    credential_bindings: Vec<HttpCredentialBindingV1>,
) -> HttpTransportConstraintsV1 {
    HttpTransportConstraintsV1 {
        schema: bounded_http::HTTP_CONSTRAINT_SCHEMA_V1.to_string(),
        origins: vec![HttpOriginV1 {
            id: "local-test".to_string(),
            scheme: "https".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            path_prefixes: vec!["/api".to_string()],
            dns: HttpDnsConstraintsV1 {
                policy: HttpDnsPolicyV1::ExactCidrs,
                cidrs: vec!["127.0.0.0/8".to_string()],
            },
            tls: HttpTlsConstraintsV1 {
                minimum_version: HttpTlsVersionV1::Tls13,
                server_name: "127.0.0.1".to_string(),
                peer_spki_sha256: vec![bounded_http::certificate_spki_sha256(certificate).unwrap()],
            },
        }],
        methods: vec!["get".to_string()],
        request_headers: HttpRequestHeaderConstraintsV1 {
            allowed_names: if credential_bindings.is_empty() {
                Vec::new()
            } else {
                vec!["authorization".to_string()]
            },
            max_count: 8,
            max_total_bytes: 4096,
        },
        response_headers: HttpResponseHeaderConstraintsV1 {
            exposed_names: vec!["content-type".to_string()],
            max_count: 8,
            max_total_bytes: 4096,
        },
        max_url_bytes: 2048,
        max_request_body_bytes: 1024,
        max_response_body_bytes: 1024,
        max_timeout_ms: 2_000,
        max_concurrency: 2,
        redirects: HttpRedirectPolicyV1::Deny,
        credential_bindings,
    }
}

fn config(operator: HttpOperatorCapacity) -> LocalConfig {
    LocalConfig {
        http_transport: Some(operator),
        ..LocalConfig::default()
    }
}

fn authority(constraint_digest: Sha256Digest) -> HttpAuthority {
    HttpAuthority {
        graph_manifest_digest: Sha256Digest::from_bytes(b"graph-a"),
        principal_seed: Sha256Digest::from_bytes(b"principal-a"),
        alias: "wasm-biotic:factory/host-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@0.1.0".to_string(),
        constraint_digest,
    }
}

fn request(port: u16) -> http_transport::Request {
    http_transport::Request {
        request_id: "request-1".to_string(),
        method: http_transport::Method::Get,
        url: format!("https://127.0.0.1:{port}/api"),
        headers: Vec::new(),
        body: None,
        timeout_ms: 2_000,
        idempotency_key: digest_value(Sha256Digest::from_bytes(b"idempotency-1")),
        credential_handle: None,
    }
}

fn await_response(
    mechanisms: &LocalMechanisms,
    operation: &str,
    authority: &HttpAuthority,
) -> http_transport::Response {
    for _ in 0..200 {
        match mechanisms.poll_http_for_authority(operation, authority) {
            Ok(Some(response)) => return response,
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(error) => panic!("unexpected HTTP failure: {}", error.code),
        }
    }
    panic!("HTTP operation did not complete")
}

#[test]
fn production_tls_dispatch_is_durable_owned_and_replayed_without_resend() {
    let server = LocalTlsServer::one(b"bounded-response".to_vec());
    let server_port = server.port;
    let directory = HttpTestDirectory::new("dispatch", &server.certificate);
    let mut capacity = operator(server.port, Vec::new());
    // The signed document is an authority ceiling, not a demand that the
    // operator expose every permitted byte.  Exercise a materially narrower
    // local capacity and prove that the operational intersection still runs.
    capacity.allowed_response_headers.clear();
    capacity.max_url_bytes = 256;
    capacity.max_request_body_bytes = 64;
    capacity.max_response_body_bytes = 64;
    capacity.max_request_header_count = 2;
    capacity.max_request_header_bytes = 512;
    capacity.max_response_header_count = 4;
    capacity.max_response_header_bytes = 512;
    capacity.max_timeout_ms = 1_000;
    capacity.max_concurrency = 1;
    let mechanisms = LocalMechanisms::open_with_http_materials(
        &directory.state,
        config(capacity.clone()),
        &directory.materials,
    )
    .unwrap();
    assert!(
        LocalMechanisms::open_with_http_materials(
            &directory.state,
            config(capacity),
            &directory.materials,
        )
        .is_err(),
        "HTTP dispatch lease must be process-exclusive"
    );
    let constraint_bytes =
        crate::canonical_json_bytes(&constraints(server.port, &server.certificate, Vec::new()))
            .unwrap();
    let constraint = mechanisms
        .put_blob("application/json".to_string(), constraint_bytes)
        .unwrap();
    let authority = authority(validate_digest(&constraint.content_digest).unwrap());
    let mut request = request(server.port);
    request.timeout_ms = 1_000;
    let operation = mechanisms
        .start_http_for_authority(request.clone(), authority.clone())
        .unwrap();
    let response = await_response(&mechanisms, &operation, &authority);
    assert_eq!(response.status, 200);
    assert_eq!(
        mechanisms.get_blob(response.body.clone().unwrap()).unwrap(),
        b"bounded-response"
    );
    assert_eq!(
        validate_digest(&response.receipt.executor_digest).unwrap(),
        crate::compiled_native_tcb_inventory_digest()
    );
    let dispatches = server.dispatches.clone();
    let captured = server.finish();
    assert!(
        captured.starts_with(b"GET /api HTTP/1.1\r\n"),
        "captured request: {}",
        String::from_utf8_lossy(&captured)
    );
    assert!(
        !String::from_utf8_lossy(&captured)
            .to_ascii_lowercase()
            .contains("\r\naccept:"),
        "the native adapter must not add a semantic Accept header: {}",
        String::from_utf8_lossy(&captured)
    );
    assert!(response.headers.is_empty());
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    let repeated = mechanisms
        .start_http_for_authority(request.clone(), authority.clone())
        .unwrap();
    assert_eq!(repeated, operation);
    assert_eq!(
        crate::canonical_json_bytes(&await_response(&mechanisms, &operation, &authority).receipt)
            .unwrap(),
        crate::canonical_json_bytes(&response.receipt).unwrap()
    );
    let wrong_graph = HttpAuthority {
        graph_manifest_digest: Sha256Digest::from_bytes(b"graph-b"),
        ..authority.clone()
    };
    assert_eq!(
        mechanisms
            .poll_http_for_authority(&operation, &wrong_graph)
            .unwrap_err()
            .code,
        "not-granted"
    );
    let receipt_before = mechanisms
        .http_transport_receipt(&operation)
        .unwrap()
        .unwrap();
    let receipt_value: serde_json::Value = serde_json::from_slice(&receipt_before).unwrap();
    assert_eq!(
        receipt_value["resolved_address"].as_str(),
        Some(format!("127.0.0.1:{server_port}").as_str())
    );
    assert_eq!(
        receipt_value["owner"]["constraint_digest"].as_str(),
        Some(authority.constraint_digest.to_string().as_str())
    );
    let mut changed_request = request.clone();
    changed_request.request_id = "request-conflict".to_string();
    assert_eq!(
        mechanisms
            .start_http_for_authority(changed_request, authority.clone())
            .unwrap_err()
            .code,
        "idempotency-conflict"
    );
    for wrong_owner in [
        HttpAuthority {
            graph_manifest_digest: Sha256Digest::from_bytes(b"graph-b"),
            ..authority.clone()
        },
        HttpAuthority {
            principal_seed: Sha256Digest::from_bytes(b"principal-b"),
            ..authority.clone()
        },
        HttpAuthority {
            alias: format!("{}-wrong", authority.alias),
            ..authority.clone()
        },
        HttpAuthority {
            constraint_digest: Sha256Digest::from_bytes(b"constraint-b"),
            ..authority.clone()
        },
    ] {
        assert_eq!(
            mechanisms
                .poll_http_for_authority(&operation, &wrong_owner)
                .unwrap_err()
                .code,
            "not-granted"
        );
        assert_eq!(
            mechanisms
                .cancel_http_for_authority(&operation, &wrong_owner)
                .unwrap_err()
                .code,
            "not-granted"
        );
    }
    drop(mechanisms);
    let reopened =
        LocalMechanisms::open_existing_with_http_materials(&directory.state, &directory.materials)
            .unwrap();
    let replayed = reopened
        .start_http_for_authority(request, authority.clone())
        .unwrap();
    assert_eq!(replayed, operation);
    assert_eq!(
        reopened
            .http_transport_receipt(&operation)
            .unwrap()
            .unwrap(),
        receipt_before
    );
    assert!(
        reopened
            .poll_http_for_authority(&operation, &authority)
            .unwrap()
            .is_some()
    );
}

#[test]
fn dispatch_boundary_restart_becomes_indeterminate_and_never_retries() {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let certificate = certified.cert.der().to_vec();
    let unused = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let directory = HttpTestDirectory::new("restart", &certificate);
    let faults = DurabilityFaultController::default();
    faults.arm(
        DurabilityFaultPoint::BeforeHttpSocketDispatch,
        "http-dispatch",
    );
    let mechanisms = LocalMechanisms::open_with_http_fault_injection(
        &directory.state,
        config(operator(port, Vec::new())),
        &directory.materials,
        Arc::new(SystemTimeSource),
        faults.clone(),
    )
    .unwrap();
    let constraint_bytes =
        crate::canonical_json_bytes(&constraints(port, &certificate, Vec::new())).unwrap();
    let constraint = mechanisms
        .put_blob("application/json".to_string(), constraint_bytes)
        .unwrap();
    let authority = authority(validate_digest(&constraint.content_digest).unwrap());
    let request = request(port);
    let operation = mechanisms
        .start_http_for_authority(request.clone(), authority.clone())
        .unwrap();
    for _ in 0..200 {
        if !faults.fired().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(faults.fired().len(), 1);
    drop(mechanisms);
    let reopened = loop {
        match LocalMechanisms::open_existing_with_http_materials(
            &directory.state,
            &directory.materials,
        ) {
            Ok(mechanisms) => break mechanisms,
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    };
    assert_eq!(
        reopened
            .poll_http_for_authority(&operation, &authority)
            .unwrap_err()
            .code,
        "transport-outcome-unknown"
    );
    assert_eq!(
        reopened
            .start_http_for_authority(request, authority.clone())
            .unwrap(),
        operation
    );
    assert_eq!(
        reopened
            .poll_http_for_authority(&operation, &authority)
            .unwrap_err()
            .code,
        "transport-outcome-unknown"
    );
}

#[test]
fn prepared_operation_can_only_be_cancelled_before_dispatch() {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let certificate = certified.cert.der().to_vec();
    let unused = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let directory = HttpTestDirectory::new("cancel", &certificate);
    let faults = DurabilityFaultController::default();
    faults.arm(
        DurabilityFaultPoint::BeforeHttpDispatchRecord,
        "http-dispatch",
    );
    let mechanisms = LocalMechanisms::open_with_http_fault_injection(
        &directory.state,
        config(operator(port, Vec::new())),
        &directory.materials,
        Arc::new(SystemTimeSource),
        faults.clone(),
    )
    .unwrap();
    let constraint = mechanisms
        .put_blob(
            "application/json".to_string(),
            crate::canonical_json_bytes(&constraints(port, &certificate, Vec::new())).unwrap(),
        )
        .unwrap();
    let authority = authority(validate_digest(&constraint.content_digest).unwrap());
    let operation = mechanisms
        .start_http_for_authority(request(port), authority.clone())
        .unwrap();
    for _ in 0..200 {
        if !faults.fired().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        mechanisms
            .cancel_http_for_authority(&operation, &authority)
            .unwrap()
    );
    assert_eq!(
        mechanisms
            .poll_http_for_authority(&operation, &authority)
            .unwrap_err()
            .code,
        "cancelled-before-dispatch"
    );
    assert!(
        !mechanisms
            .cancel_http_for_authority(&operation, &authority)
            .unwrap()
    );
}

#[test]
fn credential_is_injected_only_after_authorization_and_reflection_never_persists() {
    let secret = b"operator-secret-0123456789".to_vec();
    let server = LocalTlsServer::one(secret.clone());
    let directory = HttpTestDirectory::new("credential", &server.certificate);
    let credentials = directory.materials.join("credentials");
    fs::create_dir_all(&credentials).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
    let credential_path = credentials.join("delivery-token");
    fs::write(&credential_path, &secret).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&credential_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mechanisms = LocalMechanisms::open_with_http_materials(
        &directory.state,
        config(operator(server.port, vec!["delivery-token".to_string()])),
        &directory.materials,
    )
    .unwrap();
    let binding = HttpCredentialBindingV1 {
        handle: "delivery-token".to_string(),
        origin_id: "local-test".to_string(),
        header_name: "authorization".to_string(),
        value_prefix: "Bearer ".to_string(),
        placement: HttpCredentialPlacementV1::AppendToHeaderValue,
    };
    let constraint = mechanisms
        .put_blob(
            "application/json".to_string(),
            crate::canonical_json_bytes(&constraints(
                server.port,
                &server.certificate,
                vec![binding],
            ))
            .unwrap(),
        )
        .unwrap();
    let authority = authority(validate_digest(&constraint.content_digest).unwrap());
    let mut request = request(server.port);
    request.headers.push(http_transport::Header {
        name: "authorization".to_string(),
        value: b"Bearer ".to_vec(),
    });
    request.credential_handle = Some("delivery-token".to_string());
    let operation = mechanisms
        .start_http_for_authority(request, authority.clone())
        .unwrap();
    let failure = loop {
        match mechanisms.poll_http_for_authority(&operation, &authority) {
            Err(failure) => break failure,
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Ok(Some(_)) => panic!("reflected credential response was exposed"),
        }
    };
    assert_eq!(failure.code, "transport-outcome-unknown");
    let captured = server.finish();
    let expected = [b"authorization: Bearer ".as_slice(), secret.as_slice()].concat();
    assert!(
        captured
            .windows(expected.len())
            .any(|window| window == expected)
    );
    let durable = fs::read(directory.state.join(STATE_FILE)).unwrap();
    assert!(!durable.windows(secret.len()).any(|window| window == secret));
    let receipt = mechanisms
        .http_transport_receipt(&operation)
        .unwrap()
        .unwrap();
    assert!(!receipt.windows(secret.len()).any(|window| window == secret));
}

fn encode_rfc6962_sct_inner_der_octets(scts: &[([u8; 32], u64)]) -> Vec<u8> {
    let mut list_items = Vec::new();
    for (log_id, timestamp_ms) in scts {
        let fake_sig = [0x30_u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let mut sct = Vec::with_capacity(47 + fake_sig.len());
        sct.push(0x00); // v1
        sct.extend_from_slice(log_id);
        sct.extend_from_slice(&timestamp_ms.to_be_bytes());
        sct.extend_from_slice(&0_u16.to_be_bytes()); // extensions len = 0
        sct.push(0x04); // sha256
        sct.push(0x03); // ecdsa
        sct.extend_from_slice(&(fake_sig.len() as u16).to_be_bytes());
        sct.extend_from_slice(&fake_sig);
        list_items.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        list_items.extend_from_slice(&sct);
    }
    let mut tls_list = Vec::with_capacity(2 + list_items.len());
    tls_list.extend_from_slice(&(list_items.len() as u16).to_be_bytes());
    tls_list.extend_from_slice(&list_items);

    // Wrap TLS SignedCertificateTimestampList in an inner ASN.1 OCTET STRING per RFC 6962 §3.3.
    let mut der = Vec::with_capacity(4 + tls_list.len());
    der.push(0x04);
    let len = tls_list.len();
    if len < 128 {
        der.push(len as u8);
    } else if len <= 0xff {
        der.push(0x81);
        der.push(len as u8);
    } else {
        der.push(0x82);
        der.push((len >> 8) as u8);
        der.push(len as u8);
    }
    der.extend_from_slice(&tls_list);
    der
}

fn spawn_chain_tls_server_on_listener(
    listener: TcpListener,
    cert_chain_ders: Vec<Vec<u8>>,
    leaf_key_der: Vec<u8>,
    response_body: Vec<u8>,
) -> thread::JoinHandle<Vec<u8>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain_ders
                .into_iter()
                .map(CertificateDer::from)
                .collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der)),
        )
        .unwrap();
    thread::spawn(move || {
        let captured = Mutex::new(Vec::new());
        if let Ok((socket, _)) = listener.accept() {
            let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut req_buf = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&chunk[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                response_body.len()
                            );
                            let _ = stream.write_all(&response_body);
                            let _ = stream.flush();
                            break;
                        }
                    }
                }
            }
            *captured.lock().unwrap() = req_buf;
        }
        captured.into_inner().unwrap()
    })
}

#[test]
fn r17_v2_ca_chain_and_ct_sct_survives_leaf_key_rotation_and_rejects_rogue_ca_or_bad_scts() {
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "R17 Test Root CA");
    root_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_der = root_cert.der().to_vec();
    let root_issuer = rcgen::Issuer::new(root_params, root_key);

    // Pinned Intermediate CA
    let int_key = rcgen::KeyPair::generate().unwrap();
    let mut int_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    int_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "R17 Pinned Intermediate CA");
    int_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let int_cert = int_params.signed_by(&int_key, &root_issuer).unwrap();
    let int_der = int_cert.der().to_vec();
    let int_spki = bounded_http::certificate_spki_sha256(&int_der).unwrap();
    let int_issuer = rcgen::Issuer::new(int_params, int_key);

    // Rogue Intermediate CA (also signed by Root CA, but NOT in issuer_spki_sha256!)
    let rogue_int_key = rcgen::KeyPair::generate().unwrap();
    let mut rogue_int_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    rogue_int_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    rogue_int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "R17 Rogue Intermediate CA");
    rogue_int_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let rogue_int_cert = rogue_int_params
        .signed_by(&rogue_int_key, &root_issuer)
        .unwrap();
    let rogue_int_der = rogue_int_cert.der().to_vec();
    let rogue_int_issuer = rcgen::Issuer::new(rogue_int_params, rogue_int_key);

    let log_alpha_raw = [0x11_u8; 32];
    let log_beta_raw = [0x22_u8; 32];
    let log_untrusted_a = [0x88_u8; 32];
    let log_untrusted_b = [0x99_u8; 32];
    let mut trusted_logs = vec![
        Sha256Digest::from_raw_bytes(log_alpha_raw),
        Sha256Digest::from_raw_bytes(log_beta_raw),
    ];
    trusted_logs.sort();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let issue_leaf = |cn: &str,
                      issuer: &rcgen::Issuer<'_, rcgen::KeyPair>,
                      scts: Option<&[([u8; 32], u64)]>|
     -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if let Some(sct_entries) = scts {
            let ext_bytes = encode_rfc6962_sct_inner_der_octets(sct_entries);
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
                    ext_bytes,
                ));
        }
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    };

    let (leaf_a_der, leaf_a_key) = issue_leaf(
        "leaf-a",
        &int_issuer,
        Some(&[
            (log_alpha_raw, now_ms - 5_000),
            (log_beta_raw, now_ms - 4_000),
        ]),
    );
    let (leaf_b_der, leaf_b_key) = issue_leaf(
        "leaf-b-rotated",
        &int_issuer,
        Some(&[
            (log_alpha_raw, now_ms - 2_000),
            (log_beta_raw, now_ms - 1_000),
        ]),
    );
    assert_ne!(
        bounded_http::certificate_spki_sha256(&leaf_a_der).unwrap(),
        bounded_http::certificate_spki_sha256(&leaf_b_der).unwrap(),
        "rotated leaf certificates must have distinct SPKIs"
    );

    let probe_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = probe_listener.local_addr().unwrap().port();

    let directory = HttpTestDirectory::new("r17-v2-rotation", &root_der);
    let secret = b"r17-non-exportable-secret-token-9981";
    let creds_dir = directory.materials.join("credentials");
    fs::create_dir_all(&creds_dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let secret_path = creds_dir.join("rot-token");
    fs::write(&secret_path, secret).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mechanisms = LocalMechanisms::open_with_http_materials(
        &directory.state,
        config(operator(port, vec!["rot-token".to_string()])),
        &directory.materials,
    )
    .unwrap();

    let v2_constraints = HttpTransportConstraintsV2 {
        schema: bounded_http::HTTP_CONSTRAINT_SCHEMA_V2.to_string(),
        origins: vec![HttpOriginV2 {
            id: "local-v2".to_string(),
            scheme: "https".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            path_prefixes: vec!["/api".to_string()],
            dns: HttpDnsConstraintsV1 {
                policy: HttpDnsPolicyV1::ExactCidrs,
                cidrs: vec!["127.0.0.0/8".to_string()],
            },
            tls: HttpTlsConstraintsV2 {
                minimum_version: HttpTlsVersionV1::Tls13,
                server_name: "127.0.0.1".to_string(),
                leaf_spki_sha256: Vec::new(),
                issuer_spki_sha256: vec![int_spki],
                certificate_transparency: Some(HttpCtConstraintsV2 {
                    require_embedded_scts: true,
                    min_distinct_logs: 2,
                    trusted_log_ids_sha256: trusted_logs,
                }),
            },
        }],
        methods: vec!["get".to_string()],
        request_headers: HttpRequestHeaderConstraintsV1 {
            allowed_names: vec!["authorization".to_string()],
            max_count: 8,
            max_total_bytes: 4096,
        },
        response_headers: HttpResponseHeaderConstraintsV1 {
            exposed_names: vec!["content-type".to_string()],
            max_count: 8,
            max_total_bytes: 4096,
        },
        max_url_bytes: 2048,
        max_request_body_bytes: 1024,
        max_response_body_bytes: 1024,
        max_timeout_ms: 2_000,
        max_concurrency: 2,
        redirects: HttpRedirectPolicyV1::Deny,
        credential_bindings: vec![HttpCredentialBindingV1 {
            handle: "rot-token".to_string(),
            origin_id: "local-v2".to_string(),
            header_name: "authorization".to_string(),
            value_prefix: "Bearer ".to_string(),
            placement: HttpCredentialPlacementV1::AppendToHeaderValue,
        }],
    };
    let v2_bytes = crate::canonical_json_bytes(&v2_constraints).unwrap();
    let v2_ref = mechanisms
        .put_blob("application/json".to_string(), v2_bytes)
        .unwrap();
    let auth = authority(validate_digest(&v2_ref.content_digest).unwrap());

    let make_req = |idx: u32| {
        let mut r = request(port);
        r.request_id = format!("rot-req-{idx}");
        r.idempotency_key = digest_value(Sha256Digest::from_bytes(
            format!("rot-idem-{idx}").as_bytes(),
        ));
        r.headers.push(http_transport::Header {
            name: "authorization".to_string(),
            value: b"Bearer ".to_vec(),
        });
        r.credential_handle = Some("rot-token".to_string());
        r
    };

    // 1. Leaf_A succeeds under CA-chain + 2 distinct CT-SCTs with zero leaf pins!
    let h1 = spawn_chain_tls_server_on_listener(
        probe_listener,
        vec![leaf_a_der, int_der.clone()],
        leaf_a_key,
        b"epoch-a-ok".to_vec(),
    );
    let op1 = mechanisms
        .start_http_for_authority(make_req(1), auth.clone())
        .unwrap();
    let resp1 = await_response(&mechanisms, &op1, &auth);
    assert_eq!(resp1.status, 200);
    assert_eq!(
        mechanisms.get_blob(resp1.body.unwrap()).unwrap(),
        b"epoch-a-ok"
    );
    let _ = h1.join().unwrap();

    // 2. Rotate server to Leaf_B (new keypair, distinct SPKI) on same port WITHOUT changing v2 constraint!
    let listener2 = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let h2 = spawn_chain_tls_server_on_listener(
        listener2,
        vec![leaf_b_der, int_der.clone()],
        leaf_b_key,
        b"epoch-b-rotated-ok".to_vec(),
    );
    let op2 = mechanisms
        .start_http_for_authority(make_req(2), auth.clone())
        .unwrap();
    let resp2 = await_response(&mechanisms, &op2, &auth);
    assert_eq!(resp2.status, 200);
    assert_eq!(
        mechanisms.get_blob(resp2.body.unwrap()).unwrap(),
        b"epoch-b-rotated-ok"
    );
    let _ = h2.join().unwrap();

    // 3. Adversarial checks:
    //  (a) Rogue Intermediate CA WITH certificate-stuffing (appending int_der after rogue_int_der!)
    //  (b) Missing SCT extension
    //  (c) Duplicate-log SCTs (2 SCTs from same LogID -> 1 distinct < 2)
    //  (d) Untrusted LogIDs
    let (rogue_leaf, rogue_key) = issue_leaf(
        "rogue-leaf",
        &rogue_int_issuer,
        Some(&[
            (log_alpha_raw, now_ms - 1_000),
            (log_beta_raw, now_ms - 500),
        ]),
    );
    let (no_sct_leaf, no_sct_key) = issue_leaf("no-sct-leaf", &int_issuer, None);
    let (dup_sct_leaf, dup_sct_key) = issue_leaf(
        "dup-sct-leaf",
        &int_issuer,
        Some(&[
            (log_alpha_raw, now_ms - 1_000),
            (log_alpha_raw, now_ms - 500),
        ]),
    );
    let (untrusted_sct_leaf, untrusted_sct_key) = issue_leaf(
        "untrusted-sct-leaf",
        &int_issuer,
        Some(&[
            (log_untrusted_a, now_ms - 1_000),
            (log_untrusted_b, now_ms - 500),
        ]),
    );

    let bad_cases = [
        (
            "rogue-ca-with-cert-stuffing",
            vec![rogue_leaf, rogue_int_der, int_der.clone()],
            rogue_key,
        ),
        (
            "missing-sct-ext",
            vec![no_sct_leaf, int_der.clone()],
            no_sct_key,
        ),
        (
            "duplicate-log-sct",
            vec![dup_sct_leaf, int_der.clone()],
            dup_sct_key,
        ),
        (
            "untrusted-log-sct",
            vec![untrusted_sct_leaf, int_der],
            untrusted_sct_key,
        ),
    ];

    for (idx, (label, chain, key)) in bad_cases.into_iter().enumerate() {
        let listener_bad = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let h_bad = spawn_chain_tls_server_on_listener(
            listener_bad,
            chain,
            key,
            b"must-not-deliver".to_vec(),
        );
        let op_bad = mechanisms
            .start_http_for_authority(make_req(10 + idx as u32), auth.clone())
            .unwrap();
        let err = loop {
            match mechanisms.poll_http_for_authority(&op_bad, &auth) {
                Err(e) => break e,
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Ok(Some(_)) => panic!("adversarial case {label} unexpectedly succeeded"),
            }
        };
        assert_eq!(err.code, "transport-outcome-unknown", "case {label}");
        let captured = h_bad.join().unwrap();
        assert!(
            !captured.windows(secret.len()).any(|w| w == secret),
            "credential secret leaked during rejected handshake for {label}!"
        );
    }
}

#[test]
fn operator_hourly_http_request_window_blocks_excess_and_recovers_after_one_hour() {
    use std::sync::atomic::AtomicU64;

    struct ManualClock(AtomicU64);
    impl TimeSource for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = cert_params.self_signed(&key_pair).unwrap();
    let dir = HttpTestDirectory::new("hourly-rate-cap", cert.der());

    let mut op_cap = operator(port, Vec::new());
    op_cap.max_requests_per_hour = Some(2);
    let cfg = config(op_cap);

    let clock = Arc::new(ManualClock(AtomicU64::new(10_000_000)));
    let mech = LocalMechanisms::open_with_http_fault_injection(
        &dir.state,
        cfg,
        &dir.materials,
        clock.clone(),
        DurabilityFaultController::default(),
    )
    .unwrap();

    let c_bytes = crate::canonical_json_bytes(&constraints(port, cert.der(), Vec::new())).unwrap();
    let c_blob = mech
        .put_blob("application/json".to_string(), c_bytes)
        .unwrap();
    let c_digest = Sha256Digest::from_bytes(&mech.get_blob(c_blob).unwrap());
    let auth = HttpAuthority {
        graph_manifest_digest: Sha256Digest::from_bytes(b"graph-rate"),
        principal_seed: Sha256Digest::from_bytes(b"seed-rate"),
        alias: "wasm-biotic:factory/host-rate@0.1.0".to_string(),
        constraint_digest: c_digest,
    };

    let make_req = |n: u32| http_transport::Request {
        request_id: format!("rate-req-{n}"),
        idempotency_key: digest_value(Sha256Digest::from_bytes(
            format!("rate-idemp-{n}").as_bytes(),
        )),
        method: http_transport::Method::Get,
        url: format!("https://127.0.0.1:{port}/ping"),
        headers: Vec::new(),
        body: None,
        timeout_ms: 500,
        credential_handle: None,
    };

    let op1 = mech
        .start_http_for_authority(make_req(1), auth.clone())
        .unwrap();
    while matches!(mech.poll_http_for_authority(&op1, &auth), Ok(None)) {
        thread::sleep(Duration::from_millis(5));
    }
    let op2 = mech
        .start_http_for_authority(make_req(2), auth.clone())
        .unwrap();
    while matches!(mech.poll_http_for_authority(&op2, &auth), Ok(None)) {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(mech.http_requests_in_last_hour().unwrap(), 2);

    let err3 = mech
        .start_http_for_authority(make_req(3), auth.clone())
        .expect_err("3rd HTTP request in 1h window must fail closed");
    assert_eq!(err3.code, "limit-exceeded");

    let _ = mech.compact_and_gc_unreferenced_blobs(0).unwrap();
    let err3_after_gc = mech
        .start_http_for_authority(make_req(3), auth.clone())
        .expect_err("GC must not reset <1h rolling HTTP rate window");
    assert_eq!(err3_after_gc.code, "limit-exceeded");

    clock.0.fetch_add(3_600_001, Ordering::SeqCst);
    assert_eq!(mech.http_requests_in_last_hour().unwrap(), 0);
    let _op4 = mech
        .start_http_for_authority(make_req(4), auth)
        .expect("request after 1h rolling window should be admitted");
}
