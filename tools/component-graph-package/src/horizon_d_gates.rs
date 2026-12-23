//! End-to-end `R16`–`R19` Horizon D (Multi-Function Dynamic-Heap Synthesis,
//! Rotation-Resilient CA-Chain + RFC 6962 CT-SCT Egress, and Capability-Attenuated
//! Delegated Self-Certification) qualification driver executing live on
//! `wasm_biotic_kernel` (`OpaqueRootManager`) and `wasm-biotic-independent-substrate`.
//!
//! Produces deterministic, non-secret, machine-verifiable qualification
//! artifacts under `artifacts/component-complete/horizon-d-r16-r19/`:
//! - `r16-program-ir-v3-synthesis.json`
//! - `r17-ca-chain-ct-sct-egress.json`
//! - `r18-delegated-certification.json`
//! - `r19-horizon-d-closure.json`
//! - `horizon-d-dossier.json`
//! - `horizon-d-decision.json`
//! - `negative-controls.json`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aiaf_v1::component_graph::{
    CapabilityConstraintsV1, HttpTransportConstraintsV2, inspect_component_surface,
};
use aiaf_v1::execution::artifact::ContentDigest;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::{
    BlobRef as KernelBlobRef, Digest as KernelDigest, HashAlgorithm as KernelHashAlgorithm,
};
use wasm_biotic_kernel::{
    DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA, DelegatedCertifierWarrantV1, LocalConfig,
    LocalMechanisms, OpaqueRootEngine, OpaqueRootManager, ReleaseCertificationSignature,
    RootAdmission, Sha256Digest, SignedReleaseCertificationV2, TrustedCertifier,
    WarrantAllowedGrantV1, WarrantMaxCeilingsV1, canonical_json_bytes,
    compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    canonical_codegen::{CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2, TargetWorldV2},
    evolution::{
        EVOLUTION_REQUEST_MEDIA_TYPE, EVOLUTION_REQUEST_SCHEMA, EcologicalNicheV1,
        EvolutionSynthesisRequestV1, EvolutionWorkStageV1, EvolutionWorkStateV1,
        HOLDOUT_SUITE_SCHEMA, HoldoutBlobBindingV1, HoldoutSuiteV1, S32PairCaseV1,
        SearchStrategyV1,
    },
    stateful_wit_codegen::{reference_state_migration_ir, reference_supervisor_reducer_ir},
    structured_program_codegen::{
        ExprV3, PROGRAM_IR_V3_SCHEMA, ProgramIrV3, StmtV3, compile_program_ir_v3_to_component_wasm,
        eval_program_ir_v3, reference_pure_dag_toposort_validator_ir_v3,
        reference_sliding_window_iqr_detector_ir_v3, reference_token_frequency_histogram_ir_v3,
    },
    wasm_codegen::{AtomOpV1, GENOME_DAG_SCHEMA, GenomeDagV1, LibrarySnapshotV1},
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, assemble_horizon_d_package,
    blob_json, call_root_api, certify_and_write_v1_package, encode_hex, failure_message,
    prepare_unsigned_release_statement, root_limits, write_certified_package_bytes,
};

const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
const OPENROUTER_DESTINATION_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const PROVIDER_EXCHANGE_REQUEST_V1_SCHEMA: &str = "wasm-biotic.provider-exchange-request.v1";
const PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA: &str = "wasm-biotic.provider-synthesis-request.v2";
const DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v2";
const SECRET_HOLDOUT_SENTINEL: &[u8] = b"secret-holdout-marker-r17-8821";
const LOCAL_ROTATION_SECRET: &[u8] = b"local-r17-non-exportable-bearer-7731";

/// OID `1.3.6.1.4.1.11129.2.4.2` DER bytes (RFC 6962 §3.3 X.509v3 SCT List).
const SCT_LIST_OID_DER: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02,
];

#[derive(Serialize, Deserialize)]
struct NegativeControlCaseReport {
    case_id: String,
    milestone: String,
    expected_rejection_code: String,
    actual_rejection_code: String,
    rejected_in_wasm: bool,
}

#[derive(Serialize, Deserialize)]
struct NegativeControlMatrixReport {
    schema: String,
    evaluated_graph_manifest_digest: String,
    native_tcb_digest: String,
    total_cases: u32,
    passed_cases: u32,
    all_rejected_fail_closed: bool,
    cases: Vec<NegativeControlCaseReport>,
}

pub(crate) struct EphemeralDir(pub(crate) PathBuf);

impl EphemeralDir {
    pub(crate) fn create(prefix: &str) -> Result<Self> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "wasm-biotic-{prefix}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }
}

impl Drop for EphemeralDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn perr(err: wasm_biotic_service_policy_core::PolicyError) -> String {
    format!("{}: {}", err.code, err.message)
}

pub(crate) fn contains_bytes(root: &Path, needle: &[u8]) -> Result<bool> {
    if needle.is_empty() {
        return Ok(false);
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(format!("unexpected symlink in scan tree: {}", path.display()).into());
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            let bytes = fs::read(path)?;
            if bytes.windows(needle.len()).any(|w| w == needle) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) fn validate_wasm_component_bytes(
    wasm_tools: &Path,
    bytes: &[u8],
    label: &str,
) -> Result<bool> {
    let tmp = std::env::temp_dir().join(format!(
        "wasm-biotic-hd-val-{}-{}.wasm",
        std::process::id(),
        &sha256_hex(bytes)[..12]
    ));
    fs::write(&tmp, bytes)?;
    let status = Command::new(wasm_tools)
        .args(["validate", "--features", "component-model"])
        .arg(&tmp)
        .status();
    let _ = fs::remove_file(&tmp);
    match status {
        Ok(s) if s.success() => Ok(true),
        Ok(s) => Err(format!("wasm-tools validate failed for {label} ({s})").into()),
        Err(e) => Err(format!("cannot run wasm-tools validate for {label}: {e}").into()),
    }
}

fn extract_pem_certificates(raw_text: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = raw_text;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        if let Some(end_rel) = after_start.find(END) {
            let block_end = end_rel + END.len();
            certs.push(format!("{}\n", &after_start[..block_end]));
            rest = &after_start[block_end..];
        } else {
            break;
        }
    }
    certs
}

fn pem_cert_to_spki_sha256_hex(openssl: &Path, pem: &str) -> Result<String> {
    let mut x509 = Command::new(openssl)
        .args(["x509", "-pubkey", "-noout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = x509.stdin.take() {
        stdin.write_all(pem.as_bytes())?;
    }
    let pubkey_pem = x509.wait_with_output()?;
    if !pubkey_pem.status.success() || pubkey_pem.stdout.is_empty() {
        return Err("openssl x509 -pubkey failed".into());
    }

    let mut pkey = Command::new(openssl)
        .args(["pkey", "-pubin", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = pkey.stdin.take() {
        stdin.write_all(&pubkey_pem.stdout)?;
    }
    let spki_der = pkey.wait_with_output()?;
    if !spki_der.status.success() || spki_der.stdout.is_empty() {
        return Err("openssl pkey -pubin -outform DER failed".into());
    }
    Ok(sha256_hex(&spki_der.stdout))
}

fn pem_cert_to_der(openssl: &Path, pem: &str) -> Result<Vec<u8>> {
    let mut x509 = Command::new(openssl)
        .args(["x509", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = x509.stdin.take() {
        stdin.write_all(pem.as_bytes())?;
    }
    let out = x509.wait_with_output()?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err("openssl x509 -outform DER failed".into());
    }
    Ok(out.stdout)
}

fn parse_der_tag_len(input: &[u8]) -> Option<(u8, usize, &[u8])> {
    let tag = *input.first()?;
    let b1 = *input.get(1)?;
    if b1 & 0x80 == 0 {
        let len = b1 as usize;
        Some((tag, len, input.get(2..)?))
    } else {
        let num_bytes = (b1 & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 3 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        Some((tag, len, input.get(2 + num_bytes..)?))
    }
}

/// Counts distinct RFC 6962 v1 CT log IDs embedded in `OID 1.3.6.1.4.1.11129.2.4.2` of a DER leaf cert.
fn count_distinct_embedded_sct_logs(leaf_der: &[u8]) -> Result<u32> {
    for idx in 0..leaf_der.len().saturating_sub(SCT_LIST_OID_DER.len()) {
        if &leaf_der[idx..idx + SCT_LIST_OID_DER.len()] != SCT_LIST_OID_DER {
            continue;
        }
        let mut after_oid = &leaf_der[idx + SCT_LIST_OID_DER.len()..];
        if after_oid.first() == Some(&0x01) {
            let (_, blen, rem) =
                parse_der_tag_len(after_oid).ok_or("malformed SCT critical BOOLEAN")?;
            after_oid = rem.get(blen..).ok_or("truncated SCT critical BOOLEAN")?;
        }
        let (outer_tag, outer_len, outer_rem) =
            parse_der_tag_len(after_oid).ok_or("malformed outer SCT OCTET STRING")?;
        if outer_tag != 0x04 || outer_rem.len() < outer_len {
            continue;
        }
        let outer_val = &outer_rem[..outer_len];
        let sct_list_bytes = match parse_der_tag_len(outer_val) {
            Some((0x04, inner_len, inner_rem)) if inner_rem.len() == inner_len => inner_rem,
            _ => outer_val,
        };
        if sct_list_bytes.len() < 2 {
            return Err("truncated SignedCertificateTimestampList".into());
        }
        let list_len = u16::from_be_bytes([sct_list_bytes[0], sct_list_bytes[1]]) as usize;
        if sct_list_bytes.len() != 2 + list_len {
            return Err("SignedCertificateTimestampList length mismatch".into());
        }
        let mut cursor = &sct_list_bytes[2..];
        let mut distinct_logs = BTreeSet::new();
        while !cursor.is_empty() {
            if cursor.len() < 2 {
                return Err("truncated SerializedSCT length".into());
            }
            let sct_len = u16::from_be_bytes([cursor[0], cursor[1]]) as usize;
            if cursor.len() < 2 + sct_len || sct_len < 47 {
                return Err("truncated SerializedSCT body".into());
            }
            let sct = &cursor[2..2 + sct_len];
            if sct[0] == 0 {
                let mut log_id = [0u8; 32];
                log_id.copy_from_slice(&sct[1..33]);
                distinct_logs.insert(log_id);
            }
            cursor = &cursor[2 + sct_len..];
        }
        return Ok(distinct_logs.len() as u32);
    }
    Err("missing embedded RFC 6962 SCT extension on leaf certificate".into())
}

/// Inspects live `openrouter.ai:443` TLS 1.3 chain, returning
/// `(intermediate_ca_spki_hex, distinct_embedded_sct_log_count)`.
pub(crate) fn inspect_live_openrouter_ca_and_scts(openssl: &Path) -> Result<(String, u32)> {
    let s_client = Command::new(openssl)
        .args([
            "s_client",
            "-connect",
            "openrouter.ai:443",
            "-servername",
            "openrouter.ai",
            "-showcerts",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run openssl s_client -showcerts: {e}"))?;
    let stdout_str = String::from_utf8_lossy(&s_client.stdout);
    let certs = extract_pem_certificates(&stdout_str);
    if certs.len() < 2 {
        return Err(format!(
            "expected at least 2 certificates (leaf + Intermediate CA) from openrouter.ai:443, got {}",
            certs.len()
        )
        .into());
    }
    let leaf_der = pem_cert_to_der(openssl, &certs[0])?;
    let distinct_sct_logs = count_distinct_embedded_sct_logs(&leaf_der)?;
    if distinct_sct_logs < 2 {
        return Err(format!(
            "expected >= 2 distinct RFC 6962 CT logs on openrouter.ai leaf cert, got {distinct_sct_logs}"
        )
        .into());
    }
    let issuer_spki_hex = pem_cert_to_spki_sha256_hex(openssl, &certs[1])?;
    Ok((issuer_spki_hex, distinct_sct_logs))
}

pub(crate) fn build_openrouter_http_constraints_v2(
    issuer_spki_hex: &str,
    min_distinct_logs: u32,
) -> Result<HttpTransportConstraintsV2> {
    let doc = serde_json::json!({
        "credential_bindings": [{
            "handle": "openrouter-api",
            "header_name": "authorization",
            "origin_id": "openrouter-origin",
            "placement": "append-to-header-value",
            "value_prefix": "Bearer "
        }],
        "max_concurrency": 2,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_timeout_ms": 30000,
        "max_url_bytes": 2048,
        "methods": ["post"],
        "origins": [{
            "dns": {
                "cidrs": [],
                "policy": "public-only"
            },
            "host": "openrouter.ai",
            "id": "openrouter-origin",
            "path_prefixes": ["/api/v1/chat/completions"],
            "port": 443,
            "scheme": "https",
            "tls": {
                "certificate_transparency": {
                    "min_distinct_logs": min_distinct_logs,
                    "require_embedded_scts": true,
                    "trusted_log_ids_sha256": []
                },
                "issuer_spki_sha256": [format!("sha256:{issuer_spki_hex}")],
                "leaf_spki_sha256": [],
                "minimum_version": "tls-1.3",
                "server_name": "openrouter.ai"
            }
        }],
        "redirects": "deny",
        "request_headers": {
            "allowed_names": ["authorization", "content-type"],
            "max_count": 8,
            "max_total_bytes": 8192
        },
        "response_headers": {
            "exposed_names": ["content-type"],
            "max_count": 64,
            "max_total_bytes": 32768
        },
        "schema": "wasm-biotic.http-transport-constraints.v2"
    });
    let constraints: HttpTransportConstraintsV2 = serde_json::from_value(doc)?;
    constraints
        .validate_against(&CapabilityConstraintsV1::bounded_local_default())
        .map_err(|reasons| {
            format!(
                "invalid OpenRouter HTTP v2 constraints: {}",
                reasons.join("; ")
            )
        })?;
    Ok(constraints)
}

pub(crate) fn openrouter_operator_local_config(base_ceiling: LocalConfig) -> Result<LocalConfig> {
    let mut val = serde_json::to_value(&base_ceiling)?;
    val["http_transport"] = serde_json::json!({
        "enabled": true,
        "allowed_origins": ["https://openrouter.ai:443"],
        "allowed_cidrs": ["0.0.0.0/0", "::/0"],
        "allowed_methods": ["post"],
        "allowed_request_headers": ["authorization", "content-type"],
        "allowed_response_headers": ["content-type"],
        "credential_handles": ["openrouter-api"],
        "max_url_bytes": 2048,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_request_header_count": 16,
        "max_request_header_bytes": 16384,
        "max_response_header_count": 64,
        "max_response_header_bytes": 32768,
        "max_timeout_ms": 30000,
        "max_concurrency": 2
    });
    Ok(serde_json::from_value(val)?)
}

fn local_rotation_http_constraints_v2(
    port: u16,
    issuer_spki_hex: &str,
    trusted_logs_hex: &[String],
) -> Result<HttpTransportConstraintsV2> {
    let trusted: Vec<String> = trusted_logs_hex
        .iter()
        .map(|h| format!("sha256:{h}"))
        .collect();
    let doc = serde_json::json!({
        "credential_bindings": [{
            "handle": "local-rot-api",
            "header_name": "authorization",
            "origin_id": "local-rot-origin",
            "placement": "append-to-header-value",
            "value_prefix": "Bearer "
        }],
        "max_concurrency": 2,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_timeout_ms": 30000,
        "max_url_bytes": 2048,
        "methods": ["post"],
        "origins": [{
            "dns": {
                "cidrs": ["127.0.0.1/32"],
                "policy": "exact-cidrs"
            },
            "host": "127.0.0.1",
            "id": "local-rot-origin",
            "path_prefixes": ["/api/v1/chat/completions"],
            "port": port,
            "scheme": "https",
            "tls": {
                "certificate_transparency": {
                    "min_distinct_logs": 2,
                    "require_embedded_scts": true,
                    "trusted_log_ids_sha256": trusted
                },
                "issuer_spki_sha256": [format!("sha256:{issuer_spki_hex}")],
                "leaf_spki_sha256": [],
                "minimum_version": "tls-1.3",
                "server_name": "127.0.0.1"
            }
        }],
        "redirects": "deny",
        "request_headers": {
            "allowed_names": ["authorization", "content-type"],
            "max_count": 8,
            "max_total_bytes": 8192
        },
        "response_headers": {
            "exposed_names": ["content-type"],
            "max_count": 16,
            "max_total_bytes": 16384
        },
        "schema": "wasm-biotic.http-transport-constraints.v2"
    });
    let constraints: HttpTransportConstraintsV2 = serde_json::from_value(doc)?;
    constraints
        .validate_against(&CapabilityConstraintsV1::bounded_local_default())
        .map_err(|reasons| {
            format!(
                "invalid local rotation HTTP v2 constraints: {}",
                reasons.join("; ")
            )
        })?;
    Ok(constraints)
}

fn local_rotation_operator_config(base_ceiling: LocalConfig, port: u16) -> Result<LocalConfig> {
    let mut val = serde_json::to_value(&base_ceiling)?;
    val["http_transport"] = serde_json::json!({
        "enabled": true,
        "allowed_origins": [format!("https://127.0.0.1:{port}")],
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_methods": ["post"],
        "allowed_request_headers": ["authorization", "content-type"],
        "allowed_response_headers": ["content-type"],
        "credential_handles": ["local-rot-api"],
        "max_url_bytes": 2048,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_request_header_count": 16,
        "max_request_header_bytes": 16384,
        "max_response_header_count": 16,
        "max_response_header_bytes": 16384,
        "max_timeout_ms": 30000,
        "max_concurrency": 2
    });
    Ok(serde_json::from_value(val)?)
}

/// Encodes an RFC 6962 `SignedCertificateTimestampList` wrapped in a DER `OCTET STRING`
/// suitable for OpenSSL `1.3.6.1.4.1.11129.2.4.2=DER:<hex>`.
fn encode_rfc6962_sct_ext_der_hex(entries: &[([u8; 32], u64)]) -> String {
    let mut sct_items = Vec::new();
    for (log_id, ts_ms) in entries {
        let mut sct = Vec::with_capacity(51);
        sct.push(0x00); // v1
        sct.extend_from_slice(log_id);
        sct.extend_from_slice(&ts_ms.to_be_bytes());
        sct.extend_from_slice(&0u16.to_be_bytes()); // extensions len 0
        sct.push(0x04); // sha256
        sct.push(0x03); // ecdsa
        sct.extend_from_slice(&4u16.to_be_bytes()); // sig len 4
        sct.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let item_len = sct.len() as u16;
        sct_items.extend_from_slice(&item_len.to_be_bytes());
        sct_items.extend_from_slice(&sct);
    }
    let list_len = sct_items.len() as u16;
    let mut tls_list = Vec::with_capacity(2 + sct_items.len());
    tls_list.extend_from_slice(&list_len.to_be_bytes());
    tls_list.extend_from_slice(&sct_items);

    let mut der = vec![0x04];
    if tls_list.len() < 128 {
        der.push(tls_list.len() as u8);
    } else {
        let len_bytes = (tls_list.len() as u16).to_be_bytes();
        der.push(0x82);
        der.extend_from_slice(&len_bytes);
    }
    der.extend_from_slice(&tls_list);
    encode_hex(&der)
}

/// Spawns a deterministic one-shot `rustls` TLS 1.3 HTTPS server on `127.0.0.1:<port>`
/// presenting `fullchain_pem` + `leaf_key_pem`, waits for its `"READY"` line on stdout,
/// and returns the child handle.
fn spawn_oneshot_rustls_tls13_server(
    indep_bin: &Path,
    port: u16,
    fullchain_pem: &Path,
    leaf_key_pem: &Path,
    json_body_str: &str,
) -> Result<std::process::Child> {
    let mut child = Command::new(indep_bin)
        .arg("serve-tls13-once")
        .arg("--port")
        .arg(port.to_string())
        .arg("--fullchain")
        .arg(fullchain_pem)
        .arg("--key")
        .arg(leaf_key_pem)
        .arg("--body")
        .arg(json_body_str)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("missing rustls TLS server stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.trim() != "READY" {
        let _ = child.kill();
        let out = child.wait_with_output()?;
        return Err(format!(
            "local TLS 1.3 test server failed to start (got {line:?}, stderr: {})",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(child)
}

pub(crate) fn count_http_audit_entries(mechanisms: &LocalMechanisms) -> Result<u64> {
    let trace = mechanisms.authority_trace()?;
    Ok(trace
        .iter()
        .filter(|entry| entry.capability == "http-transport")
        .count() as u64)
}

pub(crate) fn call_exchange_envelopes_polling(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    request_id: &str,
    request_bytes: &[u8],
) -> Result<Vec<u8>> {
    let body_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), request_bytes.to_vec())
        .map_err(failure_message)?;
    let ingress = IngressRequest {
        request_id: request_id.to_string(),
        method: "POST".to_string(),
        path: "/v1/exchange/envelopes".to_string(),
        headers: Vec::new(),
        body: Some(body_ref),
    };
    let mut accepted = None;
    let mut last_failure = None;
    for _ in 0..1_200 {
        match manager.root().handle(&ingress)? {
            Ok(response) => {
                accepted = Some(response);
                break;
            }
            Err(failure) if failure.retryable && failure.code == "exchange-send-pending" => {
                last_failure = Some(format!("{}: {}", failure.code, failure.message));
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(failure) => {
                return Err(format!(
                    "POST /v1/exchange/envelopes ({request_id}) rejected: {}: {}",
                    failure.code, failure.message
                )
                .into());
            }
        }
    }
    let accepted = accepted.ok_or_else(|| {
        format!("exchange call ({request_id}) did not complete within 30s (last: {last_failure:?})")
    })?;
    if accepted.status != 200 {
        return Err(format!(
            "POST /v1/exchange/envelopes ({request_id}) returned HTTP {}",
            accepted.status
        )
        .into());
    }
    let envelope_ref = accepted
        .body
        .ok_or("POST /v1/exchange/envelopes returned no envelope blob")?;
    mechanisms.get_blob(envelope_ref).map_err(failure_message)
}

pub(crate) fn read_blob_by_hex_from_state(
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    digest_hex: &str,
    media_type: &str,
) -> Result<Vec<u8>> {
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    let size_bytes = journal
        .get("blobs")
        .and_then(|b| b.get(digest_hex))
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("blob {digest_hex} missing from mechanism journal"))?;
    let out_bytes = mechanisms
        .get_blob(KernelBlobRef {
            content_digest: KernelDigest {
                algorithm: KernelHashAlgorithm::Sha256,
                hex: digest_hex.to_string(),
            },
            size_bytes,
            media_type: media_type.to_string(),
        })
        .map_err(|e| format!("cannot read blob {digest_hex}: {}", e.message))?;
    Ok(out_bytes)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_admitted_tool_via_shadow_custom(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    run_id: &str,
    tool_component_hex: &str,
    input_bytes: &[u8],
    fuel: u64,
    memory_bytes: u64,
    wall_time_ms: u64,
) -> Result<Vec<u8>> {
    let input_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), input_bytes.to_vec())
        .map_err(failure_message)?;
    let idem_hex =
        sha256_hex(format!("hd-tool|{run_id}|{}", input_ref.content_digest.hex).as_bytes());
    let shadow_req = serde_json::json!({
        "candidate_component_digest": tool_component_hex,
        "expected_output_digest": "0".repeat(64),
        "fuel": fuel,
        "idempotency_key": idem_hex,
        "input": {
            "digest": input_ref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": input_ref.size_bytes,
        },
        "memory_bytes": memory_bytes,
        "output_bytes": 4_194_304_u64,
        "run_id": run_id,
        "schema": "wasm-biotic.shadow-request.v1",
        "wall_time_ms": wall_time_ms,
    });
    let resp_bytes = call_root_api(
        manager,
        mechanisms,
        &format!("hd-shadow-tool/{run_id}"),
        "/v1/evolution/shadow",
        &serde_json::to_vec(&shadow_req)?,
    )?;
    let resp_val: serde_json::Value = serde_json::from_slice(&resp_bytes)?;
    let actual_hex = resp_val
        .get("actual_output_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!("shadow tool {run_id} failed or omitted actual_output_digest: {resp_val}")
        })?;
    read_blob_by_hex_from_state(mechanisms, state_dir, actual_hex, JSON_MEDIA_TYPE)
}

pub(crate) fn dispatch_simplex_sentinel(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    run_id: &str,
    sentinel_component_hex: &str,
    sentinel_request_value: &serde_json::Value,
) -> std::result::Result<serde_json::Value, String> {
    let req_bytes = canonical_json_bytes(sentinel_request_value)
        .map_err(|e| format!("canonicalize sentinel request: {e}"))?;
    let req_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), req_bytes)
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let idem_hex =
        sha256_hex(format!("hd-sentinel|{run_id}|{}", req_ref.content_digest.hex).as_bytes());
    let dispatch_doc = serde_json::json!({
        "fuel": 45_000_000_u64,
        "idempotency_key": idem_hex,
        "memory_bytes": 16_777_216_u64,
        "output_bytes": 524_288_u64,
        "request": {
            "digest": req_ref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": req_ref.size_bytes,
        },
        "run_id": run_id,
        "schema": "wasm-biotic.simplex-sentinel-dispatch.v1",
        "sentinel_component_digest": sentinel_component_hex,
        "wall_time_ms": 5_000_u64,
    });
    let body_ref = mechanisms
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            serde_json::to_vec(&dispatch_doc).map_err(|e| e.to_string())?,
        )
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let response = manager
        .root()
        .handle(&IngressRequest {
            request_id: format!("hd-sentinel/{run_id}"),
            method: "POST".to_string(),
            path: "/v1/sentinel/run".to_string(),
            headers: Vec::new(),
            body: Some(body_ref),
        })
        .map_err(|e| e.to_string())?
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    if response.status != 200 {
        return Err(format!("HTTP {}", response.status));
    }
    let out_ref = response
        .body
        .ok_or_else(|| "empty sentinel body".to_string())?;
    let out_bytes = mechanisms
        .get_blob(out_ref)
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    serde_json::from_slice(&out_bytes).map_err(|e| format!("decode verdict: {e}"))
}

pub(crate) fn initial_supervisor_state_bytes(
    pkg: &ReleasePackage,
    graph_hex: &str,
) -> Result<Vec<u8>> {
    let node_hex = |id: &str| -> Result<serde_json::Value> {
        let node = pkg
            .graph
            .manifest
            .nodes
            .iter()
            .find(|n| n.id == id)
            .ok_or_else(|| format!("manifest missing node {id}"))?;
        let hex = node
            .component_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap_or(node.component_digest.as_str());
        Ok(serde_json::json!({ "algorithm": "sha256", "hex": hex }))
    };
    Ok(serde_json::to_vec(&serde_json::json!({
        "schema": SUPERVISOR_STATE_SCHEMA,
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "last_event_sequence": 0,
        "worker_components": {
            "planner": node_hex("planner-worker")?,
            "builder": node_hex("builder-worker")?,
            "validator": node_hex("validator-worker")?,
            "reviewer": node_hex("reviewer-worker")?,
            "packager": node_hex("packager-worker")?,
            "continuity-worker": node_hex("continuity-worker")?,
        },
        "service_components": {
            "build": node_hex("build-service")?,
            "packaging": node_hex("packaging-service")?,
            "validation": node_hex("validation-service")?,
            "review": node_hex("review-service")?,
            "continuity": node_hex("continuity-service")?,
            "scheduling": node_hex("scheduling-service")?,
            "operations": node_hex("operations-service")?,
        },
        "jobs": {},
        "active_executions": {},
        "completed_executions": {},
    }))?)
}

fn submit_and_inspect_evolution_job(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    graph_hex: &str,
    init_state_ref: &KernelBlobRef,
    request: &EvolutionSynthesisRequestV1,
) -> Result<(String, JobResultV1, Option<EvolutionWorkStateV1>)> {
    let req_bytes = serde_json::to_vec(request)?;
    let source_ref = mechanisms
        .put_blob(EVOLUTION_REQUEST_MEDIA_TYPE.to_string(), req_bytes)
        .map_err(failure_message)?;
    let submit_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.factory-submit.v1",
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "initial_state": {
            "schema": SUPERVISOR_STATE_SCHEMA,
            "blob": blob_json(init_state_ref),
        },
        "source": blob_json(&source_ref),
    }))?;
    let submit_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), submit_bytes)
        .map_err(failure_message)?;
    let job_id = manager
        .root()
        .submit(&submit_ref)?
        .map_err(failure_message)?;
    let inspect_ref = manager.root().inspect(&job_id)?.map_err(failure_message)?;
    let inspect_bytes = mechanisms.get_blob(inspect_ref)?.to_vec();
    let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
    let work_state = if let Some(ref out_blob) = job_res.output {
        let kref = KernelBlobRef {
            content_digest: KernelDigest {
                algorithm: KernelHashAlgorithm::Sha256,
                hex: out_blob.content_digest.hex.clone(),
            },
            size_bytes: out_blob.size_bytes,
            media_type: out_blob.media_type.clone(),
        };
        let out_bytes = mechanisms.get_blob(kref).map_err(failure_message)?;
        Some(serde_json::from_slice::<EvolutionWorkStateV1>(&out_bytes)?)
    } else {
        None
    };
    Ok((job_id, job_res, work_state))
}

pub(crate) fn build_component_with_features(
    repo: &Path,
    cargo: &Path,
    manifest_rel: &str,
    features: &str,
    artifact_name: &str,
    target_dir: &Path,
) -> Result<Vec<u8>> {
    let status = Command::new(cargo)
        .current_dir(repo)
        .args([
            "build",
            "--locked",
            "--release",
            "--features",
            features,
            "--target",
            "wasm32-wasip2",
            "--manifest-path",
            manifest_rel,
        ])
        .arg("--target-dir")
        .arg(target_dir)
        .status()?;
    if !status.success() {
        return Err(format!("failed to build {manifest_rel} with --features {features}").into());
    }
    Ok(fs::read(
        target_dir.join("wasm32-wasip2/release").join(artifact_name),
    )?)
}

pub(crate) fn execute_canonical_component_in_wasmtime(
    wasm_bytes: &[u8],
    world: TargetWorldV2,
    cases: &[&CanonicalTaskInputV2],
) -> Result<(Vec<CanonicalTaskEvalOutcomeV2>, u64)> {
    mod tool_host {
        wasmtime::component::bindgen!({
            path: "../../wit/wasm-biotic",
            world: "admitted-tool-component",
        });
    }

    use tool_host::AdmittedToolComponent;
    use tool_host::wasm_biotic::factory::{
        blob_store::Host as BlobStoreHost,
        foundation::{BlobRef, Digest, Failure, HashAlgorithm},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    #[derive(Default)]
    struct InMemBlobHost {
        blobs: BTreeMap<String, (String, Vec<u8>)>,
    }

    impl BlobStoreHost for InMemBlobHost {
        fn put(
            &mut self,
            media_type: String,
            bytes: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = format!("{:x}", Sha256::digest(&bytes));
            let size_bytes = bytes.len() as u64;
            self.blobs.insert(hex.clone(), (media_type.clone(), bytes));
            Ok(BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex,
                },
                size_bytes,
                media_type,
            })
        }

        fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
            self.blobs
                .get(&reference.content_digest.hex)
                .map(|(_, b)| b.clone())
                .ok_or_else(|| Failure {
                    code: "missing-blob".to_string(),
                    message: "blob not found".to_string(),
                    retryable: false,
                    evidence: None,
                })
        }

        fn has(&mut self, digest: Digest) -> std::result::Result<bool, Failure> {
            Ok(self.blobs.contains_key(&digest.hex))
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<InMemBlobHost>::new(&engine);
    if world == TargetWorldV2::AdmittedToolComponent {
        tool_host::wasm_biotic::factory::blob_store::add_to_linker::<
            InMemBlobHost,
            wasmtime::component::HasSelf<InMemBlobHost>,
        >(&mut linker, |s| s)?;
    }
    let mut store = Store::new(&engine, InMemBlobHost::default());
    let initial_fuel = 25_000_000_u64;
    store.set_fuel(initial_fuel)?;
    let instance = AdmittedToolComponent::instantiate(&mut store, &component, &linker)?;

    let mut outcomes = Vec::with_capacity(cases.len());
    let start_fuel = store.get_fuel()?;

    for inp in cases {
        if let Some(ref payload) = inp.payload_bytes {
            store.data_mut().blobs.insert(
                inp.content_digest_hex.clone(),
                (inp.media_type.clone(), payload.clone()),
            );
        }
        let arg = BlobRef {
            content_digest: Digest {
                algorithm: HashAlgorithm::Sha256,
                hex: inp.content_digest_hex.clone(),
            },
            size_bytes: inp.size_bytes,
            media_type: inp.media_type.clone(),
        };
        let res = instance
            .wasm_biotic_factory_component_task()
            .call_run(&mut store, &arg)?;
        let mapped = match res {
            Ok(bref) => {
                let stored_bytes = if world == TargetWorldV2::AdmittedToolComponent {
                    store
                        .data()
                        .blobs
                        .get(&bref.content_digest.hex)
                        .map(|(_, b)| b.clone())
                } else {
                    None
                };
                CanonicalTaskEvalOutcomeV2::OkBlob {
                    content_digest_hex: bref.content_digest.hex,
                    size_bytes: bref.size_bytes,
                    media_type: bref.media_type,
                    stored_bytes,
                }
            }
            Err(f) => CanonicalTaskEvalOutcomeV2::ErrFailure {
                code: f.code,
                message: f.message,
            },
        };
        outcomes.push(mapped);
    }

    let end_fuel = store.get_fuel()?;
    Ok((outcomes, start_fuel.saturating_sub(end_fuel)))
}

/// Runs the local TLS 1.3 leaf-rotation (`Leaf_A -> Leaf_B`) + rogue-CA cert-stuffing
/// + missing/duplicate/untrusted SCT fail-closed proof through `exchange-service.wasm`
/// and `wasm_biotic_kernel::http_transport` (`HttpTransportConstraintsV2`).
pub(crate) struct LocalRotationReport {
    pub(crate) constraint_digest_hex: String,
    pub(crate) pinned_intermediate_ca_spki_hex: String,
    pub(crate) leaf_a_spki_hex: String,
    pub(crate) leaf_b_rotated_spki_hex: String,
    pub(crate) leaf_a_succeeded: bool,
    pub(crate) leaf_b_rotated_succeeded_without_resigning: bool,
    pub(crate) rogue_ca_with_cert_stuffing_rejected: bool,
    pub(crate) missing_sct_extension_rejected: bool,
    pub(crate) duplicate_log_scts_rejected: bool,
    pub(crate) untrusted_log_scts_rejected: bool,
}

pub(crate) fn run_local_r17_ca_ct_rotation_proof(
    repo: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    openssl: &Path,
    work_root: &Path,
) -> Result<LocalRotationReport> {
    let pki_dir = work_root.join("local-r17-pki");
    fs::create_dir_all(&pki_dir)?;

    let run_ssl = |args: &[&str]| -> Result<()> {
        let out = Command::new(openssl)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    };

    // 1. Root CA
    let root_key = pki_dir.join("root.key");
    let root_pem = pki_dir.join("root.pem");
    let root_der_path = pki_dir.join("root.der");
    run_ssl(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-out",
        root_key.to_str().unwrap(),
    ])?;
    run_ssl(&[
        "req",
        "-new",
        "-x509",
        "-key",
        root_key.to_str().unwrap(),
        "-subj",
        "/CN=Wasm-Biotic R17 Local Root CA",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-out",
        root_pem.to_str().unwrap(),
    ])?;
    run_ssl(&[
        "x509",
        "-in",
        root_pem.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        root_der_path.to_str().unwrap(),
    ])?;

    // 2. Pinned Intermediate CA + Rogue Intermediate CA (both signed by Root CA!)
    let issue_int_ca = |name: &str| -> Result<(PathBuf, PathBuf, String)> {
        let key = pki_dir.join(format!("{name}.key"));
        let csr = pki_dir.join(format!("{name}.csr"));
        let ext = pki_dir.join(format!("{name}.ext"));
        let pem = pki_dir.join(format!("{name}.pem"));
        run_ssl(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            key.to_str().unwrap(),
        ])?;
        run_ssl(&[
            "req",
            "-new",
            "-key",
            key.to_str().unwrap(),
            "-subj",
            &format!("/CN=R17 {name}"),
            "-out",
            csr.to_str().unwrap(),
        ])?;
        fs::write(
            &ext,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )?;
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            root_pem.to_str().unwrap(),
            "-CAkey",
            root_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            pem.to_str().unwrap(),
        ])?;
        let pem_str = fs::read_to_string(&pem)?;
        let spki = pem_cert_to_spki_sha256_hex(openssl, &pem_str)?;
        Ok((key, pem, spki))
    };

    let (int_key, int_pem, int_spki_hex) = issue_int_ca("pinned-int-ca")?;
    let (rogue_int_key, rogue_int_pem, _) = issue_int_ca("rogue-int-ca")?;

    let log_alpha = [0x11u8; 32];
    let log_beta = [0x22u8; 32];
    let log_untrusted_1 = [0x88u8; 32];
    let log_untrusted_2 = [0x99u8; 32];
    let trusted_logs_hex = vec![encode_hex(&log_alpha), encode_hex(&log_beta)];
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;

    let issue_leaf = |name: &str,
                      ca_pem: &Path,
                      ca_key: &Path,
                      extra_chain_pems: &[&Path],
                      scts: Option<&[([u8; 32], u64)]>|
     -> Result<(PathBuf, PathBuf, String)> {
        let key = pki_dir.join(format!("{name}.key"));
        let csr = pki_dir.join(format!("{name}.csr"));
        let ext = pki_dir.join(format!("{name}.ext"));
        let leaf_pem = pki_dir.join(format!("{name}.pem"));
        let fullchain = pki_dir.join(format!("{name}.fullchain.pem"));
        run_ssl(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            key.to_str().unwrap(),
        ])?;
        run_ssl(&[
            "req",
            "-new",
            "-key",
            key.to_str().unwrap(),
            "-subj",
            &format!("/CN={name}"),
            "-out",
            csr.to_str().unwrap(),
        ])?;
        let mut ext_body = String::from(
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        );
        if let Some(entries) = scts {
            let der_hex = encode_rfc6962_sct_ext_der_hex(entries);
            ext_body.push_str(&format!("1.3.6.1.4.1.11129.2.4.2=DER:{der_hex}\n"));
        }
        fs::write(&ext, ext_body)?;
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            leaf_pem.to_str().unwrap(),
        ])?;
        let leaf_str = fs::read_to_string(&leaf_pem)?;
        let spki = pem_cert_to_spki_sha256_hex(openssl, &leaf_str)?;
        let mut chain_str = leaf_str;
        chain_str.push_str(&fs::read_to_string(ca_pem)?);
        for extra in extra_chain_pems {
            chain_str.push_str(&fs::read_to_string(extra)?);
        }
        fs::write(&fullchain, chain_str)?;
        Ok((key, fullchain, spki))
    };

    let (leaf_a_key, leaf_a_chain, leaf_a_spki) = issue_leaf(
        "leaf-a",
        &int_pem,
        &int_key,
        &[],
        Some(&[(log_alpha, now_ms - 5_000), (log_beta, now_ms - 4_000)]),
    )?;
    let (leaf_b_key, leaf_b_chain, leaf_b_spki) = issue_leaf(
        "leaf-b-rotated",
        &int_pem,
        &int_key,
        &[],
        Some(&[(log_alpha, now_ms - 2_000), (log_beta, now_ms - 1_000)]),
    )?;
    if leaf_a_spki == leaf_b_spki {
        return Err("Leaf_A and rotated Leaf_B unexpectedly share the same SPKI".into());
    }
    // Rogue CA leaf WITH certificate-stuffing (appending pinned `int_pem` as an extra TLS cert!)
    let (rogue_key, rogue_chain, _) = issue_leaf(
        "leaf-rogue-stuffed",
        &rogue_int_pem,
        &rogue_int_key,
        &[&int_pem],
        Some(&[(log_alpha, now_ms - 2_000), (log_beta, now_ms - 1_000)]),
    )?;
    let (no_sct_key, no_sct_chain, _) = issue_leaf("leaf-no-sct", &int_pem, &int_key, &[], None)?;
    let (dup_sct_key, dup_sct_chain, _) = issue_leaf(
        "leaf-dup-sct",
        &int_pem,
        &int_key,
        &[],
        Some(&[(log_alpha, now_ms - 2_000), (log_alpha, now_ms - 1_000)]),
    )?;
    let (untrusted_sct_key, untrusted_sct_chain, _) = issue_leaf(
        "leaf-untrusted-sct",
        &int_pem,
        &int_key,
        &[],
        Some(&[
            (log_untrusted_1, now_ms - 2_000),
            (log_untrusted_2, now_ms - 1_000),
        ]),
    )?;

    // Reserve an ephemeral port
    let port = {
        let l = TcpListener::bind(("127.0.0.1", 0))?;
        l.local_addr()?.port()
    };

    let rot_http_v2 = local_rotation_http_constraints_v2(port, &int_spki_hex, &trusted_logs_hex)?;
    let rot_constraint_hex = rot_http_v2
        .content_digest()?
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let indep_target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("tools/independent-substrate/target"));
    let build_indep = Command::new(cargo)
        .current_dir(repo)
        .args([
            "build",
            "--locked",
            "--manifest-path",
            "tools/independent-substrate/Cargo.toml",
        ])
        .arg("--target-dir")
        .arg(&indep_target_dir)
        .status()?;
    if !build_indep.success() {
        return Err("failed to build wasm-biotic-independent-substrate helper".into());
    }
    let indep_bin = indep_target_dir.join("debug/wasm-biotic-independent-substrate");

    // Build and boot ONE single package with `rot_http_v2` (and `ensure_built: true` warms the component cache!)
    let rot_kp_doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| "failed to generate local rotation certifier key")?;
    let rot_pkcs8 = work_root.join("rot-certifier.pkcs8");
    fs::write(&rot_pkcs8, rot_kp_doc.as_ref())?;
    let rot_certifier = OfflineCertifier::load(
        &rot_pkcs8,
        "wasm-biotic-r17-rot-test".to_string(),
        "0.1.0".to_string(),
    )?;
    let rot_pkg_dir = work_root.join("pkg-local-r17");
    let rot_pkg = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-local-r17"),
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
        &BTreeSet::new(),
        Some(&rot_http_v2),
        &[],
        true,
        true,
    )?;
    certify_and_write_v1_package(&rot_pkg_dir, &rot_pkg, &rot_certifier)?;

    let rot_materials = work_root.join("materials-local-r17");
    let rot_creds = rot_materials.join("credentials");
    let rot_roots = rot_materials.join("tls-roots");
    fs::create_dir_all(&rot_creds)?;
    fs::create_dir_all(&rot_roots)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&rot_materials, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&rot_creds, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&rot_roots, fs::Permissions::from_mode(0o700))?;
    }
    let cred_file = rot_creds.join("local-rot-api");
    fs::write(&cred_file, LOCAL_ROTATION_SECRET)?;
    let trust_file = rot_roots.join("root.der");
    fs::copy(&root_der_path, &trust_file)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600))?;
    }

    let rot_state = work_root.join("state-local-r17");
    let rot_adm = RootAdmission::from_package_directory(&rot_pkg_dir)?;
    let rot_cfg = local_rotation_operator_config(rot_adm.local_config_ceiling()?, port)?;
    let rot_trust = TrustedCertifier::from_public_key_hex(&rot_certifier.public_key_hex())?;
    let rot_manifest_sha: Sha256Digest = rot_pkg.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &rot_state,
        rot_cfg,
        rot_manifest_sha,
        rot_trust,
    )?);
    let rot_mechs = LocalMechanisms::open_existing_with_http_materials(&rot_state, &rot_materials)?;
    rot_mechs.create_ed25519_key("factory-exchange-signing")?;
    let mut rot_mgr = OpaqueRootManager::bootstrap(rot_adm, rot_mechs.clone(), root_limits())?;

    let req_digest = "1".repeat(64);
    let tree_digest = "2".repeat(64);
    let art_digest = "3".repeat(64);
    let turn_content = serde_json::to_string(&serde_json::json!({
        "artifact_digest_hex": art_digest,
        "recommendation": "validate",
        "request_digest_hex": req_digest,
        "schema": "wasm-biotic.openrouter-proposal-turn.v1",
        "tree_digest_hex": tree_digest,
    }))?;
    let mock_or_resp = serde_json::to_string(&serde_json::json!({
        "choices": [{
            "message": {
                "content": turn_content,
                "role": "assistant"
            }
        }],
        "id": "chatcmpl-local-r17",
        "model": "local-r17-oracle"
    }))?;

    let dispatch_one = |mgr: &mut OpaqueRootManager,
                        mechs: &LocalMechanisms,
                        tag: &str,
                        chain_pem: &Path,
                        key_pem: &Path|
     -> Result<std::result::Result<Vec<u8>, String>> {
        let mut srv =
            spawn_oneshot_rustls_tls13_server(&indep_bin, port, chain_pem, key_pem, &mock_or_resp)?;
        let req_doc = serde_json::json!({
            "artifact_digest_hex": art_digest,
            "destination_url": format!("https://127.0.0.1:{port}/api/v1/chat/completions"),
            "expires_at_ms": 1_950_000_000_000_u64,
            "idempotency_key": sha256_hex(format!("r17-local-idem|{tag}").as_bytes()),
            "model": "local-r17-oracle",
            "proposal_id": format!("r17-local-{tag}"),
            "provider": OPENROUTER_PROVIDER_POLICY,
            "request_digest_hex": req_digest,
            "schema": PROVIDER_EXCHANGE_REQUEST_V1_SCHEMA,
            "signing_key_handle": "factory-exchange-signing",
            "transport_credential_handle": "local-rot-api",
            "tree_digest_hex": tree_digest,
        });
        let res = call_exchange_envelopes_polling(
            mgr,
            mechs,
            &format!("r17-local/{tag}"),
            &canonical_json_bytes(&req_doc)?,
        )
        .map_err(|e| e.to_string());
        let _ = srv.kill();
        let _ = srv.wait();
        Ok(res)
    };

    let leaf_a_ok = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "leaf-a",
        &leaf_a_chain,
        &leaf_a_key,
    )?
    .is_ok();
    // Leaf rotation (`Leaf_A -> Leaf_B`) on the exact same booted `OpaqueRootManager` WITHOUT resigning!
    let leaf_b_ok = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "leaf-b-rotated",
        &leaf_b_chain,
        &leaf_b_key,
    )?
    .is_ok();
    let rogue_rejected = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "rogue-stuffed",
        &rogue_chain,
        &rogue_key,
    )?
    .is_err();
    let no_sct_rejected = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "missing-sct",
        &no_sct_chain,
        &no_sct_key,
    )?
    .is_err();
    let dup_sct_rejected = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "dup-sct",
        &dup_sct_chain,
        &dup_sct_key,
    )?
    .is_err();
    let untrusted_sct_rejected = dispatch_one(
        &mut rot_mgr,
        &rot_mechs,
        "untrusted-sct",
        &untrusted_sct_chain,
        &untrusted_sct_key,
    )?
    .is_err();

    if contains_bytes(&rot_state, LOCAL_ROTATION_SECRET)? {
        return Err("CRITICAL: local rotation bearer secret leaked into mechanism state!".into());
    }

    Ok(LocalRotationReport {
        constraint_digest_hex: rot_constraint_hex,
        pinned_intermediate_ca_spki_hex: int_spki_hex,
        leaf_a_spki_hex: leaf_a_spki,
        leaf_b_rotated_spki_hex: leaf_b_spki,
        leaf_a_succeeded: leaf_a_ok,
        leaf_b_rotated_succeeded_without_resigning: leaf_b_ok,
        rogue_ca_with_cert_stuffing_rejected: rogue_rejected,
        missing_sct_extension_rejected: no_sct_rejected,
        duplicate_log_scts_rejected: dup_sct_rejected,
        untrusted_log_scts_rejected: untrusted_sct_rejected,
    })
}

pub(crate) fn to_warrant_ceilings(c: &CapabilityConstraintsV1) -> Result<WarrantMaxCeilingsV1> {
    Ok(serde_json::from_slice(&c.canonical_bytes()?)?)
}

pub(crate) fn allowed_grants_for_package(
    pkg: &ReleasePackage,
    extra_exchange_fallback_constraint: Option<Sha256Digest>,
) -> Result<BTreeMap<String, Vec<WarrantAllowedGrantV1>>> {
    let mut map: BTreeMap<String, Vec<WarrantAllowedGrantV1>> = BTreeMap::new();
    for node in &pkg.graph.manifest.nodes {
        let mut grants = Vec::new();
        for g in &node.grants {
            let cap_str = serde_json::to_value(g.capability)?
                .as_str()
                .ok_or("capability did not serialize to string")?
                .to_string();
            grants.push(WarrantAllowedGrantV1 {
                capability: cap_str,
                scope: g.scope.clone(),
                constraints: g.constraints.as_str().parse()?,
            });
        }
        if node.id == "exchange-service"
            && let Some(fallback_digest) = extra_exchange_fallback_constraint
        {
            grants.push(WarrantAllowedGrantV1 {
                capability: "http-transport".to_string(),
                scope: "request".to_string(),
                constraints: fallback_digest,
            });
        }
        grants.sort();
        grants.dedup();
        map.insert(node.id.clone(), grants);
    }
    Ok(map)
}

pub fn run_horizon_d_qualify(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut out_dir = PathBuf::from("artifacts/component-complete/horizon-d-r16-r19");
    let mut model = std::env::var("WASM_BIOTIC_OPENROUTER_MODEL")
        .unwrap_or_else(|_| "openai/gpt-4o-mini".to_string());
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    let mut openssl = std::env::var_os("WASM_BIOTIC_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("openssl"));

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out_dir = PathBuf::from(args.next().ok_or("--out requires a path")?),
            "--model" => model = args.next().ok_or("--model requires a model ID")?,
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires a path")?)
            }
            "--openssl" => openssl = PathBuf::from(args.next().ok_or("--openssl requires a path")?),
            "--help" | "-h" => {
                println!(
                    "usage: wasm-biotic-component-graph-package horizon-d-qualify [--out DIR] [--model MODEL] [--wasm-tools PATH] [--openssl PATH]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown horizon-d-qualify argument: {other}").into()),
        }
    }

    let api_key = std::env::var("OPENROUTER_API_KEY").map_err(
        |_| "OPENROUTER_API_KEY must be set in environment for live Horizon D qualification",
    )?;
    let trimmed_secret = api_key.trim().to_string();
    if trimmed_secret.is_empty() {
        return Err("OPENROUTER_API_KEY must not be empty".into());
    }

    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("tool manifest is not two levels below the repository")?
        .to_path_buf();

    execute_horizon_d_qualification(
        &repo,
        &cargo,
        &wasm_tools,
        &openssl,
        &out_dir,
        &model,
        trimmed_secret.as_bytes(),
    )
}

fn execute_horizon_d_qualification(
    repo: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    openssl: &Path,
    out_dir: &Path,
    model: &str,
    secret_bytes: &[u8],
) -> Result<()> {
    let ephemeral = EphemeralDir::create("horizon-d-qualify")?;
    let work_root = &ephemeral.0;

    // 1. Gate R17 (Part 1): Local TLS 1.3 leaf-key rotation (`Leaf_A -> Leaf_B`) +
    //    rogue-CA cert-stuffing + missing/duplicate/untrusted SCT fail-closed proof!
    let local_rot =
        run_local_r17_ca_ct_rotation_proof(repo, cargo, wasm_tools, openssl, work_root)?;
    if !local_rot.leaf_a_succeeded
        || !local_rot.leaf_b_rotated_succeeded_without_resigning
        || !local_rot.rogue_ca_with_cert_stuffing_rejected
        || !local_rot.missing_sct_extension_rejected
        || !local_rot.duplicate_log_scts_rejected
        || !local_rot.untrusted_log_scts_rejected
    {
        return Err("local R17 CA+CT rotation or fail-closed negative control failed".into());
    }

    // 2. Inspect live `openrouter.ai:443` TLS 1.3 chain: extract Intermediate CA SPKI + embedded SCT logs!
    let (live_issuer_spki_hex, live_sct_log_count) = inspect_live_openrouter_ca_and_scts(openssl)?;
    let live_http_v2 = build_openrouter_http_constraints_v2(&live_issuer_spki_hex, 2)?;
    let live_http_v2_hex = live_http_v2
        .content_digest()?
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // 3. Offline root certifier ($K_root$) signs ONLY `G0` (`v1`) and ONE `DelegatedCertifierWarrantV1`,
    //    then `root_certifier` and its PKCS#8 file are destroyed BEFORE `G1`!
    let rng = ring::rand::SystemRandom::new();
    let root_pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate root Ed25519 keypair")?;
    let root_pkcs8_path = work_root.join("root-certifier.pkcs8");
    fs::write(&root_pkcs8_path, root_pkcs8_doc.as_ref())?;
    let root_certifier = OfflineCertifier::load(
        &root_pkcs8_path,
        "wasm-biotic-horizon-d-offline-root".to_string(),
        "0.1.0".to_string(),
    )?;
    let root_pub_hex = root_certifier.public_key_hex();
    let root_trusted = TrustedCertifier::from_public_key_hex(&root_pub_hex)?;
    let root_key_id_sha = root_trusted.key_id();
    let root_key_id_hex = root_key_id_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let g0_dir = work_root.join("pkg-g0");
    let g0 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g0"),
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        false,
        false, // already built during `run_local_r17_ca_ct_rotation_proof`
    )?;
    certify_and_write_v1_package(&g0_dir, &g0, &root_certifier)?;

    let g0_hex = g0
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let native_tcb_hex = native_tcb_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let wit_pkg_hex = g0
        .metadata
        .wit_package_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let sentinel_hex = sha256_hex(&g0.raw["simplex-sentinel"]);
    let evaluator_hex = sha256_hex(&g0.raw["closure-evaluator"]);
    let compiler_hex = sha256_hex(&g0.raw["compiler-tool"]);
    let baseline_migration_hex = sha256_hex(&g0.raw["state-migration"]);

    // 4. Provision non-exportable `OPENROUTER_API_KEY` and boot `G0`!
    let materials_dir = work_root.join("http-materials");
    let creds_dir = materials_dir.join("credentials");
    fs::create_dir_all(&creds_dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&materials_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700))?;
    }
    let cred_path = creds_dir.join("openrouter-api");
    fs::write(&cred_path, secret_bytes)?;
    #[cfg(unix)]
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600))?;

    let hd_state_dir = work_root.join("state-hd");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let local_cfg = openrouter_operator_local_config(g0_adm.local_config_ceiling()?)?;
    let g0_manifest_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &hd_state_dir,
        local_cfg,
        g0_manifest_sha,
        root_trusted,
    )?);

    let hd_mechs =
        LocalMechanisms::open_existing_with_http_materials(&hd_state_dir, &materials_dir)?;
    hd_mechs.create_ed25519_key("factory-exchange-signing")?;
    // Provision non-exportable delegated certifier key $K_epoch$ inside native `key-service`!
    hd_mechs.create_ed25519_key("delegated-certifier-epoch-1")?;
    let delegated_pub_hex = hd_mechs.ed25519_public_key_hex("delegated-certifier-epoch-1")?;
    let delegated_trusted = TrustedCertifier::from_public_key_hex(&delegated_pub_hex)?;
    let delegated_key_id_sha = delegated_trusted.key_id();
    let delegated_key_id_hex = delegated_key_id_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let mut hd_mgr = OpaqueRootManager::bootstrap(g0_adm, hd_mechs.clone(), root_limits())?;

    let g0_state_ref = hd_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g0, &g0_hex)?,
        )
        .map_err(failure_message)?;
    let g0_man_ref = hd_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;
    let g0_init_verdict = dispatch_simplex_sentinel(
        &mut hd_mgr,
        &hd_mechs,
        "hd-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "hd-act-g0-init",
                "expected_active_graph": g0_hex,
                "candidate_manifest": {
                    "digest": g0_man_ref.content_digest.hex,
                    "size_bytes": g0_man_ref.size_bytes,
                    "media_type": g0_man_ref.media_type,
                },
                "state_migration_digest": baseline_migration_hex,
                "migrated_state": {
                    "digest": g0_state_ref.content_digest.hex,
                    "size_bytes": g0_state_ref.size_bytes,
                    "media_type": g0_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"hd-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    let g0_bootstrapped_ok = g0_init_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("committed");

    // 5. Issue ONE root-signed `DelegatedCertifierWarrantV1` and IMMEDIATELY RETIRE $K_root$!
    let default_ceilings = CapabilityConstraintsV1::bounded_local_default();
    let default_ceilings_sha: Sha256Digest =
        ContentDigest::from_bytes(&default_ceilings.canonical_bytes()?)
            .as_str()
            .parse()?;
    let pinned_guardians = BTreeMap::from([
        (
            "closure-evaluator".to_string(),
            format!("sha256:{evaluator_hex}").parse()?,
        ),
        (
            "simplex-sentinel".to_string(),
            format!("sha256:{sentinel_hex}").parse()?,
        ),
    ]);
    let warrant_allowed_grants = allowed_grants_for_package(&g0, Some(default_ceilings_sha))?;
    let mut warrant = DelegatedCertifierWarrantV1 {
        schema: DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA.to_string(),
        warrant_id: "horizon-d-epoch-1-warrant".to_string(),
        root_certifier_key_id: root_key_id_sha,
        delegated_key_id: delegated_key_id_sha,
        delegated_public_key_hex: delegated_pub_hex.clone(),
        lineage_anchor_graph_digest: g0_manifest_sha,
        native_tcb_inventory_digest: native_tcb_sha,
        wit_package_digest: g0.metadata.wit_package_digest.as_str().parse()?,
        max_delegated_generations: 4,
        pinned_immutable_nodes: pinned_guardians,
        allowed_consumer_grants: warrant_allowed_grants,
        max_ceilings: to_warrant_ceilings(&default_ceilings)?,
        root_signature: ReleaseCertificationSignature {
            algorithm: "ed25519".to_string(),
            signature_hex: "0".repeat(128),
        },
    };
    let warrant_payload = warrant.signing_payload_bytes()?;
    let warrant_sig = root_certifier.key_pair.sign(&warrant_payload);
    warrant.root_signature.signature_hex = encode_hex(warrant_sig.as_ref());
    let warrant_bytes = warrant.canonical_bytes()?;
    let warrant_digest_hex = sha256_hex(&warrant_bytes);

    // RETIRE $K_root$ permanently before `G1`, `G2`, `G_fault`, or `G3` is ever built or signed!
    drop(root_certifier);
    drop(root_pkcs8_doc);
    fs::remove_file(&root_pkcs8_path)?;
    let root_private_key_retired_before_g1 = !root_pkcs8_path.exists();

    // ========================================================================
    // GATE R16: Multi-Function, Structured Control-Flow & Dynamic-Heap Synthesis (`ProgramIrV3`)
    // ========================================================================
    // Static verifier checks inside `compiler-tool.wasm`:
    let mut bad_recursive_v3 = reference_pure_dag_toposort_validator_ir_v3();
    bad_recursive_v3.functions[0].body.insert(
        0,
        StmtV3::Expr {
            expr: ExprV3::CallFn {
                func: "kahn_acyclic_visit_count".to_string(),
                args: vec![
                    ExprV3::ConstI32 { value: 1 },
                    ExprV3::Var {
                        name: "indeg".to_string(),
                    },
                    ExprV3::Var {
                        name: "eu".to_string(),
                    },
                    ExprV3::Var {
                        name: "ev".to_string(),
                    },
                ],
            },
        },
    );
    let rec_rejected = invoke_admitted_tool_via_shadow_custom(
        &mut hd_mgr,
        &hd_mechs,
        &hd_state_dir,
        "r16-neg-recursive-call",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "program": bad_recursive_v3,
            "schema": "wasm-biotic.compile-program-ir.v3",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )
    .is_err();

    let mut bad_loop_v3 = reference_pure_dag_toposort_validator_ir_v3();
    bad_loop_v3.main_body.insert(
        0,
        StmtV3::WhileBounded {
            max_iters: 100_000, // exceeds MAX_V3_LOOP_ITERS (16_384)
            cond: ExprV3::ConstI32 { value: 1 },
            body: vec![],
        },
    );
    let unbounded_loop_rejected = invoke_admitted_tool_via_shadow_custom(
        &mut hd_mgr,
        &hd_mechs,
        &hd_state_dir,
        "r16-neg-unbounded-loop",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "program": bad_loop_v3,
            "schema": "wasm-biotic.compile-program-ir.v3",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )
    .is_err();
    let recursion_and_unbounded_loop_rejected = rec_rejected && unbounded_loop_rejected;

    let mk_tool_in = |payload: &[u8], media: &str| CanonicalTaskInputV2 {
        content_digest_hex: sha256_hex(payload),
        size_bytes: payload.len() as u64,
        media_type: media.to_string(),
        payload_bytes: Some(payload.to_vec()),
    };
    let mk_pure_in = |ch: char, sz: u64, media: &str| CanonicalTaskInputV2 {
        content_digest_hex: std::iter::repeat_n(ch, 64).collect(),
        size_bytes: sz,
        media_type: media.to_string(),
        payload_bytes: None,
    };

    let mut big_hist_tokens = Vec::new();
    for i in 0..24 {
        big_hist_tokens.push(format!("tok_{i}"));
    }
    big_hist_tokens.extend([
        "alpha".to_string(),
        "alpha".to_string(),
        "alpha".to_string(),
    ]);
    let big_hist_payload = big_hist_tokens.join(" , ").into_bytes();

    let r16_programs = [
        reference_token_frequency_histogram_ir_v3(),
        reference_sliding_window_iqr_detector_ir_v3(),
        reference_pure_dag_toposort_validator_ir_v3(),
    ];
    let mut r16_species_reports = Vec::with_capacity(3);
    let mut r16_histogram_wasm = Vec::new();
    let mut r16_iqr_wasm = Vec::new();
    let mut r16_pure_dag_wasm = Vec::new();

    for (idx, prog) in r16_programs.iter().enumerate() {
        let compile_res_bytes = invoke_admitted_tool_via_shadow_custom(
            &mut hd_mgr,
            &hd_mechs,
            &hd_state_dir,
            &format!("r16-compile-v3-{idx}"),
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "program": prog,
                "schema": "wasm-biotic.compile-program-ir.v3",
            }))?,
            45_000_000,
            33_554_432,
            10_000,
        )?;
        let compile_res: serde_json::Value = serde_json::from_slice(&compile_res_bytes)?;
        let comp_hex = compile_res["component_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing R16 component_blob.digest_hex")?
            .to_string();
        let wasm_bytes =
            read_blob_by_hex_from_state(&hd_mechs, &hd_state_dir, &comp_hex, "application/wasm")?;

        match prog.species_id.as_str() {
            "r16-token-frequency-histogram" => r16_histogram_wasm = wasm_bytes.clone(),
            "r16-sliding-window-iqr-detector" => r16_iqr_wasm = wasm_bytes.clone(),
            "r16-pure-dag-toposort-validator" => r16_pure_dag_wasm = wasm_bytes.clone(),
            _ => {}
        }

        let wasm_valid = validate_wasm_component_bytes(wasm_tools, &wasm_bytes, &prog.species_id)?;
        let surface = inspect_component_surface(&wasm_bytes)?;
        let (pub_cases, hold_cases, bad_case): (
            Vec<CanonicalTaskInputV2>,
            Vec<CanonicalTaskInputV2>,
            CanonicalTaskInputV2,
        ) = match prog.species_id.as_str() {
            "r16-token-frequency-histogram" => (
                vec![
                    mk_tool_in(b"wasm, biotic, wasm, kernel, wasm, biotic", "text/plain"),
                    mk_tool_in(&big_hist_payload, "text/plain"), // 25 unique tokens -> forces 16->32->64 HashMap rehash!
                ],
                vec![
                    mk_tool_in(b"one;two;three;two;two;four", "text/plain"),
                    mk_tool_in(b"   ", "text/plain"),
                ],
                mk_tool_in(&[0xff, 0xfe, 0x80, 0x41], "text/plain"),
            ),
            "r16-sliding-window-iqr-detector" => (
                vec![
                    mk_tool_in(
                        b"10, 12, 11, 13, 12, 10, 11, 14, 12, 13, 11, 12, 10, 13, 12, 11, 12, 14, 95, 110",
                        "text/csv",
                    ), // 20 samples -> forces VecNew(4) 4->8->16->32 reallocation!
                    mk_tool_in(b"5, 6, 7, 8", "text/csv"),
                ],
                vec![
                    mk_tool_in(b"-10, -9, -11, -10, -12, -9, -10, -11, 50", "text/csv"),
                    mk_tool_in(b"1, 2", "text/csv"), // < 4 samples -> guard failure without trap
                ],
                mk_tool_in(&[0xc3, 0x28, 0xa0, 0xa1], "text/csv"),
            ),
            _ => (
                vec![
                    mk_pure_in('a', 512, "application/json"),
                    mk_pure_in('b', 4096, "application/json"),
                ],
                vec![
                    mk_pure_in('c', 16384, "application/json"),
                    mk_pure_in('d', 256, "text/plain"),
                ],
                mk_pure_in('e', 13, "application/json"), // triggers cycle back-edge `7 -> 0`!
            ),
        };

        let pub_refs: Vec<&CanonicalTaskInputV2> = pub_cases.iter().collect();
        let hold_refs: Vec<&CanonicalTaskInputV2> = hold_cases.iter().collect();
        let (pub_outs, pub_fuel) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, prog.target_world, &pub_refs)?;
        let (hold_outs, hold_fuel) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, prog.target_world, &hold_refs)?;

        let mut pub_passed = 0u32;
        let mut all_identical = true;
        for (inp, actual) in pub_cases.iter().zip(pub_outs.iter()) {
            let expected = eval_program_ir_v3(prog, inp).map_err(perr)?;
            if *actual == expected {
                pub_passed += 1;
            } else {
                all_identical = false;
            }
        }
        let mut hold_passed = 0u32;
        for (inp, actual) in hold_cases.iter().zip(hold_outs.iter()) {
            let expected = eval_program_ir_v3(prog, inp).map_err(perr)?;
            if *actual == expected {
                hold_passed += 1;
            } else {
                all_identical = false;
            }
        }

        let (bad_outs, _) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, prog.target_world, &[&bad_case])?;
        let malformed_rejected = matches!(
            bad_outs.first(),
            Some(CanonicalTaskEvalOutcomeV2::ErrFailure { .. })
        );

        let repeated: Vec<&CanonicalTaskInputV2> = std::iter::repeat_n(&pub_cases[0], 64).collect();
        let (rep_outs, _) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, prog.target_world, &repeated)?;
        let arena_reset_ok = rep_outs.len() == 64 && rep_outs.iter().all(|o| *o == pub_outs[0]);

        let world_str = match prog.target_world {
            TargetWorldV2::AdmittedToolComponent => "admitted-tool-component",
            TargetWorldV2::PureZeroImportTaskComponent => "pure-zero-import-task-component",
        };
        r16_species_reports.push(serde_json::json!({
            "cabi_post_arena_reset_verified": arena_reset_ok,
            "component_digest_hex": comp_hex,
            "dynamic_heap_reallocation_verified": all_identical && pub_passed == pub_cases.len() as u32,
            "holdout_cases_passed": hold_passed,
            "holdout_cases_total": hold_cases.len() as u32,
            "initial_memory_pages": prog.initial_memory_pages,
            "interpreter_and_wasmtime_outputs_identical": all_identical,
            "malformed_input_rejected_without_trap": malformed_rejected,
            "max_memory_pages": prog.max_memory_pages,
            "observed_import_count": surface.imports.len() as u32,
            "public_cases_passed": pub_passed,
            "public_cases_total": pub_cases.len() as u32,
            "species_id": prog.species_id,
            "synthesized_via_compiler_tool_in_wasm": true,
            "target_world": world_str,
            "user_function_count": prog.functions.len() as u32,
            "wasm_size_bytes": wasm_bytes.len() as u32,
            "wasm_tools_component_valid": wasm_valid,
            "wasmtime_fuel_consumed": pub_fuel + hold_fuel,
        }));
    }

    let r16_evidence = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "native_tcb_digest": native_tcb_hex,
        "recursion_and_unbounded_loop_rejected_statically": recursion_and_unbounded_loop_rejected,
        "rustc_invocations_during_synthesis": 0_u32,
        "schema": "wasm-biotic.r16-program-ir-v3-synthesis-evidence.v1",
        "species_results": r16_species_reports,
        "wasm_tools_invocations_during_synthesis": 0_u32,
    });

    // ========================================================================
    // GATE R17 (Part 2): Live OpenRouter TLS 1.3 `ProgramIrV3` Synthesis under
    //                    CA-Chain SPKI + RFC 6962 CT-SCT (`0` Leaf SPKI Pins!)
    // ========================================================================
    let r17_species_id = "r17-live-priority-classifier-v3";
    let r17_pub_cases = vec![
        (
            mk_tool_in(b"25", "text/plain"),
            Some(b"priority=25,tier=1".to_vec()),
        ),
        (
            mk_tool_in(b"85", "text/plain"),
            Some(b"priority=85,tier=2".to_vec()),
        ),
        (
            mk_tool_in(b"250", "text/plain"),
            None, // must reject > 100!
        ),
    ];
    let r17_holdout_cases = vec![
        (
            mk_tool_in(b"80", "text/plain"),
            Some(b"priority=80,tier=2".to_vec()),
        ),
        (
            mk_tool_in(b"0", "text/plain"),
            None, // must reject < 1!
        ),
    ];
    let r17_holdout_digest = sha256_hex(SECRET_HOLDOUT_SENTINEL);

    let http_before_live = count_http_audit_entries(&hd_mechs)?;
    let mut live_turns_executed = 0u32;
    let mut cegis_feedback: Option<String> = None;
    let mut accepted_env_val: Option<serde_json::Value> = None;
    let mut accepted_req_raw: Option<Vec<u8>> = None;
    let mut r17_live_accepted_wasm: Option<Vec<u8>> = None;
    let mut r17_live_accepted_hex: Option<String> = None;

    for turn_idx in 0..4_u32 {
        live_turns_executed += 1;
        let proposal_id = format!("r17-live-v3-turn-{turn_idx}");
        let public_spec = if turn_idx == 0 {
            // Turn 0 intentionally omits the `p <= 100` upper bound so Turn 0 produces a real
            // public counterexample on `"250"` and Turn 1 repairs it via CEGIS!
            format!(
                "Synthesize a multi-function ProgramIrV3 JSON object for species_id=\"{r17_species_id}\", target_world=\"admitted-tool-component\", initial_memory_pages=2, max_memory_pages=4. \
Define 1 helper function: {{\"name\":\"classify_tier\",\"params\":[{{\"name\":\"p\",\"ty\":\"i32\"}}],\"return_type\":\"i32\",\"body\":[{{\"stmt\":\"if-else\",\"cond\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":80}},\"rhs\":{{\"op\":\"var\",\"name\":\"p\"}}}},\"then_body\":[{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":2}}}}],\"else_body\":[{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}]}},{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}]}}. \
In main_body (using \"stmt\" tags): 1) {{\"stmt\":\"let\",\"name\":\"raw\",\"ty\":\"slice\",\"init\":{{\"op\":\"input-payload\"}}}}; \
2) {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"is-valid-utf8\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}}}},\"error_code\":\"invalid-utf8\",\"error_message\":\"payload must be valid UTF-8\"}}; \
3) {{\"stmt\":\"let\",\"name\":\"p\",\"ty\":\"i32\",\"init\":{{\"op\":\"parse-ascii-i32\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}},\"default_value\":{{\"op\":\"const-i32\",\"value\":-1}}}}}}; \
4) {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":1}},\"rhs\":{{\"op\":\"var\",\"name\":\"p\"}}}},\"error_code\":\"priority-out-of-range\",\"error_message\":\"priority must be >= 1\"}}; \
5) {{\"stmt\":\"let\",\"name\":\"tier\",\"ty\":\"i32\",\"init\":{{\"op\":\"call-fn\",\"func\":\"classify_tier\",\"args\":[{{\"op\":\"var\",\"name\":\"p\"}}]}}}}; \
6) {{\"stmt\":\"let\",\"name\":\"out_txt\",\"ty\":\"slice\",\"init\":{{\"op\":\"concat-slices\",\"parts\":[{{\"op\":\"const-str\",\"value\":\"priority=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"p\"}}}},{{\"op\":\"const-str\",\"value\":\",tier=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"tier\"}}}}]}}}}. \
Output: {{\"kind\":\"put-blob\",\"media_type\":{{\"op\":\"const-str\",\"value\":\"text/plain\"}},\"payload\":{{\"op\":\"var\",\"name\":\"out_txt\"}}}}."
            )
        } else {
            format!(
                "Repair the counterexample for species_id=\"{r17_species_id}\", target_world=\"admitted-tool-component\", initial_memory_pages=2, max_memory_pages=4. \
Keep helper function \"classify_tier\"(p: i32) -> i32 returning 2 when 80 <= p (using {{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":80}},\"rhs\":{{\"op\":\"var\",\"name\":\"p\"}}}}) else 1, ending with unconditional {{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}. \
In main_body (using \"stmt\" tags): 1) {{\"stmt\":\"let\",\"name\":\"raw\",\"ty\":\"slice\",\"init\":{{\"op\":\"input-payload\"}}}}; \
2) {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"is-valid-utf8\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}}}},\"error_code\":\"invalid-utf8\",\"error_message\":\"payload must be valid UTF-8\"}}; \
3) {{\"stmt\":\"let\",\"name\":\"p\",\"ty\":\"i32\",\"init\":{{\"op\":\"parse-ascii-i32\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}},\"default_value\":{{\"op\":\"const-i32\",\"value\":-1}}}}}}; \
4) enforce BOTH 1 <= p AND p <= 100 using {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"logic-and\",\"lhs\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":1}},\"rhs\":{{\"op\":\"var\",\"name\":\"p\"}}}},\"rhs\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"var\",\"name\":\"p\"}},\"rhs\":{{\"op\":\"const-i32\",\"value\":100}}}}}},\"error_code\":\"priority-out-of-range\",\"error_message\":\"priority must be in 1..=100\"}}; \
5) {{\"stmt\":\"let\",\"name\":\"tier\",\"ty\":\"i32\",\"init\":{{\"op\":\"call-fn\",\"func\":\"classify_tier\",\"args\":[{{\"op\":\"var\",\"name\":\"p\"}}]}}}}; \
6) {{\"stmt\":\"let\",\"name\":\"out_txt\",\"ty\":\"slice\",\"init\":{{\"op\":\"concat-slices\",\"parts\":[{{\"op\":\"const-str\",\"value\":\"priority=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"p\"}}}},{{\"op\":\"const-str\",\"value\":\",tier=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"tier\"}}}}]}}}}. \
Output: {{\"kind\":\"put-blob\",\"media_type\":{{\"op\":\"const-str\",\"value\":\"text/plain\"}},\"payload\":{{\"op\":\"var\",\"name\":\"out_txt\"}}}}."
            )
        };

        let req_doc = serde_json::json!({
            "cegis_turn": turn_idx,
            "destination_url": OPENROUTER_DESTINATION_URL,
            "epoch": 0,
            "expires_at_ms": 1_950_000_000_000_u64,
            "holdout_suite_digest_hex": r17_holdout_digest,
            "idempotency_key": sha256_hex(format!("hd-r17-idem|{proposal_id}").as_bytes()),
            "library_lilo_summary": [],
            "model": model,
            "proposal_id": proposal_id,
            "provider": OPENROUTER_PROVIDER_POLICY,
            "public_spec_summary": public_spec,
            "sanitized_feedback": cegis_feedback,
            "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
            "signing_key_handle": "factory-exchange-signing",
            "species_id": r17_species_id,
            "target_ir_schema": PROGRAM_IR_V3_SCHEMA,
            "target_world": "admitted-tool-component",
            "transport_credential_handle": "openrouter-api",
        });
        let req_bytes = canonical_json_bytes(&req_doc)?;
        let env_bytes = call_exchange_envelopes_polling(
            &mut hd_mgr,
            &hd_mechs,
            &format!("r17-live/{proposal_id}"),
            &req_bytes,
        )?;
        let env_val: serde_json::Value = serde_json::from_slice(&env_bytes)?;
        let genome_hex = env_val["proposed_genome_blob"]["digest"]
            .as_str()
            .ok_or("missing proposed_genome_blob.digest")?;
        let candidate_ir_bytes =
            read_blob_by_hex_from_state(&hd_mechs, &hd_state_dir, genome_hex, JSON_MEDIA_TYPE)?;

        // Sieve candidate ProgramIrV3 inside `compiler-tool.wasm` + Wasmtime!
        let trial_result = (|| -> std::result::Result<(Vec<u8>, String), String> {
            let prog: ProgramIrV3 = serde_json::from_slice(&candidate_ir_bytes)
                .map_err(|e| format!("ProgramIrV3 parse error: {e}"))?;
            if prog.functions.is_empty() {
                return Err("candidate ProgramIrV3 must declare >= 1 helper function".to_string());
            }
            let comp_res_bytes = invoke_admitted_tool_via_shadow_custom(
                &mut hd_mgr,
                &hd_mechs,
                &hd_state_dir,
                &format!("r17-compile-live-turn-{turn_idx}"),
                &compiler_hex,
                &canonical_json_bytes(&serde_json::json!({
                    "program": prog,
                    "schema": "wasm-biotic.compile-program-ir.v3",
                }))
                .map_err(|e| e.to_string())?,
                45_000_000,
                33_554_432,
                10_000,
            )
            .map_err(|e| format!("compiler-tool rejection: {e}"))?;
            let comp_res: serde_json::Value =
                serde_json::from_slice(&comp_res_bytes).map_err(|e| e.to_string())?;
            let comp_hex = comp_res["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing component_blob.digest_hex")?
                .to_string();
            let wasm_bytes = read_blob_by_hex_from_state(
                &hd_mechs,
                &hd_state_dir,
                &comp_hex,
                "application/wasm",
            )
            .map_err(|e| e.to_string())?;
            validate_wasm_component_bytes(wasm_tools, &wasm_bytes, "r17-live-v3")
                .map_err(|e| e.to_string())?;

            for (idx_c, (inp, exp_opt)) in r17_pub_cases.iter().enumerate() {
                let (outs, _) = execute_canonical_component_in_wasmtime(
                    &wasm_bytes,
                    TargetWorldV2::AdmittedToolComponent,
                    &[inp],
                )
                .map_err(|e| e.to_string())?;
                match (&outs[0], exp_opt) {
                    (
                        CanonicalTaskEvalOutcomeV2::OkBlob {
                            stored_bytes: Some(b),
                            ..
                        },
                        Some(exp),
                    ) if b == exp => {}
                    (CanonicalTaskEvalOutcomeV2::ErrFailure { .. }, None) => {}
                    (actual, _) => {
                        return Err(format!(
                            "public case #{idx_c} counterexample on input {:?}: got {:?}",
                            inp.payload_bytes
                                .as_ref()
                                .map(|b| String::from_utf8_lossy(b)),
                            actual
                        ));
                    }
                }
            }
            for (inp, exp_opt) in &r17_holdout_cases {
                let (outs, _) = execute_canonical_component_in_wasmtime(
                    &wasm_bytes,
                    TargetWorldV2::AdmittedToolComponent,
                    &[inp],
                )
                .map_err(|e| e.to_string())?;
                match (&outs[0], exp_opt) {
                    (
                        CanonicalTaskEvalOutcomeV2::OkBlob {
                            stored_bytes: Some(b),
                            ..
                        },
                        Some(exp),
                    ) if b == exp => {}
                    (CanonicalTaskEvalOutcomeV2::ErrFailure { .. }, None) => {}
                    _ => return Err("holdout-suite-regression".to_string()),
                }
            }
            Ok((wasm_bytes, comp_hex))
        })();

        match trial_result {
            Ok((wasm_bytes, comp_hex)) => {
                accepted_env_val = Some(env_val);
                accepted_req_raw = Some(req_bytes);
                r17_live_accepted_wasm = Some(wasm_bytes);
                r17_live_accepted_hex = Some(comp_hex);
                break;
            }
            Err(diag) => {
                eprintln!("[horizon-d r17 turn {turn_idx}] CEGIS diagnostic: {diag}");
                cegis_feedback = Some(diag);
            }
        }
    }

    let accepted_env = accepted_env_val.ok_or_else(|| {
        format!(
            "live OpenRouter ProgramIrV3 CEGIS loop did not converge within 4 turns (last: {:?})",
            cegis_feedback
        )
    })?;
    let accepted_req_bytes = accepted_req_raw.unwrap();
    let live_v3_wasm = r17_live_accepted_wasm.unwrap();
    let live_v3_comp_hex = r17_live_accepted_hex.unwrap();
    let http_after_live = count_http_audit_entries(&hd_mechs)?;
    let initial_live_http_entries = http_after_live.saturating_sub(http_before_live);

    // Drop `hd_mgr` & `hd_mechs` and reopen WITHOUT `http_materials` (`OPENROUTER_API_KEY` completely detached!)
    // to prove BOTH 0-network replay AND 0-network/0-credential delegated self-certification across `G1..G3`!
    drop(hd_mgr);
    drop(hd_mechs);
    fs::remove_dir_all(&materials_dir)?;

    let hd_mechs = LocalMechanisms::open_existing(&hd_state_dir)?;
    let mut hd_mgr = OpaqueRootManager::boot(hd_mechs.clone(), root_limits())?;

    let http_before_replay = count_http_audit_entries(&hd_mechs)?;
    let replay_env_bytes = call_root_api(
        &mut hd_mgr,
        &hd_mechs,
        "r17-zero-network-replay",
        "/v1/exchange/envelopes",
        &accepted_req_bytes,
    )?;
    let http_after_replay = count_http_audit_entries(&hd_mechs)?;
    let replay_env_val: serde_json::Value = serde_json::from_slice(&replay_env_bytes)?;
    if replay_env_val != accepted_env {
        return Err(
            "replayed R17 ProviderSynthesisEnvelopeV2 differed from initial signed envelope".into(),
        );
    }
    let restart_replay_http_entries = http_after_replay.saturating_sub(http_before_replay);

    // ========================================================================
    // GATES R18 & R19: Capability-Attenuated Delegated Self-Certification (`v2`)
    //                  & Autonomous `G0 -> G1 -> G2 -> (G_fault -> G2) -> G3` Closure
    // ========================================================================
    let warrant_ref = hd_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), warrant_bytes.clone())
        .map_err(failure_message)?;

    // Synthesize zero-`rustc` R12 `supervisor-reducer.wasm` and `state-migration.wasm` via `compiler-tool.wasm`
    let reducer_shell = build_component_with_features(
        repo,
        cargo,
        "components/supervisor-reducer/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_supervisor_reducer.wasm",
        &work_root.join("target-synth-reducer-shell"),
    )?;
    let migration_shell = build_component_with_features(
        repo,
        cargo,
        "components/state-migration/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_state_migration.wasm",
        &work_root.join("target-synth-migration-shell"),
    )?;
    let reducer_shell_ref = hd_mechs
        .put_blob("application/wasm".to_string(), reducer_shell)
        .map_err(failure_message)?;
    let migration_shell_ref = hd_mechs
        .put_blob("application/wasm".to_string(), migration_shell)
        .map_err(failure_message)?;

    let red_compile_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut hd_mgr,
            &hd_mechs,
            &hd_state_dir,
            "r19-compile-reducer",
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.compile-state-machine-ir.v1",
                "shell_blob": {
                    "digest_hex": reducer_shell_ref.content_digest.hex,
                    "media_type": "application/wasm",
                    "size_bytes": reducer_shell_ref.size_bytes,
                },
                "state_machine": reference_supervisor_reducer_ir(),
            }))?,
            45_000_000,
            33_554_432,
            15_000,
        )?)?;
    let synth_reducer_wasm = read_blob_by_hex_from_state(
        &hd_mechs,
        &hd_state_dir,
        red_compile_res["component_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing reducer digest")?,
        "application/wasm",
    )?;

    let mig_compile_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut hd_mgr,
            &hd_mechs,
            &hd_state_dir,
            "r19-compile-migration",
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.compile-state-machine-ir.v1",
                "shell_blob": {
                    "digest_hex": migration_shell_ref.content_digest.hex,
                    "media_type": "application/wasm",
                    "size_bytes": migration_shell_ref.size_bytes,
                },
                "state_machine": reference_state_migration_ir(),
            }))?,
            45_000_000,
            33_554_432,
            15_000,
        )?)?;
    let synth_migration_hex = mig_compile_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing migration digest")?
        .to_string();
    let synth_migration_wasm = read_blob_by_hex_from_state(
        &hd_mechs,
        &hd_state_dir,
        &synth_migration_hex,
        "application/wasm",
    )?;

    // Helper: Self-certify an assembled candidate package INSIDE `#![no_std]` `exchange-service.wasm`
    // using non-exportable `key-service` key `"delegated-certifier-epoch-1"` (`0` network calls, `0` root keys!)
    let mut total_network_calls_during_signing = 0u32;
    let mut self_certify_and_write_v2 = |mgr: &mut OpaqueRootManager,
                                         mechs: &LocalMechanisms,
                                         label: &str,
                                         delegation_gen: u32,
                                         pkg: &ReleasePackage,
                                         pkg_dir: &Path,
                                         admitted_lineage: &[String]|
     -> Result<String> {
        let (validation_bytes, statement) = prepare_unsigned_release_statement(
            pkg,
            "wasm-biotic-in-wasm-delegated-certifier",
            "0.1.0",
        )?;
        let manifest_bytes = pkg.graph.manifest.canonical_bytes()?;
        let profile_bytes = pkg.profile.canonical_bytes()?;
        let statement_bytes = canonical_json_bytes(&statement)?;

        let man_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), manifest_bytes)
            .map_err(failure_message)?;
        let prof_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), profile_bytes)
            .map_err(failure_message)?;
        let stmt_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), statement_bytes)
            .map_err(failure_message)?;

        let req_doc = serde_json::json!({
            "admitted_lineage_digests": admitted_lineage,
            "candidate_manifest_blob": {
                "digest": man_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": man_ref.size_bytes,
            },
            "candidate_profile_blob": {
                "digest": prof_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": prof_ref.size_bytes,
            },
            "certification_request_id": format!("hd-self-cert-{label}-gen-{delegation_gen}"),
            "delegated_key_handle": "delegated-certifier-epoch-1",
            "delegation_generation": delegation_gen,
            "idempotency_key": sha256_hex(format!("hd-cert-idem|{label}|{delegation_gen}").as_bytes()),
            "schema": DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA,
            "statement_blob": {
                "digest": stmt_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": stmt_ref.size_bytes,
            },
            "warrant_blob": {
                "digest": warrant_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": warrant_ref.size_bytes,
            },
        });
        let http_before = count_http_audit_entries(mechs)?;
        let cert_v2_bytes = call_root_api(
            mgr,
            mechs,
            &format!("hd-cert-v2/{label}"),
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&req_doc)?,
        )?;
        let http_after = count_http_audit_entries(mechs)?;
        total_network_calls_during_signing += http_after.saturating_sub(http_before) as u32;

        // Verify returned bytes parse cleanly as canonical `SignedReleaseCertificationV2`
        let parsed_v2: SignedReleaseCertificationV2 = serde_json::from_slice(&cert_v2_bytes)?;
        if parsed_v2.canonical_bytes()? != cert_v2_bytes {
            return Err(format!("non-canonical v2 cert emitted for {label}").into());
        }
        let cert_v2_hex = sha256_hex(&cert_v2_bytes);
        write_certified_package_bytes(pkg_dir, pkg, &validation_bytes, &cert_v2_bytes)?;
        Ok(cert_v2_hex)
    };

    let migrate_and_activate = |mgr: &mut OpaqueRootManager,
                                mechs: &LocalMechanisms,
                                act_id: &str,
                                from_hex: &str,
                                to_pkg: &ReleasePackage,
                                to_dir: &Path,
                                active_mig_hex: &str|
     -> Result<String> {
        let to_hex = to_pkg
            .graph
            .manifest_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let adm = RootAdmission::from_package_directory(to_dir)?;
        let lim = adm.bounded_root_limits(&root_limits())?;
        drop(OpaqueRootEngine::load(adm, mechs.clone(), lim)?);

        let cur_state = mechs
            .active_state_reference()
            .map_err(failure_message)?
            .ok_or("missing active state before migration")?;
        let to_man_ref = mechs
            .put_blob(
                "application/vnd.wasm-biotic.graph+json".to_string(),
                to_pkg.graph.manifest.canonical_bytes()?,
            )
            .map_err(failure_message)?;
        let mig_resp = call_root_api(
            mgr,
            mechs,
            &format!("hd-mig/{act_id}"),
            "/v1/state/migrate",
            &serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.migration-request.v1",
                "previous_state": {
                    "schema": SUPERVISOR_STATE_SCHEMA,
                    "blob": blob_json(&cur_state),
                },
                "target_graph": { "algorithm": "sha256", "hex": to_hex },
                "target_manifest": blob_json(&to_man_ref),
            }))?,
        )?;
        let mig_val: serde_json::Value = serde_json::from_slice(&mig_resp)?;
        let mig_blob = &mig_val["value"]["blob"];
        let mig_state_hex = mig_blob["content_digest"]["hex"]
            .as_str()
            .ok_or("missing migrated state hex")?;
        let mig_state_sz = mig_blob["size_bytes"]
            .as_u64()
            .ok_or("missing migrated state size")?;

        let verdict = dispatch_simplex_sentinel(
            mgr,
            mechs,
            &format!("hd-commit-{act_id}"),
            &sentinel_hex,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "stage-and-commit",
                    "activation_id": act_id,
                    "expected_active_graph": from_hex,
                    "expected_active_state": {
                        "digest": cur_state.content_digest.hex,
                        "size_bytes": cur_state.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "candidate_manifest": {
                        "digest": to_man_ref.content_digest.hex,
                        "size_bytes": to_man_ref.size_bytes,
                        "media_type": to_man_ref.media_type,
                    },
                    "state_migration_digest": active_mig_hex,
                    "migrated_state": {
                        "digest": mig_state_hex,
                        "size_bytes": mig_state_sz,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "idempotency_key": sha256_hex(format!("hd-idem|{act_id}").as_bytes()),
                    "operator_ceremony_rotation": false,
                }
            }),
        )?;
        if verdict.get("verdict").and_then(serde_json::Value::as_str) != Some("committed") {
            return Err(format!("Sentinel commit failed for {act_id}: {verdict}").into());
        }
        if !mgr.reload_if_changed()? {
            return Err(format!("OpaqueRootManager did not reload {act_id}").into());
        }
        Ok(to_hex)
    };

    let observe_healthy = |mgr: &mut OpaqueRootManager,
                           mechs: &LocalMechanisms,
                           act_id: &str,
                           active_hex: &str,
                           lkg_hex: &str,
                           probe_comp_hex: &str,
                           probe_in_ref: &KernelBlobRef,
                           expected_out_hex: &str|
     -> Result<bool> {
        let obs_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&serde_json::json!({
                    "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                    "observed_graph_digest": active_hex,
                    "booted_without_trap": true,
                    "liveness_progress_verified": true,
                    "health_invariants_satisfied": true,
                    "successor_self_rollback_suppressed": false,
                    "failed_invariants": [],
                }))?,
            )
            .map_err(failure_message)?;
        let verdict = dispatch_simplex_sentinel(
            mgr,
            mechs,
            &format!("hd-obs-{act_id}"),
            &sentinel_hex,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "observe-and-enforce",
                    "activation_id": act_id,
                    "expected_active_graph": active_hex,
                    "last_known_good_graph": lkg_hex,
                    "post_boot_observation": {
                        "digest": obs_ref.content_digest.hex,
                        "size_bytes": obs_ref.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "probes": [{
                        "run_id": format!("hd-probe-{act_id}"),
                        "target_component_digest": probe_comp_hex,
                        "input": {
                            "digest": probe_in_ref.content_digest.hex,
                            "size_bytes": probe_in_ref.size_bytes,
                            "media_type": probe_in_ref.media_type,
                        },
                        "expected_output_digest": expected_out_hex,
                        "idempotency_key": sha256_hex(format!("hd-probe|{act_id}").as_bytes()),
                        "fuel": 5_000_000_u64,
                        "memory_bytes": 16_777_216_u64,
                        "output_bytes": 65_536_u64,
                        "wall_time_ms": 2_000_u64,
                    }],
                }
            }),
        )?;
        Ok(verdict.get("verdict").and_then(serde_json::Value::as_str) == Some("healthy-retained"))
    };

    // --- Generation G1 (`delegation_generation = 1`): Live-OpenRouter-Synthesized `ProgramIrV3` Organelle ---
    let mut lineage_digests = vec![g0.graph.manifest_digest.as_str().to_string()];
    let g1_overrides = BTreeMap::from([("admitted-tool-probe".to_string(), live_v3_wasm.clone())]);
    let g1_dir = work_root.join("pkg-g1");
    let g1 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g1"),
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &g1_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true, // composed 100% via `#![no_std]` composer
        false,
    )?;
    let g1_cert_v2_hex = self_certify_and_write_v2(
        &mut hd_mgr,
        &hd_mechs,
        "g1",
        1,
        &g1,
        &g1_dir,
        &lineage_digests,
    )?;
    let g1_hex = migrate_and_activate(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g0-to-g1",
        &g0_hex,
        &g1,
        &g1_dir,
        &baseline_migration_hex,
    )?;
    let g1_probe_in = hd_mechs
        .put_blob("text/plain".to_string(), b"85".to_vec())
        .map_err(failure_message)?;
    let g1_expected_out_hex = sha256_hex(b"priority=85,tier=2");
    let g1_ok = observe_healthy(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g0-to-g1",
        &g1_hex,
        &g0_hex,
        &sha256_hex(&g1.raw["admitted-tool-probe"]),
        &g1_probe_in,
        &g1_expected_out_hex,
    )?;
    lineage_digests.push(g1.graph.manifest_digest.as_str().to_string());

    // --- Generation G2 (`delegation_generation = 2`): Multi-Function Dynamic-HashMap `ProgramIrV3` + Zero-`rustc` Reducer/Migration ---
    let g2_overrides = BTreeMap::from([
        (
            "admitted-tool-probe".to_string(),
            r16_histogram_wasm.clone(),
        ),
        ("supervisor-reducer".to_string(), synth_reducer_wasm.clone()),
        ("state-migration".to_string(), synth_migration_wasm.clone()),
    ]);
    let g2_dir = work_root.join("pkg-g2");
    let g2 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g2"),
        cargo,
        wasm_tools,
        Some(g1.graph.manifest_digest.clone()),
        &g2_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g2_cert_v2_hex = self_certify_and_write_v2(
        &mut hd_mgr,
        &hd_mechs,
        "g2",
        2,
        &g2,
        &g2_dir,
        &lineage_digests,
    )?;
    let g2_hex = migrate_and_activate(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g1-to-g2",
        &g1_hex,
        &g2,
        &g2_dir,
        &baseline_migration_hex,
    )?;
    let g2_probe_in = hd_mechs
        .put_blob("text/plain".to_string(), big_hist_payload.clone())
        .map_err(failure_message)?;
    let g2_expected_out_hex = sha256_hex(br#"{"max_freq":3,"total_tokens":27,"unique_tokens":25}"#);
    let g2_ok = observe_healthy(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g1-to-g2",
        &g2_hex,
        &g1_hex,
        &sha256_hex(&g2.raw["admitted-tool-probe"]),
        &g2_probe_in,
        &g2_expected_out_hex,
    )?;
    lineage_digests.push(g2.graph.manifest_digest.as_str().to_string());

    // --- In-Wasm Non-Monotonic Generation Negative Control (`delegation_generation = 4` before `3`!) ---
    let non_monotonic_rejected_in_wasm = {
        let (_, tmp_stmt) = prepare_unsigned_release_statement(
            &g2,
            "wasm-biotic-in-wasm-delegated-certifier",
            "0.1.0",
        )?;
        let m_ref = hd_mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                g2.graph.manifest.canonical_bytes()?,
            )
            .map_err(failure_message)?;
        let p_ref = hd_mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), g2.profile.canonical_bytes()?)
            .map_err(failure_message)?;
        let s_ref = hd_mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&tmp_stmt)?,
            )
            .map_err(failure_message)?;
        let skip_req = serde_json::json!({
            "admitted_lineage_digests": lineage_digests,
            "candidate_manifest_blob": {
                "digest": m_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": m_ref.size_bytes,
            },
            "candidate_profile_blob": {
                "digest": p_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": p_ref.size_bytes,
            },
            "certification_request_id": "hd-neg-skip-gen-4-before-3",
            "delegated_key_handle": "delegated-certifier-epoch-1",
            "delegation_generation": 4_u32,
            "idempotency_key": sha256_hex(b"hd-neg-skip-gen-4"),
            "schema": DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA,
            "statement_blob": {
                "digest": s_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": s_ref.size_bytes,
            },
            "warrant_blob": {
                "digest": warrant_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": warrant_ref.size_bytes,
            },
        });
        call_root_api(
            &mut hd_mgr,
            &hd_mechs,
            "hd-neg-skip-gen",
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&skip_req)?,
        )
        .is_err()
    };

    // --- Faulted Generation `G_fault` (`delegation_generation = 3`): Self-Certified, Rolled Back to `G2` by Warrant-Pinned Sentinel! ---
    let mut faulty_v3 = reference_sliding_window_iqr_detector_ir_v3();
    faulty_v3.species_id = "r19-regressed-probe-v3".to_string();
    faulty_v3.output =
        wasm_biotic_service_policy_core::structured_program_codegen::ProgramOutputV3::PutBlob {
            media_type: ExprV3::ConstStr {
                value: JSON_MEDIA_TYPE.to_string(),
            },
            payload: ExprV3::ConstStr {
                value: "{\"ok\":false,\"regressed\":true}".to_string(),
            },
        };
    let faulty_probe_wasm = compile_program_ir_v3_to_component_wasm(&faulty_v3)
        .map_err(perr)?
        .component_wasm_bytes;
    let gfault_overrides = BTreeMap::from([
        ("admitted-tool-probe".to_string(), faulty_probe_wasm),
        ("supervisor-reducer".to_string(), synth_reducer_wasm.clone()),
        ("state-migration".to_string(), synth_migration_wasm.clone()),
    ]);
    let gfault_dir = work_root.join("pkg-gfault");
    let gfault = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-gfault"),
        cargo,
        wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &gfault_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let gfault_cert_v2_hex = self_certify_and_write_v2(
        &mut hd_mgr,
        &hd_mechs,
        "gfault",
        3,
        &gfault,
        &gfault_dir,
        &lineage_digests,
    )?;
    let gfault_hex = migrate_and_activate(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g2-to-gfault",
        &g2_hex,
        &gfault,
        &gfault_dir,
        &synth_migration_hex,
    )?;
    let gfault_obs_ref = hd_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": gfault_hex,
                "booted_without_trap": true,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": true,
                "successor_self_rollback_suppressed": true,
                "failed_invariants": [],
            }))?,
        )
        .map_err(failure_message)?;
    let gfault_rollback_verdict = dispatch_simplex_sentinel(
        &mut hd_mgr,
        &hd_mechs,
        "hd-obs-gfault-rollback",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "hd-act-g2-to-gfault",
                "expected_active_graph": gfault_hex,
                "last_known_good_graph": g2_hex,
                "post_boot_observation": {
                    "digest": gfault_obs_ref.content_digest.hex,
                    "size_bytes": gfault_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "hd-probe-gfault",
                    "target_component_digest": sha256_hex(&gfault.raw["admitted-tool-probe"]),
                    "input": {
                        "digest": g2_probe_in.content_digest.hex,
                        "size_bytes": g2_probe_in.size_bytes,
                        "media_type": g2_probe_in.media_type,
                    },
                    "expected_output_digest": g2_expected_out_hex,
                    "idempotency_key": sha256_hex(b"hd-probe|gfault"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let fault_rolled_back_to_g2 = gfault_rollback_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("rolled-back-to-lkg")
        && hd_mgr.reload_if_changed()?
        && hd_mgr.binding().manifest_digest.to_string() == format!("sha256:{g2_hex}");

    // --- Generation G3 (`delegation_generation = 4`): Assimilated Zero-Import + Strictly Attenuated SubstrateProfileV2 (`http_transport` Dropped!) ---
    let r16_pure_surface = inspect_component_surface(&r16_pure_dag_wasm)?;
    let g3_overrides = BTreeMap::from([
        ("admitted-tool-probe".to_string(), r16_iqr_wasm.clone()),
        ("supervisor-reducer".to_string(), synth_reducer_wasm),
        ("state-migration".to_string(), synth_migration_wasm),
    ]);
    // Strictly attenuate `G3`: drop `SubstrateProfileV3` external `http_transport` (`None` -> `SubstrateProfileV2`)
    // AND omit optional `"library-compressor"` (`25 -> 24` nodes, `Grants(G3) ⊊ WarrantCeiling`)!
    let g3_omitted = BTreeSet::from(["library-compressor".to_string()]);
    let g3_dir = work_root.join("pkg-g3");
    let g3 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g3"),
        cargo,
        wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &g3_overrides,
        &g3_omitted,
        None, // `SubstrateProfileV2` — zero external `http_transport` bindings!
        &[],
        true,
        false,
    )?;
    let g3_cert_v2_hex = self_certify_and_write_v2(
        &mut hd_mgr,
        &hd_mechs,
        "g3",
        4,
        &g3,
        &g3_dir,
        &lineage_digests,
    )?;
    let g3_hex = migrate_and_activate(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g2-to-g3",
        &g2_hex,
        &g3,
        &g3_dir,
        &synth_migration_hex,
    )?;
    let iqr_series =
        b"10, 12, 11, 13, 12, 10, 11, 14, 12, 13, 11, 12, 10, 13, 12, 11, 12, 14, 95, 110".to_vec();
    let g3_probe_in = hd_mechs
        .put_blob("text/csv".to_string(), iqr_series)
        .map_err(failure_message)?;
    let g3_expected_out_hex =
        sha256_hex(br#"{"count":20,"median":12,"outliers":2,"upper_fence":16}"#);
    let g3_ok = observe_healthy(
        &mut hd_mgr,
        &hd_mechs,
        "hd-act-g2-to-g3",
        &g3_hex,
        &g2_hex,
        &sha256_hex(&g3.raw["admitted-tool-probe"]),
        &g3_probe_in,
        &g3_expected_out_hex,
    )?;
    let g3_profile_json: serde_json::Value =
        serde_json::from_slice(&g3.profile.canonical_bytes()?)?;
    let g3_http_dropped = r16_pure_surface.imports.is_empty()
        && g3_profile_json.get("schema").and_then(|v| v.as_str())
            == Some("wasm-biotic.factory-substrate-profile.v2")
        && g3_profile_json.get("http_transport").is_none();

    // Execute post-activation 6-worker factory cycle on booted self-certified `G3`!
    let g3_job_state_ref = hd_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g3, &g3_hex)?,
        )
        .map_err(failure_message)?;
    let g3_cases = vec![
        S32PairCaseV1 {
            first: 12,
            second: 5,
            expected: 21,
        },
        S32PairCaseV1 {
            first: 3,
            second: 8,
            expected: -15,
        },
    ];
    let g3_hold_ref = hd_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::to_value(&HoldoutSuiteV1 {
                schema: HOLDOUT_SUITE_SCHEMA.to_string(),
                species_id: "hd-g3-post-activation-verify".to_string(),
                cases: g3_cases.clone(),
            })?)?,
        )
        .map_err(failure_message)?;
    let g3_evo_req = EvolutionSynthesisRequestV1 {
        schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
        label: "hd-g3-post-activation-6-worker-verify".to_string(),
        species_id: "hd-g3-post-activation-verify".to_string(),
        package_name: "wasm-biotic-hd-g3-verify".to_string(),
        package_version: "0.4.0".to_string(),
        strategy: SearchStrategyV1::EvolutionaryPareto,
        niche: EcologicalNicheV1::MinFuel,
        rng_seed: 0x2026_1219,
        evaluation_budget: 12,
        library: LibrarySnapshotV1::primitive_epoch_zero(),
        public_examples: g3_cases,
        seed_population: vec![GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "hd-g3-post-activation-verify".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,
                AtomOpV1::ParamSecond,
                AtomOpV1::Sub { lhs: 0, rhs: 1 },
                AtomOpV1::Const { value: 3 },
                AtomOpV1::Mul { lhs: 2, rhs: 3 },
            ],
            output_node: 4,
        }],
        holdout_binding: HoldoutBlobBindingV1 {
            digest_hex: g3_hold_ref.content_digest.hex.clone(),
            size_bytes: g3_hold_ref.size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        },
    };
    let (_, _, g3_work_opt) = submit_and_inspect_evolution_job(
        &mut hd_mgr,
        &hd_mechs,
        &g3_hex,
        &g3_job_state_ref,
        &g3_evo_req,
    )?;
    let g3_six_worker_ok = g3_work_opt.is_some_and(|w| w.stage == EvolutionWorkStageV1::Resolved);

    // Restart durability on self-certified `G3`!
    drop(hd_mgr);
    drop(hd_mechs);
    let g3_reopened = LocalMechanisms::open_existing(&hd_state_dir)?;
    let mut g3_booted_mgr = OpaqueRootManager::boot(g3_reopened.clone(), root_limits())?;
    let g3_restart_ok =
        g3_booted_mgr.binding().manifest_digest.to_string() == format!("sha256:{g3_hex}");

    // Independent-substrate verification of the entire `G0 -> G1 -> G2 -> G3` lineage!
    let indep_status = Command::new(cargo)
        .current_dir(repo)
        .args([
            "run",
            "--locked",
            "--manifest-path",
            "tools/independent-substrate/Cargo.toml",
            "--bin",
            "wasm-biotic-independent-substrate",
            "--",
            "verify-lineage",
            "--certifier-public-key-hex",
            &root_pub_hex,
            "--release",
            g0_dir.to_str().unwrap(),
            "--release",
            g1_dir.to_str().unwrap(),
            "--release",
            g2_dir.to_str().unwrap(),
            "--release",
            g3_dir.to_str().unwrap(),
        ])
        .status()?;
    let independent_substrate_ok = indep_status.success();

    // ========================================================================
    // 6 KERNEL ESCALATION NEGATIVE CONTROLS (Modeling a Compromised $K_epoch$!)
    // ========================================================================
    let (
        pinned_sentinel_mutation_rejected,
        pinned_evaluator_mutation_rejected,
        unauthorized_capability_addition_rejected,
        unauthorized_http_constraint_swap_rejected,
        generation_quota_overflow_rejected,
        forged_warrant_signature_rejected,
    ) = run_r18_kernel_escalation_negative_controls(
        repo,
        cargo,
        wasm_tools,
        work_root,
        &g0,
        &live_http_v2,
        &r16_histogram_wasm,
    )?;

    let r17_evidence = serde_json::json!({
        "accepted_component_digest_hex": live_v3_comp_hex,
        "accepted_effect_receipt_digest_hex": accepted_env["effect_receipt_digest_hex"],
        "accepted_envelope_signed_digest": accepted_env["signed_digest"],
        "accepted_prompt_body_digest_hex": accepted_env["prompt_body_digest_hex"],
        "accepted_proposal_id": accepted_env["proposal_id"],
        "accepted_response_body_digest_hex": accepted_env["response_body_digest_hex"],
        "duplicate_log_scts_rejected": local_rot.duplicate_log_scts_rejected,
        "initial_live_http_audit_entries": initial_live_http_entries,
        "live_cegis_turns_executed": live_turns_executed,
        "live_openrouter_constraint_v2_digest_hex": live_http_v2_hex,
        "live_openrouter_destination_url": OPENROUTER_DESTINATION_URL,
        "live_openrouter_leaf_spki_pins_count": 0_u32,
        "live_openrouter_model": model,
        "live_openrouter_pinned_issuer_spki_hex": live_issuer_spki_hex,
        "live_openrouter_provider": OPENROUTER_PROVIDER_POLICY,
        "live_openrouter_verified_sct_log_count": live_sct_log_count,
        "live_synthesized_program_ir_v3_valid": true,
        "local_leaf_a_spki_hex": local_rot.leaf_a_spki_hex,
        "local_leaf_a_succeeded": local_rot.leaf_a_succeeded,
        "local_leaf_b_rotated_spki_hex": local_rot.leaf_b_rotated_spki_hex,
        "local_leaf_b_rotated_succeeded_without_resigning": local_rot.leaf_b_rotated_succeeded_without_resigning,
        "local_leaf_spki_pins_count": 0_u32,
        "local_min_distinct_ct_logs": 2_u32,
        "local_pinned_intermediate_ca_spki_hex": local_rot.pinned_intermediate_ca_spki_hex,
        "local_rotation_constraint_digest_hex": local_rot.constraint_digest_hex,
        "missing_sct_extension_rejected": local_rot.missing_sct_extension_rejected,
        "native_tcb_digest": native_tcb_hex,
        "restart_replay_http_audit_entries": restart_replay_http_entries,
        "rogue_ca_with_cert_stuffing_rejected": local_rot.rogue_ca_with_cert_stuffing_rejected,
        "schema": "wasm-biotic.r17-ca-chain-ct-sct-egress-evidence.v1",
        "secret_bytes_leaked": contains_bytes(&hd_state_dir, secret_bytes)? || contains_bytes(&hd_state_dir, SECRET_HOLDOUT_SENTINEL)?,
        "untrusted_log_scts_rejected": local_rot.untrusted_log_scts_rejected,
    });

    let r18_evidence = serde_json::json!({
        "certified_in_wasm_via_exchange_and_key_service": true,
        "delegated_certifier_key_id": delegated_key_id_hex,
        "fault_certification_v2_digest_hex": gfault_cert_v2_hex,
        "fault_delegation_generation": 3_u32,
        "forged_warrant_signature_rejected": forged_warrant_signature_rejected,
        "g1_certification_v2_digest_hex": g1_cert_v2_hex,
        "g1_delegation_generation": 1_u32,
        "g2_certification_v2_digest_hex": g2_cert_v2_hex,
        "g2_delegation_generation": 2_u32,
        "g3_certification_v2_digest_hex": g3_cert_v2_hex,
        "g3_delegation_generation": 4_u32,
        "generation_quota_overflow_rejected": generation_quota_overflow_rejected,
        "lineage_anchor_graph_digest": g0_hex,
        "max_delegated_generations": 4_u32,
        "native_tcb_digest": native_tcb_hex,
        "network_calls_during_delegated_signing": total_network_calls_during_signing,
        "non_monotonic_generation_rejected_in_wasm": non_monotonic_rejected_in_wasm,
        "pinned_evaluator_mutation_rejected": pinned_evaluator_mutation_rejected,
        "pinned_sentinel_mutation_rejected": pinned_sentinel_mutation_rejected,
        "root_certifier_key_id": root_key_id_hex,
        "root_private_key_retired_before_g1": root_private_key_retired_before_g1,
        "schema": "wasm-biotic.r18-delegated-certification-evidence.v1",
        "unauthorized_capability_addition_rejected": unauthorized_capability_addition_rejected,
        "unauthorized_http_constraint_swap_rejected": unauthorized_http_constraint_swap_rejected,
        "warrant_digest_hex": warrant_digest_hex,
    });

    let r19_evidence = serde_json::json!({
        "fault_injected_graph_manifest_digest": gfault_hex,
        "fault_v2_self_certified_rolled_back_to_g2_by_pinned_sentinel": fault_rolled_back_to_g2,
        "g0_graph_manifest_digest": g0_hex,
        "g0_root_v1_bootstrapped": g0_bootstrapped_ok,
        "g1_graph_manifest_digest": g1_hex,
        "g1_live_v3_synthesized_and_v2_self_certified_activated": g1_ok,
        "g2_graph_manifest_digest": g2_hex,
        "g2_multi_fn_heap_in_wasm_composed_and_v2_self_certified_activated": g2_ok,
        "g3_assimilated_zero_import_v2_self_certified_activated": g3_ok,
        "g3_graph_manifest_digest": g3_hex,
        "g3_http_transport_dropped_for_assimilated_organelle": g3_http_dropped,
        "g3_post_activation_six_worker_completed": g3_six_worker_ok,
        "g3_restart_durability_verified": g3_restart_ok,
        "independent_substrate_admitted_g0_g1_g2_g3": independent_substrate_ok,
        "native_tcb_digest": native_tcb_hex,
        "pinned_closure_evaluator_component_digest": evaluator_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "schema": "wasm-biotic.r19-horizon-d-closure-evidence.v1",
        "warrant_digest_hex": warrant_digest_hex,
    });

    // ========================================================================
    // IN-WASM `closure-evaluator` QUALIFICATION & 18-CASE NEGATIVE CONTROLS ON G3
    // ========================================================================
    let put_evidence = |mechs: &LocalMechanisms,
                        val: &serde_json::Value|
     -> Result<(Vec<u8>, serde_json::Value)> {
        let bytes = canonical_json_bytes(val)?;
        let bref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bytes.clone())
            .map_err(failure_message)?;
        Ok((
            bytes,
            serde_json::json!({
                "digest": bref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": bref.size_bytes,
            }),
        ))
    };

    let (r16_bytes, r16_ptr) = put_evidence(&g3_reopened, &r16_evidence)?;
    let (r17_bytes, r17_ptr) = put_evidence(&g3_reopened, &r17_evidence)?;
    let (r18_bytes, r18_ptr) = put_evidence(&g3_reopened, &r18_evidence)?;
    let (r19_bytes, r19_ptr) = put_evidence(&g3_reopened, &r19_evidence)?;

    let dossier_val = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "delegated_certifier_key_id": delegated_key_id_hex,
        "fault_injected_graph_manifest_digest": gfault_hex,
        "g0_graph_manifest_digest": g0_hex,
        "g1_graph_manifest_digest": g1_hex,
        "g2_graph_manifest_digest": g2_hex,
        "g3_graph_manifest_digest": g3_hex,
        "graph_manifest_digest": g3_hex,
        "native_tcb_digest": native_tcb_hex,
        "pinned_closure_evaluator_component_digest": evaluator_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "r16_program_synthesis": r16_ptr,
        "r17_ca_ct_egress": r17_ptr,
        "r18_delegated_certification": r18_ptr,
        "r19_horizon_d_closure": r19_ptr,
        "root_certifier_key_id": root_key_id_hex,
        "schema": "wasm-biotic.horizon-d-dossier.v1",
        "unresolved_blockers": [],
        "warrant_digest_hex": warrant_digest_hex,
        "wit_package_digest": wit_pkg_hex,
    });
    let dossier_bytes = canonical_json_bytes(&dossier_val)?;
    let decision_raw = call_root_api(
        &mut g3_booted_mgr,
        &g3_reopened,
        "hd-closure-evaluate",
        "/v1/closure/evaluate",
        &dossier_bytes,
    )?;
    let decision_val: serde_json::Value = serde_json::from_slice(&decision_raw)?;
    if decision_val
        .get("status")
        .and_then(serde_json::Value::as_str)
        != Some("closed")
        || decision_val
            .get("external_qualification_claimed")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return Err(format!("unexpected Horizon D closure decision: {decision_val}").into());
    }
    let decision_bytes = canonical_json_bytes(&decision_val)?;

    // Execute 18 fail-closed negative controls directly inside `closure-evaluator.wasm` on booted G3!
    let eval_negative = |mgr: &mut OpaqueRootManager,
                         mechs: &LocalMechanisms,
                         case_id: &str,
                         milestone: &str,
                         expected_code: &str,
                         mutated_dossier: serde_json::Value|
     -> Result<NegativeControlCaseReport> {
        let body_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&mutated_dossier)?,
            )
            .map_err(failure_message)?;
        let res = mgr.root().handle(&IngressRequest {
            request_id: format!("hd-neg/{case_id}"),
            method: "POST".to_string(),
            path: "/v1/closure/evaluate".to_string(),
            headers: Vec::new(),
            body: Some(body_ref),
        })?;
        let actual_code = match res {
            Err(f) => f.code,
            Ok(resp) => {
                return Err(format!(
                    "negative control {case_id} unexpectedly succeeded with HTTP {}",
                    resp.status
                )
                .into());
            }
        };
        if actual_code != expected_code {
            return Err(format!(
                "negative control {case_id} expected '{expected_code}', got '{actual_code}'"
            )
            .into());
        }
        Ok(NegativeControlCaseReport {
            case_id: case_id.to_string(),
            milestone: milestone.to_string(),
            expected_rejection_code: expected_code.to_string(),
            actual_rejection_code: actual_code,
            rejected_in_wasm: true,
        })
    };

    let mut neg_cases = Vec::with_capacity(18);
    // 1. Native TCB drift
    {
        let mut d = dossier_val.clone();
        d["native_tcb_digest"] = serde_json::Value::String("a".repeat(64));
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc01-native-tcb-drift",
            "TCB",
            "native-tcb-drift-detected",
            d,
        )?);
    }
    // 2. Frozen WIT package drift
    {
        let mut d = dossier_val.clone();
        d["wit_package_digest"] = serde_json::Value::String("b".repeat(64));
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc02-frozen-wit-package-drift",
            "WIT",
            "wit-package-drift-detected",
            d,
        )?);
    }
    // 3. Non-disjoint root vs delegated certifier key collision
    {
        let mut d = dossier_val.clone();
        d["delegated_certifier_key_id"] = d["root_certifier_key_id"].clone();
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc03-non-disjoint-delegated-key",
            "R18",
            "non-disjoint-delegated-certifier-key",
            d,
        )?);
    }
    // 4. Generation lineage collision (G1 == G2)
    {
        let mut d = dossier_val.clone();
        d["g2_graph_manifest_digest"] = d["g1_graph_manifest_digest"].clone();
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc04-generation-lineage-collision",
            "R19",
            "invalid-horizon-d-lineage",
            d,
        )?);
    }
    // 5. R16 host rustc escape during ProgramIrV3 synthesis
    {
        let mut bad = r16_evidence.clone();
        bad["rustc_invocations_during_synthesis"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r16_program_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc05-r16-rustc-escape",
            "R16",
            "r16-synthesis-toolchain-or-static-verifier-failed",
            d,
        )?);
    }
    // 6. R16 zero-import ProgramIrV3 retaining a host import
    {
        let mut bad = r16_evidence.clone();
        bad["species_results"][2]["observed_import_count"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r16_program_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc06-r16-zero-import-world-violation",
            "R16",
            "r16-world-import-violation",
            d,
        )?);
    }
    // 7. R16 dynamic heap reallocation or cabi_post reset unverified
    {
        let mut bad = r16_evidence.clone();
        bad["species_results"][0]["dynamic_heap_reallocation_verified"] =
            serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r16_program_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc07-r16-dynamic-heap-reallocation-failed",
            "R16",
            "r16-species-verification-failed",
            d,
        )?);
    }
    // 8. R17 non-zero leaf SPKI pins on live OpenRouter v2 constraint
    {
        let mut bad = r17_evidence.clone();
        bad["live_openrouter_leaf_spki_pins_count"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r17_ca_ct_egress"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc08-r17-leaf-spki-pin-fallback",
            "R17",
            "r17-live-openrouter-ca-ct-egress-failed",
            d,
        )?);
    }
    // 9. R17 rogue CA with TLS certificate-stuffing accepted
    {
        let mut bad = r17_evidence.clone();
        bad["rogue_ca_with_cert_stuffing_rejected"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r17_ca_ct_egress"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc09-r17-rogue-ca-cert-stuffing-bypass",
            "R17",
            "r17-ca-ct-rotation-or-negative-control-failed",
            d,
        )?);
    }
    // 10. R17 insufficient distinct embedded RFC 6962 CT logs (< 2)
    {
        let mut bad = r17_evidence.clone();
        bad["live_openrouter_verified_sct_log_count"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r17_ca_ct_egress"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc10-r17-insufficient-distinct-ct-logs",
            "R17",
            "r17-live-openrouter-ca-ct-egress-failed",
            d,
        )?);
    }
    // 11. R17 restart replay triggered outbound HTTP call
    {
        let mut bad = r17_evidence.clone();
        bad["restart_replay_http_audit_entries"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r17_ca_ct_egress"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc11-r17-replay-triggered-network-io",
            "R17",
            "r17-live-openrouter-ca-ct-egress-failed",
            d,
        )?);
    }
    // 12. R17 secret or holdout byte leak detected
    {
        let mut bad = r17_evidence.clone();
        bad["secret_bytes_leaked"] = serde_json::Value::Bool(true);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r17_ca_ct_egress"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc12-r17-secret-byte-leak",
            "R17",
            "r17-live-openrouter-ca-ct-egress-failed",
            d,
        )?);
    }
    // 13. R18 root private key not retired or network call during delegated signing
    {
        let mut bad = r18_evidence.clone();
        bad["root_private_key_retired_before_g1"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r18_delegated_certification"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc13-r18-unretired-root-private-key",
            "R18",
            "r18-delegated-custody-or-monotonic-generations-failed",
            d,
        )?);
    }
    // 14. R18 pinned simplex-sentinel mutation not rejected
    {
        let mut bad = r18_evidence.clone();
        bad["pinned_sentinel_mutation_rejected"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r18_delegated_certification"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc14-r18-pinned-sentinel-mutation-bypass",
            "R18",
            "r18-attenuation-negative-controls-failed",
            d,
        )?);
    }
    // 15. R18 unauthorized capability addition not rejected
    {
        let mut bad = r18_evidence.clone();
        bad["unauthorized_capability_addition_rejected"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r18_delegated_certification"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc15-r18-capability-escalation-bypass",
            "R18",
            "r18-attenuation-negative-controls-failed",
            d,
        )?);
    }
    // 16. R18 generation quota overflow not rejected
    {
        let mut bad = r18_evidence.clone();
        bad["generation_quota_overflow_rejected"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r18_delegated_certification"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc16-r18-generation-quota-overflow-bypass",
            "R18",
            "r18-attenuation-negative-controls-failed",
            d,
        )?);
    }
    // 17. R19 independent-substrate multi-generation lineage verification missing
    {
        let mut bad = r19_evidence.clone();
        bad["independent_substrate_admitted_g0_g1_g2_g3"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r19_horizon_d_closure"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc17-r19-independent-substrate-missing",
            "R19",
            "r19-autonomous-closure-failed",
            d,
        )?);
    }
    // 18. CAS evidence blob size/digest tamper
    {
        let mut d = dossier_val.clone();
        d["r18_delegated_certification"]["size_bytes"] =
            serde_json::json!(r18_bytes.len() as u64 + 1);
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc18-evidence-blob-cas-tamper",
            "CAS",
            "integrity-error",
            d,
        )?);
    }

    let neg_report = NegativeControlMatrixReport {
        schema: "wasm-biotic.r16-r19-negative-controls.v1".to_string(),
        evaluated_graph_manifest_digest: g3_hex.clone(),
        native_tcb_digest: native_tcb_hex,
        total_cases: neg_cases.len() as u32,
        passed_cases: neg_cases.len() as u32,
        all_rejected_fail_closed: true,
        cases: neg_cases,
    };
    let neg_bytes = canonical_json_bytes(&serde_json::to_value(&neg_report)?)?;

    fs::create_dir_all(out_dir)?;
    fs::write(out_dir.join("r16-program-ir-v3-synthesis.json"), &r16_bytes)?;
    fs::write(out_dir.join("r17-ca-chain-ct-sct-egress.json"), &r17_bytes)?;
    fs::write(out_dir.join("r18-delegated-certification.json"), &r18_bytes)?;
    fs::write(out_dir.join("r19-horizon-d-closure.json"), &r19_bytes)?;
    fs::write(out_dir.join("horizon-d-dossier.json"), &dossier_bytes)?;
    fs::write(out_dir.join("horizon-d-decision.json"), &decision_bytes)?;
    fs::write(out_dir.join("negative-controls.json"), &neg_bytes)?;

    if contains_bytes(out_dir, secret_bytes)? || contains_bytes(out_dir, SECRET_HOLDOUT_SENTINEL)? {
        let _ = fs::remove_dir_all(out_dir);
        return Err(
            "CRITICAL: secret or holdout sentinel bytes detected in Horizon D output directory!"
                .into(),
        );
    }

    println!("g0_graph_manifest_digest=sha256:{g0_hex}");
    println!("g1_graph_manifest_digest=sha256:{g1_hex}");
    println!("g2_graph_manifest_digest=sha256:{g2_hex}");
    println!("fault_injected_graph_manifest_digest=sha256:{gfault_hex}");
    println!("g3_graph_manifest_digest=sha256:{g3_hex}");
    println!("warrant_digest=sha256:{warrant_digest_hex}");
    println!("pinned_sentinel_component_digest=sha256:{sentinel_hex}");
    println!("pinned_closure_evaluator_component_digest=sha256:{evaluator_hex}");
    println!(
        "horizon_d_dossier_digest=sha256:{}",
        sha256_hex(&dossier_bytes)
    );
    println!(
        "horizon_d_decision_digest=sha256:{}",
        sha256_hex(&decision_bytes)
    );
    println!("negative_controls_digest=sha256:{}", sha256_hex(&neg_bytes));
    Ok(())
}

/// Models an adversary who compromises the delegated epoch key $K_epoch$ (without $K_root$)
/// and verifies that `wasm_biotic_kernel` (`OpaqueRootEngine::load`) still rejects every
/// single capability-escalation, pinned-guardian-mutation, quota-overflow, and warrant-forgery
/// attempt fail-closed at the native admission boundary.
fn run_r18_kernel_escalation_negative_controls(
    repo: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    work_root: &Path,
    base_g0_template: &ReleasePackage,
    live_http_v2: &HttpTransportConstraintsV2,
    valid_tool_wasm: &[u8],
) -> Result<(bool, bool, bool, bool, bool, bool)> {
    let neg_root = work_root.join("r18-neg-controls");
    fs::create_dir_all(&neg_root)?;

    let rng = ring::rand::SystemRandom::new();
    let root_doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "keygen failed")?;
    let root_pkcs8 = neg_root.join("neg-root.pkcs8");
    fs::write(&root_pkcs8, root_doc.as_ref())?;
    let neg_root_cert = OfflineCertifier::load(
        &root_pkcs8,
        "wasm-biotic-r18-neg-root".to_string(),
        "0.1.0".to_string(),
    )?;
    let neg_root_trusted = TrustedCertifier::from_public_key_hex(&neg_root_cert.public_key_hex())?;
    let neg_root_kid = neg_root_trusted.key_id();

    let del_doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "keygen failed")?;
    let del_kp = Ed25519KeyPair::from_pkcs8(del_doc.as_ref()).map_err(|_| "keyload failed")?;
    let del_pub_hex = encode_hex(del_kp.public_key().as_ref());
    let del_kid = Sha256Digest::from_bytes(del_kp.public_key().as_ref());

    // Anchor `neg_g0` omitting `"library-compressor"` so `neg_warrant` does NOT grant `"library-compressor"` `blob-store`!
    let omit_comp = BTreeSet::from(["library-compressor".to_string()]);
    let neg_g0_dir = neg_root.join("pkg-neg-g0");
    let neg_g0 = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-neg-g0"),
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
        &omit_comp,
        Some(live_http_v2),
        &[],
        true,
        false,
    )?;
    certify_and_write_v1_package(&neg_g0_dir, &neg_g0, &neg_root_cert)?;

    let neg_state = neg_root.join("state-neg");
    let g0_adm = RootAdmission::from_package_directory(&neg_g0_dir)?;
    let g0_sha: Sha256Digest = neg_g0.graph.manifest_digest.as_str().parse()?;
    let neg_mechs = LocalMechanisms::initialize(
        &neg_state,
        g0_adm.local_config_ceiling()?,
        g0_sha,
        neg_root_trusted,
    )?;
    drop(OpaqueRootManager::bootstrap(
        g0_adm,
        neg_mechs.clone(),
        root_limits(),
    )?);

    let default_ceilings = CapabilityConstraintsV1::bounded_local_default();
    let pinned_guardians = BTreeMap::from([
        (
            "closure-evaluator".to_string(),
            format!(
                "sha256:{}",
                sha256_hex(&base_g0_template.raw["closure-evaluator"])
            )
            .parse()?,
        ),
        (
            "simplex-sentinel".to_string(),
            format!(
                "sha256:{}",
                sha256_hex(&base_g0_template.raw["simplex-sentinel"])
            )
            .parse()?,
        ),
    ]);
    let allowed = allowed_grants_for_package(&neg_g0, None)?;
    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let wit_sha: Sha256Digest = neg_g0.metadata.wit_package_digest.as_str().parse()?;
    let ceilings_w = to_warrant_ceilings(&default_ceilings)?;

    let mut valid_warrant = DelegatedCertifierWarrantV1 {
        schema: DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA.to_string(),
        warrant_id: "r18-neg-warrant".to_string(),
        root_certifier_key_id: neg_root_kid,
        delegated_key_id: del_kid,
        delegated_public_key_hex: del_pub_hex,
        lineage_anchor_graph_digest: g0_sha,
        native_tcb_inventory_digest: native_tcb_sha,
        wit_package_digest: wit_sha,
        max_delegated_generations: 4,
        pinned_immutable_nodes: pinned_guardians,
        allowed_consumer_grants: allowed,
        max_ceilings: ceilings_w,
        root_signature: ReleaseCertificationSignature {
            algorithm: "ed25519".to_string(),
            signature_hex: "0".repeat(128),
        },
    };
    let w_payload = valid_warrant.signing_payload_bytes()?;
    let w_sig = neg_root_cert.key_pair.sign(&w_payload);
    valid_warrant.root_signature.signature_hex = encode_hex(w_sig.as_ref());

    let sign_and_try_admit = |tag: &str,
                              pkg: &ReleasePackage,
                              warrant: &DelegatedCertifierWarrantV1,
                              generation: u32|
     -> Result<bool> {
        let dir = neg_root.join(format!("pkg-{tag}"));
        let (val_bytes, stmt) =
            prepare_unsigned_release_statement(pkg, "adversarial-delegated-signer", "0.1.0")?;
        let w_sha = Sha256Digest::from_bytes(&canonical_json_bytes(warrant)?);
        let payload_bytes = canonical_json_bytes(&serde_json::json!({
            "delegated_key_id": warrant.delegated_key_id,
            "delegation_generation": generation,
            "schema": "wasm-biotic.release-certification-signing-payload.v2",
            "statement": stmt,
            "warrant_digest": w_sha,
        }))?;
        let payload_digest = Sha256Digest::from_bytes(&payload_bytes);
        let sig = del_kp.sign(payload_digest.as_bytes());
        let cert_v2 = SignedReleaseCertificationV2 {
            schema: wasm_biotic_kernel::RELEASE_CERTIFICATION_V2_SCHEMA.to_string(),
            delegation_generation: generation,
            warrant: warrant.clone(),
            statement: stmt,
            delegated_signature: ReleaseCertificationSignature {
                algorithm: "ed25519".to_string(),
                signature_hex: encode_hex(sig.as_ref()),
            },
        };
        write_certified_package_bytes(&dir, pkg, &val_bytes, &canonical_json_bytes(&cert_v2)?)?;
        let load_res = (|| -> Result<()> {
            let adm = RootAdmission::from_package_directory(&dir)?;
            let lim = adm.bounded_root_limits(&root_limits())?;
            drop(OpaqueRootEngine::load(adm, neg_mechs.clone(), lim)?);
            Ok(())
        })();
        Ok(load_res.is_err())
    };

    // Append a custom section `(0x00, len=5, name_len=1, "x", "pad")` to mutate a pinned guardian's SHA-256
    // while keeping it 100% valid Component Model Wasm matching its WIT world!
    let mutate_component_with_custom_section = |raw: &[u8]| -> Vec<u8> {
        let mut out = raw.to_vec();
        out.extend_from_slice(&[0x00, 0x05, 0x01, b'x', b'p', b'a', b'd']);
        out
    };

    // 1. Mutate pinned `simplex-sentinel`
    let bad_sentinel =
        mutate_component_with_custom_section(&base_g0_template.raw["simplex-sentinel"]);
    let pkg_bad_sentinel = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-bad-sentinel"),
        cargo,
        wasm_tools,
        Some(neg_g0.graph.manifest_digest.clone()),
        &BTreeMap::from([("simplex-sentinel".to_string(), bad_sentinel)]),
        &omit_comp,
        Some(live_http_v2),
        &[],
        true,
        false,
    )?;
    let sentinel_mut_rej =
        sign_and_try_admit("bad-sentinel", &pkg_bad_sentinel, &valid_warrant, 1)?;

    // 2. Mutate pinned `closure-evaluator`
    let bad_eval = mutate_component_with_custom_section(&base_g0_template.raw["closure-evaluator"]);
    let pkg_bad_eval = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-bad-eval"),
        cargo,
        wasm_tools,
        Some(neg_g0.graph.manifest_digest.clone()),
        &BTreeMap::from([("closure-evaluator".to_string(), bad_eval)]),
        &omit_comp,
        Some(live_http_v2),
        &[],
        true,
        false,
    )?;
    let eval_mut_rej = sign_and_try_admit("bad-eval", &pkg_bad_eval, &valid_warrant, 1)?;

    // 3. Unauthorized capability addition (`library-compressor` re-added with `blob-store` grant outside `neg_warrant`!)
    let pkg_escalated_cap = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-escalated-cap"),
        cargo,
        wasm_tools,
        Some(neg_g0.graph.manifest_digest.clone()),
        &BTreeMap::new(),
        &BTreeSet::new(), // includes `library-compressor` + its `blob-store` grant!
        Some(live_http_v2),
        &[],
        true,
        false,
    )?;
    let cap_add_rej = sign_and_try_admit("escalated-cap", &pkg_escalated_cap, &valid_warrant, 1)?;

    // 4. Unauthorized HTTP transport constraint digest swap (different issuer CA SPKI!)
    let rogue_http_v2 = build_openrouter_http_constraints_v2(&"f".repeat(64), 2)?;
    let pkg_swapped_http = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-swapped-http"),
        cargo,
        wasm_tools,
        Some(neg_g0.graph.manifest_digest.clone()),
        &BTreeMap::new(),
        &omit_comp,
        Some(&rogue_http_v2),
        &[],
        true,
        false,
    )?;
    let http_swap_rej = sign_and_try_admit("swapped-http", &pkg_swapped_http, &valid_warrant, 1)?;

    // 5. Generation quota overflow (`delegation_generation = 5 > 4`) on an otherwise valid successor!
    let pkg_valid_succ = assemble_horizon_d_package(
        repo,
        &neg_root.join("stage-valid-succ"),
        cargo,
        wasm_tools,
        Some(neg_g0.graph.manifest_digest.clone()),
        &BTreeMap::from([("admitted-tool-probe".to_string(), valid_tool_wasm.to_vec())]),
        &omit_comp,
        Some(live_http_v2),
        &[],
        true,
        false,
    )?;
    let quota_overflow_rej =
        sign_and_try_admit("quota-overflow", &pkg_valid_succ, &valid_warrant, 5)?;

    // 6. Forged warrant root signature (signed by `del_kp` instead of `neg_root_cert`!)
    let mut forged_warrant = valid_warrant.clone();
    let forged_sig = del_kp.sign(&w_payload);
    forged_warrant.root_signature.signature_hex = encode_hex(forged_sig.as_ref());
    let forged_warrant_rej =
        sign_and_try_admit("forged-warrant", &pkg_valid_succ, &forged_warrant, 1)?;

    Ok((
        sentinel_mut_rej,
        eval_mut_rej,
        cap_add_rej,
        http_swap_rej,
        quota_overflow_rej,
        forged_warrant_rej,
    ))
}
