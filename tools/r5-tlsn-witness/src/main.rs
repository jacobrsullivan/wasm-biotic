#![forbid(unsafe_code)]

//! Cross-host two-party MPC-TLS (`tlsnotary/tlsn` v0.1.0-beta.1) provenance witness
//! for Wasm-Biotic R5 (`R5-C2`).
//!
//! Subcommands:
//! - `notary`: runs the separate 2PC MPC-TLS Notary/Verifier TCP service without
//!   ever receiving the provider API credential.
//! - `prove`: runs the 2PC MPC-TLS Prover against `openrouter.ai:443`, builds a
//!   selective-disclosure `Presentation` in memory with the `Authorization`
//!   header value redacted, verifies zero secret bytes appear in the presentation,
//!   and writes only `presentation.tlsn` to disk.
//! - `verify`: verifies `presentation.tlsn` offline against Mozilla WebPKI roots
//!   and the Notary's secp256k1 verifying key, validates the disclosed HTTP/1.1
//!   OpenRouter request/response transcript and candidate digest bindings, and
//!   emits an Ed25519-signed `wasm-biotic.r5-tls-provenance-witness.v1` report.

use std::env;
use std::fs;
use std::future::IntoFuture;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use http_body_util::Full;
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use tlsn::{
    Session,
    attestation::{
        Attestation, AttestationConfig, CryptoProvider,
        presentation::{Presentation, PresentationOutput},
        request::{Request as AttestationRequest, RequestConfig},
        signing::Secp256k1Signer,
    },
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig,
    },
    connection::{CertBinding, ConnectionInfo, HandshakeData, ServerName, TranscriptLength},
    prover::ProverOutput,
    transcript::{ContentType, TranscriptCommitConfig},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::RootCertStore,
};
use tlsn_formats::http::{BodyContent, DefaultHttpCommitter, HttpCommit, HttpTranscript};

const TLSN_VERSION_LABEL: &str = "0.1.0-beta.1";
const TLS_WITNESS_SCHEMA: &str = "wasm-biotic.r5-tls-provenance-witness.v1";
const TLS_WITNESS_DOMAIN: &str = "wasm-biotic.r5-tls-provenance.v1";
const R23_TLSN_SYNTHESIS_WITNESS_SCHEMA: &str = "wasm-biotic.r23-tlsn-synthesis-witness.v1";
const R23_TLSN_SYNTHESIS_DOMAIN: &str = "wasm-biotic.r23-tlsn-synthesis.v1";
const MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA: &str = "wasm-biotic.multi-interface-program-ir.v3";
const OPENROUTER_PROPOSAL_TURN_SCHEMA: &str = "wasm-biotic.openrouter-proposal-turn.v1";
const MAX_SENT_DATA: usize = 4096;
const MAX_RECV_DATA: usize = 16384;

/// Strictly ASCII-alphabetical fields matching `TlsProvenanceStatementV1` in
/// `components/closure-evaluator/src/lib.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsProvenanceStatementV1 {
    authorization_header_redacted: bool,
    bound_artifact_digest_hex: String,
    bound_request_digest_hex: String,
    bound_tree_digest_hex: String,
    disclosed_request_body_digest_hex: String,
    disclosed_response_body_digest_hex: String,
    graph_manifest_digest: String,
    http_response_status: u16,
    notary_host: String,
    notary_verifying_key_hex: String,
    precommit_digest_hex: String,
    presentation_digest_hex: String,
    prover_host: String,
    recommendation: String,
    request_method: String,
    request_path: String,
    secret_bytes_disclosed: bool,
    server_name: String,
    server_port: u16,
    session_timestamp_unix: u64,
    tlsn_version: String,
    webpki_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsProvenanceWitnessV1 {
    schema: String,
    statement: TlsProvenanceStatementV1,
    statement_digest_hex: String,
    witness_signer_public_key_hex: String,
    signature_hex: String,
}

/// Strictly ASCII-alphabetical fields matching `TlsnSynthesisStatementV1` in
/// `components/closure-evaluator/src/biotic_genesis.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsnSynthesisStatementV1 {
    authorization_header_redacted: bool,
    compiled_component_sha256_hex: String,
    compiler_tool_component_digest: String,
    disclosed_request_body_digest_hex: String,
    disclosed_response_body_digest_hex: String,
    g6_graph_manifest_digest: String,
    http_response_status: u16,
    model: String,
    notary_host: String,
    notary_verifying_key_hex: String,
    presentation_digest_hex: String,
    prover_host: String,
    request_method: String,
    request_path: String,
    secret_bytes_disclosed: bool,
    server_name: String,
    server_port: u16,
    session_timestamp_unix: u64,
    synthesized_ir_sha256_hex: String,
    target_wit_package: String,
    target_wit_sha256_hex: String,
    tlsn_version: String,
    webpki_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsnSynthesisWitnessV1 {
    schema: String,
    statement: TlsnSynthesisStatementV1,
    statement_digest_hex: String,
    witness_signer_public_key_hex: String,
    signature_hex: String,
}

#[derive(Deserialize)]
struct OpenrouterCompletionEnvelope {
    choices: Vec<OpenrouterCompletionChoice>,
}

#[derive(Deserialize)]
struct OpenrouterCompletionChoice {
    message: OpenrouterCompletionMessage,
}

#[derive(Deserialize)]
struct OpenrouterCompletionMessage {
    content: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenrouterProposalTurnV1 {
    schema: String,
    recommendation: String,
    request_digest_hex: String,
    tree_digest_hex: String,
    artifact_digest_hex: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let val = serde_json::to_value(value)?;
    Ok(serde_json::to_vec(&val)?)
}

fn read_32_byte_seed(path: &PathBuf) -> Result<[u8; 32]> {
    let raw = fs::read(path).with_context(|| format!("failed to read seed file {}", path.display()))?;
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
    let decoded = hex::decode(&trimmed).context("seed file must be 32 raw bytes or 64 hex chars")?;
    if decoded.len() != 32 {
        bail!("decoded seed must be 32 bytes, found {}", decoded.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let Some(subcommand) = args.next() else {
        bail!(
            "usage: r5-tlsn-witness <notary|prove|verify|extract-r23-ir|verify-r23-synthesis> [options]"
        );
    };
    match subcommand.as_str() {
        "notary" => run_notary(args).await,
        "prove" => run_prove(args).await,
        "verify" => run_verify(args),
        "extract-r23-ir" => run_extract_r23_ir(args),
        "verify-r23-synthesis" => run_verify_r23_synthesis(args),
        other => bail!(
            "unknown subcommand {other}; expected notary, prove, verify, extract-r23-ir or verify-r23-synthesis"
        ),
    }
}

async fn run_notary<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut listen = "0.0.0.0:7047".to_string();
    let mut seed_file = None;
    let mut out_pubkey = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => listen = args.next().ok_or_else(|| anyhow!("--listen requires ADDR"))?,
            "--notary-secp256k1-seed-file" => {
                seed_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--notary-secp256k1-seed-file requires PATH"))?,
                ))
            }
            "--out-notary-pubkey" => {
                out_pubkey = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--out-notary-pubkey requires PATH"))?,
                ))
            }
            other => bail!("unknown notary argument: {other}"),
        }
    }

    let seed_file = seed_file.ok_or_else(|| anyhow!("--notary-secp256k1-seed-file is required"))?;
    let seed = read_32_byte_seed(&seed_file)?;
    let signing_key = k256::ecdsa::SigningKey::from_bytes((&seed).into())?;
    let compressed_pubkey = signing_key
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    let pubkey_hex = hex::encode(&compressed_pubkey);
    if let Some(out_path) = out_pubkey {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, format!("{pubkey_hex}\n"))?;
    }

    let listener = TcpListener::bind(&listen).await?;
    eprintln!("notary_listening={listen} notary_verifying_key_hex={pubkey_hex}");
    let (stream, peer_addr) = listener.accept().await?;
    stream.set_nodelay(true)?;
    eprintln!("notary_accepted_peer={peer_addr}");

    let session = Session::new(stream.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let verifier_config = VerifierConfig::builder()
        .root_store(RootCertStore::mozilla())
        .build()?;

    let verifier = match handle.new_verifier(verifier_config)?.commit().await? {
        VerifierCommitStart::Mpc(verifier) => verifier.accept().await?.run().await?,
        VerifierCommitStart::Proxy(verifier) => {
            verifier.reject(Some("R5 requires 2PC MPC-TLS")).await?;
            bail!("rejected non-MPC proxy configuration");
        }
    };

    let (
        VerifierOutput {
            transcript_commitments,
            ..
        },
        verifier,
    ) = verifier.verify().await?.accept().await?;

    let tls_transcript = verifier.tls_transcript().clone();
    verifier.close().await?;

    let sent_len = tls_transcript
        .sent()
        .iter()
        .filter_map(|record| {
            if let ContentType::ApplicationData = record.typ {
                Some(record.ciphertext.len())
            } else {
                None
            }
        })
        .sum::<usize>();

    let recv_len = tls_transcript
        .recv()
        .iter()
        .filter_map(|record| {
            if let ContentType::ApplicationData = record.typ {
                Some(record.ciphertext.len())
            } else {
                None
            }
        })
        .sum::<usize>();

    handle.close();
    let mut socket = driver_task.await??;

    let mut request_bytes = Vec::new();
    socket.read_to_end(&mut request_bytes).await?;
    let request: AttestationRequest = bincode::deserialize(&request_bytes)?;

    let signer = Box::new(Secp256k1Signer::new(&signing_key.to_bytes())?);
    let mut provider = CryptoProvider::default();
    provider.signer.set_signer(signer);

    let mut att_config_builder = AttestationConfig::builder();
    att_config_builder.supported_signature_algs(Vec::from_iter(provider.signer.supported_algs()));
    let att_config = att_config_builder.build()?;

    let CertBinding::V1_2(binding) = tls_transcript.certificate_binding() else {
        bail!("expected TLS 1.2 MPC-TLS certificate binding");
    };
    let mut builder = Attestation::builder(&att_config).accept_request(request)?;
    builder
        .connection_info(ConnectionInfo {
            time: tls_transcript.time(),
            version: tls_transcript.version(),
            transcript_length: TranscriptLength {
                sent: u32::try_from(sent_len)?,
                received: u32::try_from(recv_len)?,
            },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);

    let attestation = builder.build(&provider)?;
    let attestation_bytes = bincode::serialize(&attestation)?;
    socket.write_all(&attestation_bytes).await?;
    socket.close().await?;
    println!("notary_verifying_key_hex={pubkey_hex}");
    println!("notary_sent_ciphertext_bytes={sent_len}");
    println!("notary_recv_ciphertext_bytes={recv_len}");
    Ok(())
}

async fn run_prove<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut notary_addr = None;
    let mut server_host = "openrouter.ai".to_string();
    let mut server_port: u16 = 443;
    let mut uri = "/api/v1/chat/completions".to_string();
    let mut prompt_body_file = None;
    let mut api_key_file = None;
    let mut out_presentation = None;
    let mut max_sent_data = MAX_SENT_DATA;
    let mut max_recv_data = MAX_RECV_DATA;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--notary-addr" => {
                notary_addr = Some(args.next().ok_or_else(|| anyhow!("--notary-addr requires ADDR"))?)
            }
            "--server-host" => {
                server_host = args.next().ok_or_else(|| anyhow!("--server-host requires HOST"))?
            }
            "--server-port" => {
                server_port = args
                    .next()
                    .ok_or_else(|| anyhow!("--server-port requires PORT"))?
                    .parse()?
            }
            "--uri" => uri = args.next().ok_or_else(|| anyhow!("--uri requires URI"))?,
            "--prompt-body-file" => {
                prompt_body_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--prompt-body-file requires PATH"))?,
                ))
            }
            "--api-key-file" => {
                api_key_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--api-key-file requires PATH"))?,
                ))
            }
            "--out-presentation" => {
                out_presentation = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--out-presentation requires PATH"))?,
                ))
            }
            "--max-sent-data" => {
                max_sent_data = args
                    .next()
                    .ok_or_else(|| anyhow!("--max-sent-data requires BYTES"))?
                    .parse()?
            }
            "--max-recv-data" => {
                max_recv_data = args
                    .next()
                    .ok_or_else(|| anyhow!("--max-recv-data requires BYTES"))?
                    .parse()?
            }
            other => bail!("unknown prove argument: {other}"),
        }
    }

    let notary_addr = notary_addr.ok_or_else(|| anyhow!("--notary-addr is required"))?;
    let prompt_body_file = prompt_body_file.ok_or_else(|| anyhow!("--prompt-body-file is required"))?;
    let api_key_file = api_key_file.ok_or_else(|| anyhow!("--api-key-file is required"))?;
    let out_presentation = out_presentation.ok_or_else(|| anyhow!("--out-presentation is required"))?;

    let prompt_bytes = fs::read(&prompt_body_file)?;
    if prompt_bytes.is_empty() {
        bail!("prompt body file is empty");
    }
    let raw_key = fs::read(&api_key_file)?;
    let api_key = String::from_utf8(raw_key)?
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_string();
    if api_key.len() < 16 {
        bail!("API key in --api-key-file is shorter than 16 bytes");
    }

    let notary_stream = TcpStream::connect(&notary_addr).await?;
    notary_stream.set_nodelay(true)?;

    let session = Session::new(notary_stream.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(max_sent_data)
                .max_recv_data(max_recv_data)
                .build()?,
        )
        .await?;

    let client_socket = TcpStream::connect((server_host.as_str(), server_port)).await?;
    client_socket.set_nodelay(true)?;

    let (tls_connection, prover) = prover.connect(
        TlsClientConfig::builder()
            .server_name(ServerName::Dns(server_host.clone().try_into()?))
            .root_store(RootCertStore::mozilla())
            .build()?,
        client_socket.compat(),
    )?;
    let tls_connection = TokioIo::new(tls_connection.compat());
    let prover_task = tokio::spawn(prover.into_future());

    let (mut request_sender, connection) =
        hyper::client::conn::http1::handshake(tls_connection).await?;
    tokio::spawn(connection);

    let request = Request::builder()
        .method("POST")
        .uri(&uri)
        .header("Host", &server_host)
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .header("Connection", "close")
        .header("Content-Type", "application/json")
        .header("Content-Length", prompt_bytes.len().to_string())
        .header("Authorization", format!("Bearer {api_key}"))
        .body(Full::new(Bytes::from(prompt_bytes.clone())))?;

    let response = request_sender.send_request(request).await?;
    if response.status() != StatusCode::OK {
        bail!("OpenRouter returned HTTP {} during MPC-TLS session", response.status());
    }

    let mut prover = prover_task.await??;
    let transcript = HttpTranscript::parse(prover.transcript())?;

    let mut commit_builder = TranscriptCommitConfig::builder(prover.transcript());
    DefaultHttpCommitter::default().commit_transcript(&mut commit_builder, &transcript)?;
    if let Some(req_body) = &transcript.requests[0].body {
        commit_builder.commit_sent(req_body)?;
    }
    let transcript_commit = commit_builder.build()?;

    let mut req_cfg_builder = RequestConfig::builder();
    req_cfg_builder.transcript_commit(transcript_commit);
    let request_config = req_cfg_builder.build()?;

    let mut prove_builder = ProveConfig::builder(prover.transcript());
    if let Some(config) = request_config.transcript_commit() {
        prove_builder.transcript_commit(config.clone());
    }
    let disclosure_config = prove_builder.build()?;

    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&disclosure_config).await?;

    let prover_transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    prover.close().await?;

    let mut att_req_builder = AttestationRequest::builder(&request_config);
    att_req_builder
        .server_name(ServerName::Dns(server_host.try_into()?))
        .handshake_data(HandshakeData {
            certs: tls_transcript
                .server_cert_chain()
                .ok_or_else(|| anyhow!("missing server certificate chain"))?
                .to_vec(),
            sig: tls_transcript
                .server_signature()
                .ok_or_else(|| anyhow!("missing server handshake signature"))?
                .clone(),
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover_transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);

    let crypto_provider = CryptoProvider::default();
    let (att_request, secrets) = att_req_builder.build(&crypto_provider)?;

    handle.close();
    let mut socket = driver_task.await??;
    let att_req_bytes = bincode::serialize(&att_request)?;
    socket.write_all(&att_req_bytes).await?;
    socket.close().await?;

    let mut attestation_bytes = Vec::new();
    socket.read_to_end(&mut attestation_bytes).await?;
    let attestation: Attestation = bincode::deserialize(&attestation_bytes)?;
    att_request.validate(&attestation, &crypto_provider)?;

    // Build the redacted Presentation strictly in memory so `secrets` (which still
    // contains the committed Authorization token) NEVER touches disk.
    let parsed_http = HttpTranscript::parse(secrets.transcript())?;
    let mut proof_builder = secrets.transcript_proof_builder();
    let http_req = &parsed_http.requests[0];
    proof_builder.reveal_sent(http_req.without_data())?;
    proof_builder.reveal_sent(&http_req.request.target)?;
    let mut redacted_auth = false;
    for hdr in &http_req.headers {
        if hdr
            .name
            .as_str()
            .eq_ignore_ascii_case(header::AUTHORIZATION.as_str())
        {
            proof_builder.reveal_sent(hdr.without_value())?;
            redacted_auth = true;
        } else {
            proof_builder.reveal_sent(hdr)?;
        }
    }
    if !redacted_auth {
        bail!("HTTP transcript did not contain an Authorization header to redact");
    }
    let req_body = http_req
        .body
        .as_ref()
        .ok_or_else(|| anyhow!("HTTP request body missing from transcript"))?;
    match &req_body.content {
        BodyContent::Json(json) => {
            proof_builder.reveal_sent(&json.root)?;
        }
        _ => {
            proof_builder.reveal_sent(req_body)?;
        }
    }

    let http_resp = &parsed_http.responses[0];
    proof_builder.reveal_recv(http_resp)?;
    let transcript_proof = proof_builder.build()?;

    let mut pres_builder = attestation.presentation_builder(&crypto_provider);
    pres_builder
        .identity_proof(secrets.identity_proof())
        .transcript_proof(transcript_proof);
    let presentation: Presentation = pres_builder.build()?;
    let presentation_bytes = bincode::serialize(&presentation)?;

    // Guarantee zero bytes of the API key appear anywhere in `presentation.tlsn`.
    let secret_bytes = api_key.as_bytes();
    if presentation_bytes
        .windows(secret_bytes.len())
        .any(|window| window == secret_bytes)
    {
        bail!("CRITICAL: secret API key bytes were detected inside presentation; aborting write");
    }

    if let Some(parent) = out_presentation.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_presentation, &presentation_bytes)?;
    println!("presentation_digest_hex={}", sha256_hex(&presentation_bytes));
    println!("presentation_size_bytes={}", presentation_bytes.len());
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn strip_optional_json_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest).trim_start();
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

fn decode_http1_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let head_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("HTTP response lacks CRLFCRLF header terminator"))?;
    let head = std::str::from_utf8(&raw[..head_end]).context("HTTP response head is not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status line"))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        bail!("unexpected HTTP version {version}");
    }
    let status: u16 = status_parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code"))?
        .parse()?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let vtrim = val.trim();
            if lname == "transfer-encoding" && vtrim.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else if lname == "content-length" {
                content_length = Some(vtrim.parse()?);
            }
        }
    }

    let body_raw = &raw[head_end + 4..];
    if is_chunked {
        let mut cursor = 0usize;
        let mut out = Vec::new();
        loop {
            let line_rel = find_subslice(&body_raw[cursor..], b"\r\n")
                .ok_or_else(|| anyhow!("malformed chunk header"))?;
            let size_str = std::str::from_utf8(&body_raw[cursor..cursor + line_rel])?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = usize::from_str_radix(size_str, 16)?;
            cursor += line_rel + 2;
            if chunk_size == 0 {
                break;
            }
            if cursor + chunk_size + 2 > body_raw.len() {
                bail!("truncated HTTP chunk body");
            }
            out.extend_from_slice(&body_raw[cursor..cursor + chunk_size]);
            cursor += chunk_size + 2;
        }
        Ok((status, out))
    } else if let Some(len) = content_length {
        if body_raw.len() < len {
            bail!("HTTP response shorter than Content-Length");
        }
        Ok((status, body_raw[..len].to_vec()))
    } else {
        Ok((status, body_raw.to_vec()))
    }
}

fn run_verify<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut presentation_path = None;
    let mut expected_notary_vk_hex = None;
    let mut precommit_digest_hex = None;
    let mut graph_manifest_digest = None;
    let mut prover_host = None;
    let mut notary_host = None;
    let mut expected_prompt_digest = None;
    let mut expected_req_digest = None;
    let mut expected_tree_digest = None;
    let mut expected_art_digest = None;
    let mut witness_seed_file = None;
    let mut out_witness = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--presentation" => {
                presentation_path = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--presentation requires PATH"))?,
                ))
            }
            "--expected-notary-verifying-key-hex" => {
                expected_notary_vk_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex requires HEX"))?,
                )
            }
            "--precommit-digest-hex" => {
                precommit_digest_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--precommit-digest-hex requires HEX"))?,
                )
            }
            "--graph-manifest-digest" => {
                graph_manifest_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--graph-manifest-digest requires HEX"))?,
                )
            }
            "--prover-host" => {
                prover_host = Some(args.next().ok_or_else(|| anyhow!("--prover-host requires NAME"))?)
            }
            "--notary-host" => {
                notary_host = Some(args.next().ok_or_else(|| anyhow!("--notary-host requires NAME"))?)
            }
            "--expected-prompt-body-digest-hex" => {
                expected_prompt_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-prompt-body-digest-hex requires HEX"))?,
                )
            }
            "--expected-request-digest-hex" => {
                expected_req_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-request-digest-hex requires HEX"))?,
                )
            }
            "--expected-tree-digest-hex" => {
                expected_tree_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-tree-digest-hex requires HEX"))?,
                )
            }
            "--expected-artifact-digest-hex" => {
                expected_art_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-artifact-digest-hex requires HEX"))?,
                )
            }
            "--witness-ed25519-seed-file" => {
                witness_seed_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--witness-ed25519-seed-file requires PATH"))?,
                ))
            }
            "--out-witness" => {
                out_witness = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--out-witness requires PATH"))?,
                ))
            }
            other => bail!("unknown verify argument: {other}"),
        }
    }

    let presentation_path = presentation_path.ok_or_else(|| anyhow!("--presentation is required"))?;
    let expected_notary_vk_hex = expected_notary_vk_hex
        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex is required"))?;
    let precommit_digest_hex =
        precommit_digest_hex.ok_or_else(|| anyhow!("--precommit-digest-hex is required"))?;
    let graph_manifest_digest =
        graph_manifest_digest.ok_or_else(|| anyhow!("--graph-manifest-digest is required"))?;
    let prover_host = prover_host.ok_or_else(|| anyhow!("--prover-host is required"))?;
    let notary_host = notary_host.ok_or_else(|| anyhow!("--notary-host is required"))?;
    let expected_prompt_digest = expected_prompt_digest
        .ok_or_else(|| anyhow!("--expected-prompt-body-digest-hex is required"))?;
    let expected_req_digest =
        expected_req_digest.ok_or_else(|| anyhow!("--expected-request-digest-hex is required"))?;
    let expected_tree_digest =
        expected_tree_digest.ok_or_else(|| anyhow!("--expected-tree-digest-hex is required"))?;
    let expected_art_digest =
        expected_art_digest.ok_or_else(|| anyhow!("--expected-artifact-digest-hex is required"))?;
    let witness_seed_file =
        witness_seed_file.ok_or_else(|| anyhow!("--witness-ed25519-seed-file is required"))?;
    let out_witness = out_witness.ok_or_else(|| anyhow!("--out-witness is required"))?;

    if prover_host == notary_host {
        bail!("cross-host MPC-TLS requires distinct prover_host and notary_host");
    }

    let presentation_bytes = fs::read(&presentation_path)?;
    let presentation_digest_hex = sha256_hex(&presentation_bytes);
    let presentation: Presentation = bincode::deserialize(&presentation_bytes)?;

    let actual_vk_hex = hex::encode(&presentation.verifying_key().data);
    if actual_vk_hex != expected_notary_vk_hex.trim() {
        bail!(
            "Notary secp256k1 verifying key mismatch: expected {}, got {}",
            expected_notary_vk_hex,
            actual_vk_hex
        );
    }

    // Offline verification against Mozilla WebPKI root store!
    let crypto_provider = CryptoProvider::default();
    let PresentationOutput {
        server_name,
        connection_info,
        transcript,
        ..
    } = presentation
        .verify(&crypto_provider)
        .map_err(|err| anyhow!("tlsn presentation cryptographic verification failed: {err}"))?;

    let server_name = server_name.ok_or_else(|| anyhow!("presentation omitted server_name"))?;
    let server_name_str = match server_name {
        ServerName::Dns(dns) => dns.as_str().to_string(),
    };
    if server_name_str != "openrouter.ai" {
        bail!("expected WebPKI server_name openrouter.ai, got {server_name_str}");
    }

    let partial = transcript.ok_or_else(|| anyhow!("presentation omitted transcript"))?;
    let sent_authed = partial.sent_authed();
    let recv_authed = partial.received_authed();
    if sent_authed.len() >= partial.len_sent() {
        bail!("sent transcript has zero redacted bytes; Authorization header was not redacted");
    }
    if recv_authed.len() != partial.len_received() {
        bail!("received transcript is not 100% authenticated");
    }

    let sent_bytes = partial
        .sent_unsafe(partial.len_sent())
        .map_err(|err| anyhow!("cannot extract sent partial transcript: {err}"))?;
    let recv_bytes = partial
        .received_unsafe(partial.len_received())
        .map_err(|err| anyhow!("cannot extract received partial transcript: {err}"))?;

    let request_line = b"POST /api/v1/chat/completions HTTP/1.1\r\n";
    if !sent_bytes.starts_with(request_line) {
        bail!("disclosed request does not start with POST /api/v1/chat/completions HTTP/1.1");
    }
    for idx in 0..request_line.len() {
        if !sent_authed.contains(&idx) {
            bail!("request line byte {idx} is unauthenticated");
        }
    }

    let req_head_end = find_subslice(&sent_bytes, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("sent request lacks CRLFCRLF header terminator"))?;
    let req_body_start = req_head_end + 4;
    for idx in req_body_start..sent_bytes.len() {
        if !sent_authed.contains(&idx) {
            bail!("request body byte {idx} is unauthenticated");
        }
    }

    // Confirm Authorization header name was revealed and value bytes were redacted (0u8)
    let lower_head: Vec<u8> = sent_bytes[..req_head_end]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let auth_pos = find_subslice(&lower_head, b"\r\nauthorization:")
        .ok_or_else(|| anyhow!("disclosed headers did not reveal Authorization header name"))?;
    let val_start = auth_pos + b"\r\nauthorization:".len();
    let val_end_rel = find_subslice(&sent_bytes[val_start..req_head_end], b"\r\n")
        .unwrap_or(req_head_end - val_start);
    let auth_val_slice = &sent_bytes[val_start..val_start + val_end_rel];
    let secret_bytes_disclosed = auth_val_slice
        .iter()
        .any(|b| *b != 0 && *b != b' ' && *b != b'\t')
        || find_subslice(&sent_bytes, b"sk-or-").is_some()
        || find_subslice(&recv_bytes, b"sk-or-").is_some();
    if secret_bytes_disclosed {
        bail!("CRITICAL: non-redacted Authorization value or sk-or- prefix detected");
    }

    let disclosed_req_body = &sent_bytes[req_body_start..];
    let disclosed_request_body_digest_hex = sha256_hex(disclosed_req_body);
    if disclosed_request_body_digest_hex != expected_prompt_digest {
        bail!(
            "disclosed MPC-TLS prompt digest {} != expected Wasm prompt digest {}",
            disclosed_request_body_digest_hex,
            expected_prompt_digest
        );
    }

    let (http_status, decoded_resp_body) = decode_http1_response(&recv_bytes)?;
    if http_status != 200 {
        bail!("expected HTTP 200 OK in verified presentation, got {http_status}");
    }
    let disclosed_response_body_digest_hex = sha256_hex(&decoded_resp_body);

    let completion: OpenrouterCompletionEnvelope = serde_json::from_slice(&decoded_resp_body)
        .context("verified OpenRouter response body is not JSON")?;
    let content = completion
        .choices
        .first()
        .and_then(|c| c.message.content.as_deref())
        .ok_or_else(|| anyhow!("OpenRouter response omitted choices[0].message.content"))?;
    let turn: OpenrouterProposalTurnV1 = serde_json::from_str(strip_optional_json_fences(content))
        .context("OpenRouter content is not closed OpenrouterProposalTurnV1 JSON")?;
    if turn.schema != OPENROUTER_PROPOSAL_TURN_SCHEMA
        || turn.recommendation != "validate"
        || turn.request_digest_hex != expected_req_digest
        || turn.tree_digest_hex != expected_tree_digest
        || turn.artifact_digest_hex != expected_art_digest
    {
        bail!("OpenRouter MPC-TLS completion turn did not match expected candidate digests");
    }

    let statement = TlsProvenanceStatementV1 {
        authorization_header_redacted: true,
        bound_artifact_digest_hex: turn.artifact_digest_hex,
        bound_request_digest_hex: turn.request_digest_hex,
        bound_tree_digest_hex: turn.tree_digest_hex,
        disclosed_request_body_digest_hex,
        disclosed_response_body_digest_hex,
        graph_manifest_digest: graph_manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&graph_manifest_digest)
            .to_string(),
        http_response_status: http_status,
        notary_host,
        notary_verifying_key_hex: actual_vk_hex,
        precommit_digest_hex: precommit_digest_hex
            .strip_prefix("sha256:")
            .unwrap_or(&precommit_digest_hex)
            .to_string(),
        presentation_digest_hex,
        prover_host,
        recommendation: turn.recommendation,
        request_method: "POST".to_string(),
        request_path: "/api/v1/chat/completions".to_string(),
        secret_bytes_disclosed: false,
        server_name: server_name_str,
        server_port: 443,
        session_timestamp_unix: connection_info.time,
        tlsn_version: TLSN_VERSION_LABEL.to_string(),
        webpki_verified: true,
    };
    let statement_bytes = canonical_json_bytes(&statement)?;
    let statement_digest_hex = sha256_hex(&statement_bytes);

    let ed_seed = read_32_byte_seed(&witness_seed_file)?;
    let keypair = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
        .map_err(|_| anyhow!("invalid Ed25519 witness seed"))?;
    let witness_pk_hex = hex::encode(keypair.public_key().as_ref());
    let domain_msg = format!("{TLS_WITNESS_DOMAIN}\nsha256:{statement_digest_hex}\n");
    let sig = keypair.sign(domain_msg.as_bytes());
    let sig_hex = hex::encode(sig.as_ref());

    let witness = TlsProvenanceWitnessV1 {
        schema: TLS_WITNESS_SCHEMA.to_string(),
        statement,
        statement_digest_hex,
        witness_signer_public_key_hex: witness_pk_hex.clone(),
        signature_hex: sig_hex,
    };
    let witness_bytes = canonical_json_bytes(&witness)?;
    if let Some(parent) = out_witness.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_witness, &witness_bytes)?;
    println!("tls_provenance_witness_digest=sha256:{}", sha256_hex(&witness_bytes));
    println!("witness_signer_public_key_hex={witness_pk_hex}");
    Ok(())
}

struct VerifiedOpenrouterPresentation {
    presentation_digest_hex: String,
    actual_notary_vk_hex: String,
    server_name_str: String,
    session_timestamp_unix: u64,
    disclosed_request_body_digest_hex: String,
    disclosed_response_body_digest_hex: String,
    http_status: u16,
    canonical_ir_bytes: Vec<u8>,
    synthesized_ir_sha256_hex: String,
}

fn verify_r23_presentation_common(
    presentation_path: &PathBuf,
    expected_notary_vk_hex: &str,
    expected_prompt_digest: Option<&str>,
) -> Result<VerifiedOpenrouterPresentation> {
    let presentation_bytes = fs::read(presentation_path)?;
    let presentation_digest_hex = sha256_hex(&presentation_bytes);
    let presentation: Presentation = bincode::deserialize(&presentation_bytes)?;

    let actual_vk_hex = hex::encode(&presentation.verifying_key().data);
    if actual_vk_hex != expected_notary_vk_hex.trim() {
        bail!(
            "Notary secp256k1 verifying key mismatch: expected {}, got {}",
            expected_notary_vk_hex,
            actual_vk_hex
        );
    }

    let crypto_provider = CryptoProvider::default();
    let PresentationOutput {
        server_name,
        connection_info,
        transcript,
        ..
    } = presentation
        .verify(&crypto_provider)
        .map_err(|err| anyhow!("tlsn presentation cryptographic verification failed: {err}"))?;

    let server_name = server_name.ok_or_else(|| anyhow!("presentation omitted server_name"))?;
    let server_name_str = match server_name {
        ServerName::Dns(dns) => dns.as_str().to_string(),
    };
    if server_name_str != "openrouter.ai" {
        bail!("expected WebPKI server_name openrouter.ai, got {server_name_str}");
    }

    let partial = transcript.ok_or_else(|| anyhow!("presentation omitted transcript"))?;
    let sent_authed = partial.sent_authed();
    let recv_authed = partial.received_authed();
    if sent_authed.len() >= partial.len_sent() {
        bail!("sent transcript has zero redacted bytes; Authorization header was not redacted");
    }
    if recv_authed.len() != partial.len_received() {
        bail!("received transcript is not 100% authenticated");
    }

    let sent_bytes = partial
        .sent_unsafe(partial.len_sent())
        .map_err(|err| anyhow!("cannot extract sent partial transcript: {err}"))?;
    let recv_bytes = partial
        .received_unsafe(partial.len_received())
        .map_err(|err| anyhow!("cannot extract received partial transcript: {err}"))?;

    let request_line = b"POST /api/v1/chat/completions HTTP/1.1\r\n";
    if !sent_bytes.starts_with(request_line) {
        bail!("disclosed request does not start with POST /api/v1/chat/completions HTTP/1.1");
    }
    for idx in 0..request_line.len() {
        if !sent_authed.contains(&idx) {
            bail!("request line byte {idx} is unauthenticated");
        }
    }

    let req_head_end = find_subslice(&sent_bytes, b"\r\n\r\n")
        .ok_or_else(|| anyhow!("sent request lacks CRLFCRLF header terminator"))?;
    let req_body_start = req_head_end + 4;
    for idx in req_body_start..sent_bytes.len() {
        if !sent_authed.contains(&idx) {
            bail!("request body byte {idx} is unauthenticated");
        }
    }

    let lower_head: Vec<u8> = sent_bytes[..req_head_end]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let auth_pos = find_subslice(&lower_head, b"\r\nauthorization:")
        .ok_or_else(|| anyhow!("disclosed headers did not reveal Authorization header name"))?;
    let val_start = auth_pos + b"\r\nauthorization:".len();
    let val_end_rel = find_subslice(&sent_bytes[val_start..req_head_end], b"\r\n")
        .unwrap_or(req_head_end - val_start);
    let auth_val_slice = &sent_bytes[val_start..val_start + val_end_rel];
    let secret_bytes_disclosed = auth_val_slice
        .iter()
        .any(|b| *b != 0 && *b != b' ' && *b != b'\t')
        || find_subslice(&sent_bytes, b"sk-or-").is_some()
        || find_subslice(&recv_bytes, b"sk-or-").is_some();
    if secret_bytes_disclosed {
        bail!("CRITICAL: non-redacted Authorization value or sk-or- prefix detected");
    }

    let disclosed_req_body = &sent_bytes[req_body_start..];
    let disclosed_request_body_digest_hex = sha256_hex(disclosed_req_body);
    if let Some(exp) = expected_prompt_digest {
        if disclosed_request_body_digest_hex != exp {
            bail!(
                "disclosed MPC-TLS prompt digest {} != expected prompt digest {}",
                disclosed_request_body_digest_hex,
                exp
            );
        }
    }

    let (http_status, decoded_resp_body) = decode_http1_response(&recv_bytes)?;
    if http_status != 200 {
        bail!("expected HTTP 200 OK in verified presentation, got {http_status}");
    }
    let disclosed_response_body_digest_hex = sha256_hex(&decoded_resp_body);

    let completion: OpenrouterCompletionEnvelope = serde_json::from_slice(&decoded_resp_body)
        .context("verified OpenRouter response body is not JSON")?;
    let content = completion
        .choices
        .first()
        .and_then(|c| c.message.content.as_deref())
        .ok_or_else(|| anyhow!("OpenRouter response omitted choices[0].message.content"))?;
    let ir_val: serde_json::Value = serde_json::from_str(strip_optional_json_fences(content))
        .context("OpenRouter content is not valid MultiInterfaceProgramIrV3 JSON")?;
    if ir_val.get("schema").and_then(serde_json::Value::as_str)
        != Some(MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA)
    {
        bail!(
            "OpenRouter notarized IR schema mismatch: expected {MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA}, got {:?}",
            ir_val.get("schema")
        );
    }
    let canonical_ir_bytes = serde_json::to_vec(&ir_val)?;
    let synthesized_ir_sha256_hex = sha256_hex(&canonical_ir_bytes);

    Ok(VerifiedOpenrouterPresentation {
        presentation_digest_hex,
        actual_notary_vk_hex: actual_vk_hex,
        server_name_str,
        session_timestamp_unix: connection_info.time,
        disclosed_request_body_digest_hex,
        disclosed_response_body_digest_hex,
        http_status,
        canonical_ir_bytes,
        synthesized_ir_sha256_hex,
    })
}

fn run_extract_r23_ir<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut presentation_path = None;
    let mut expected_notary_vk_hex = None;
    let mut expected_prompt_digest = None;
    let mut out_ir = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--presentation" => {
                presentation_path = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--presentation requires PATH"))?,
                ))
            }
            "--expected-notary-verifying-key-hex" => {
                expected_notary_vk_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex requires HEX"))?,
                )
            }
            "--expected-prompt-body-digest-hex" => {
                expected_prompt_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-prompt-body-digest-hex requires HEX"))?,
                )
            }
            "--out-ir" => {
                out_ir = Some(PathBuf::from(
                    args.next().ok_or_else(|| anyhow!("--out-ir requires PATH"))?,
                ))
            }
            other => bail!("unknown extract-r23-ir argument: {other}"),
        }
    }

    let presentation_path = presentation_path.ok_or_else(|| anyhow!("--presentation is required"))?;
    let expected_notary_vk_hex = expected_notary_vk_hex
        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex is required"))?;
    let out_ir = out_ir.ok_or_else(|| anyhow!("--out-ir is required"))?;

    let verified = verify_r23_presentation_common(
        &presentation_path,
        &expected_notary_vk_hex,
        expected_prompt_digest.as_deref(),
    )?;
    if let Some(parent) = out_ir.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_ir, &verified.canonical_ir_bytes)?;
    println!("presentation_digest_hex={}", verified.presentation_digest_hex);
    println!("synthesized_ir_sha256_hex={}", verified.synthesized_ir_sha256_hex);
    println!(
        "disclosed_request_body_digest_hex={}",
        verified.disclosed_request_body_digest_hex
    );
    println!(
        "disclosed_response_body_digest_hex={}",
        verified.disclosed_response_body_digest_hex
    );
    Ok(())
}

fn run_verify_r23_synthesis<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut presentation_path = None;
    let mut expected_notary_vk_hex = None;
    let mut expected_prompt_digest = None;
    let mut expected_ir_digest = None;
    let mut compiled_component_sha256_hex = None;
    let mut compiler_tool_digest_hex = None;
    let mut g6_graph_manifest_digest = None;
    let mut target_wit_package = None;
    let mut target_wit_sha256_hex = None;
    let mut model = None;
    let mut prover_host = None;
    let mut notary_host = None;
    let mut witness_seed_file = None;
    let mut out_witness = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--presentation" => {
                presentation_path = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--presentation requires PATH"))?,
                ))
            }
            "--expected-notary-verifying-key-hex" => {
                expected_notary_vk_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex requires HEX"))?,
                )
            }
            "--expected-prompt-body-digest-hex" => {
                expected_prompt_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-prompt-body-digest-hex requires HEX"))?,
                )
            }
            "--expected-synthesized-ir-sha256-hex" => {
                expected_ir_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--expected-synthesized-ir-sha256-hex requires HEX"))?,
                )
            }
            "--compiled-component-sha256-hex" => {
                compiled_component_sha256_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--compiled-component-sha256-hex requires HEX"))?,
                )
            }
            "--compiler-tool-digest-hex" => {
                compiler_tool_digest_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--compiler-tool-digest-hex requires HEX"))?,
                )
            }
            "--g6-graph-manifest-digest" => {
                g6_graph_manifest_digest = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--g6-graph-manifest-digest requires HEX"))?,
                )
            }
            "--target-wit-package" => {
                target_wit_package = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--target-wit-package requires PKG"))?,
                )
            }
            "--target-wit-sha256-hex" => {
                target_wit_sha256_hex = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--target-wit-sha256-hex requires HEX"))?,
                )
            }
            "--model" => {
                model = Some(args.next().ok_or_else(|| anyhow!("--model requires NAME"))?)
            }
            "--prover-host" => {
                prover_host = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--prover-host requires NAME"))?,
                )
            }
            "--notary-host" => {
                notary_host = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--notary-host requires NAME"))?,
                )
            }
            "--witness-ed25519-seed-file" => {
                witness_seed_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--witness-ed25519-seed-file requires PATH"))?,
                ))
            }
            "--out-witness" => {
                out_witness = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("--out-witness requires PATH"))?,
                ))
            }
            other => bail!("unknown verify-r23-synthesis argument: {other}"),
        }
    }

    let presentation_path = presentation_path.ok_or_else(|| anyhow!("--presentation is required"))?;
    let expected_notary_vk_hex = expected_notary_vk_hex
        .ok_or_else(|| anyhow!("--expected-notary-verifying-key-hex is required"))?;
    let expected_prompt_digest = expected_prompt_digest
        .ok_or_else(|| anyhow!("--expected-prompt-body-digest-hex is required"))?;
    let expected_ir_digest = expected_ir_digest
        .ok_or_else(|| anyhow!("--expected-synthesized-ir-sha256-hex is required"))?;
    let compiled_component_sha256_hex = compiled_component_sha256_hex
        .ok_or_else(|| anyhow!("--compiled-component-sha256-hex is required"))?;
    let compiler_tool_digest_hex = compiler_tool_digest_hex
        .ok_or_else(|| anyhow!("--compiler-tool-digest-hex is required"))?;
    let g6_graph_manifest_digest = g6_graph_manifest_digest
        .ok_or_else(|| anyhow!("--g6-graph-manifest-digest is required"))?;
    let target_wit_package =
        target_wit_package.ok_or_else(|| anyhow!("--target-wit-package is required"))?;
    let target_wit_sha256_hex =
        target_wit_sha256_hex.ok_or_else(|| anyhow!("--target-wit-sha256-hex is required"))?;
    let model = model.ok_or_else(|| anyhow!("--model is required"))?;
    let prover_host = prover_host.ok_or_else(|| anyhow!("--prover-host is required"))?;
    let notary_host = notary_host.ok_or_else(|| anyhow!("--notary-host is required"))?;
    let witness_seed_file =
        witness_seed_file.ok_or_else(|| anyhow!("--witness-ed25519-seed-file is required"))?;
    let out_witness = out_witness.ok_or_else(|| anyhow!("--out-witness is required"))?;

    if prover_host == notary_host {
        bail!("cross-host MPC-TLS requires distinct prover_host and notary_host");
    }

    let verified = verify_r23_presentation_common(
        &presentation_path,
        &expected_notary_vk_hex,
        Some(&expected_prompt_digest),
    )?;
    if verified.synthesized_ir_sha256_hex != expected_ir_digest {
        bail!(
            "disclosed synthesized IR SHA-256 {} != expected {}",
            verified.synthesized_ir_sha256_hex,
            expected_ir_digest
        );
    }

    let statement = TlsnSynthesisStatementV1 {
        authorization_header_redacted: true,
        compiled_component_sha256_hex: compiled_component_sha256_hex
            .strip_prefix("sha256:")
            .unwrap_or(&compiled_component_sha256_hex)
            .to_string(),
        compiler_tool_component_digest: compiler_tool_digest_hex
            .strip_prefix("sha256:")
            .unwrap_or(&compiler_tool_digest_hex)
            .to_string(),
        disclosed_request_body_digest_hex: verified.disclosed_request_body_digest_hex,
        disclosed_response_body_digest_hex: verified.disclosed_response_body_digest_hex,
        g6_graph_manifest_digest: g6_graph_manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&g6_graph_manifest_digest)
            .to_string(),
        http_response_status: verified.http_status,
        model,
        notary_host,
        notary_verifying_key_hex: verified.actual_notary_vk_hex,
        presentation_digest_hex: verified.presentation_digest_hex,
        prover_host,
        request_method: "POST".to_string(),
        request_path: "/api/v1/chat/completions".to_string(),
        secret_bytes_disclosed: false,
        server_name: verified.server_name_str,
        server_port: 443,
        session_timestamp_unix: verified.session_timestamp_unix,
        synthesized_ir_sha256_hex: verified.synthesized_ir_sha256_hex,
        target_wit_package,
        target_wit_sha256_hex: target_wit_sha256_hex
            .strip_prefix("sha256:")
            .unwrap_or(&target_wit_sha256_hex)
            .to_string(),
        tlsn_version: TLSN_VERSION_LABEL.to_string(),
        webpki_verified: true,
    };
    let statement_bytes = canonical_json_bytes(&statement)?;
    let statement_digest_hex = sha256_hex(&statement_bytes);

    let ed_seed = read_32_byte_seed(&witness_seed_file)?;
    let keypair = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
        .map_err(|_| anyhow!("invalid Ed25519 witness seed"))?;
    let witness_pk_hex = hex::encode(keypair.public_key().as_ref());
    let domain_msg = format!("{R23_TLSN_SYNTHESIS_DOMAIN}\nsha256:{statement_digest_hex}\n");
    let sig = keypair.sign(domain_msg.as_bytes());
    let sig_hex = hex::encode(sig.as_ref());

    let witness = TlsnSynthesisWitnessV1 {
        schema: R23_TLSN_SYNTHESIS_WITNESS_SCHEMA.to_string(),
        statement,
        statement_digest_hex,
        witness_signer_public_key_hex: witness_pk_hex.clone(),
        signature_hex: sig_hex,
    };
    let witness_bytes = canonical_json_bytes(&witness)?;
    if let Some(parent) = out_witness.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_witness, &witness_bytes)?;
    println!("r23_tlsn_synthesis_witness_digest=sha256:{}", sha256_hex(&witness_bytes));
    println!("witness_signer_public_key_hex={witness_pk_hex}");
    Ok(())
}
