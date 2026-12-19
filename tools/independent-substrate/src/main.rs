use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use wasm_biotic_independent_substrate::{model::Digest, package::LoadedRelease, reproduce};

fn serve_tls13_once(
    mut args: impl Iterator<Item = String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};

    let mut port: Option<u16> = None;
    let mut fullchain: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut body: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = Some(args.next().ok_or("--port needs u16")?.parse()?),
            "--fullchain" => {
                fullchain = Some(PathBuf::from(args.next().ok_or("--fullchain needs path")?))
            }
            "--key" => key = Some(PathBuf::from(args.next().ok_or("--key needs path")?)),
            "--body" => body = Some(args.next().ok_or("--body needs string")?),
            other => return Err(format!("unknown serve-tls13-once argument: {other}").into()),
        }
    }
    let port = port.ok_or("--port required")?;
    let fullchain = fullchain.ok_or("--fullchain required")?;
    let key = key.ok_or("--key required")?;
    let body_bytes = body.ok_or("--body required")?.into_bytes();

    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&fullchain)?.collect::<std::result::Result<Vec<_>, _>>()?;
    let priv_key = PrivateKeyDer::from_pem_file(&key)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, priv_key)?,
    );
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("READY");
    std::io::stdout().flush()?;

    if let Ok((socket, _)) = listener.accept() {
        let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let _ = socket.set_write_timeout(Some(std::time::Duration::from_secs(5)));
        if let Ok(conn) = rustls::ServerConnection::new(config) {
            let mut stream = rustls::StreamOwned::new(conn, socket);
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&chunk[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_bytes.len()
                            );
                            let _ = stream.write_all(&body_bytes);
                            let _ = stream.flush();
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut peek_args = std::env::args().skip(1).peekable();
    if peek_args.peek().map(String::as_str) == Some("serve-tls13-once") {
        let _ = peek_args.next();
        return serve_tls13_once(peek_args);
    }
    if peek_args.peek().map(String::as_str) == Some("verify-lineage") {
        let _ = peek_args.next();
        let mut certifier_public_key_hex = None;
        let mut releases = Vec::new();
        while let Some(arg) = peek_args.next() {
            match arg.as_str() {
                "--certifier-public-key-hex" => {
                    certifier_public_key_hex = Some(
                        peek_args
                            .next()
                            .ok_or("--certifier-public-key-hex needs HEX")?,
                    );
                }
                "--release" => {
                    releases.push(PathBuf::from(
                        peek_args.next().ok_or("--release needs a path")?,
                    ));
                }
                other => return Err(format!("unknown verify-lineage argument: {other}").into()),
            }
        }
        let pub_hex = certifier_public_key_hex.ok_or("--certifier-public-key-hex is required")?;
        if releases.is_empty() {
            return Err("at least one --release directory is required".into());
        }
        let mut admitted_lineage: BTreeSet<Digest> = BTreeSet::new();
        for dir in &releases {
            let loaded =
                LoadedRelease::load_with_admitted_lineage(dir, &pub_hex, Some(&admitted_lineage))?;
            println!("verified_release={}", loaded.index.graph_manifest_digest);
            admitted_lineage.insert(loaded.index.graph_manifest_digest);
        }
        return Ok(());
    }

    let mut arguments = peek_args;
    let mut release = None;
    let mut certifier_public_key_hex = None;
    let mut attestation = None;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--release" => release = arguments.next().map(PathBuf::from),
            "--certifier-public-key-hex" => certifier_public_key_hex = arguments.next(),
            "--attestation" => {
                attestation = Some(PathBuf::from(
                    arguments.next().ok_or("--attestation needs a path")?,
                ))
            }
            "--help" | "-h" => {
                println!(
                    "usage: wasm-biotic-independent-substrate --release PATH --certifier-public-key-hex HEX [--attestation PATH]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    let release = release.ok_or("--release is required")?;
    let attestation = match attestation {
        Some(path) => path,
        None => default_attestation_path(&release)?,
    };
    let digest = reproduce::run(
        &release,
        &certifier_public_key_hex.ok_or("--certifier-public-key-hex is required")?,
        &attestation,
    )?;
    println!("independent_attestation={digest}");
    println!("attestation_path={}", attestation.display());
    Ok(())
}

fn default_attestation_path(
    release: &std::path::Path,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let profile: serde_json::Value =
        serde_json::from_slice(&std::fs::read(release.join("substrate-profile.json"))?)?;
    Ok(
        match profile.get("schema").and_then(serde_json::Value::as_str) {
            Some("wasm-biotic.factory-substrate-profile.v3") => PathBuf::from(
                "artifacts/component-complete/2026-08-03-r3-independent-substrate-reproduction.v2.json",
            ),
            Some("wasm-biotic.factory-substrate-profile.v2") => PathBuf::from(
                "artifacts/component-complete/2026-08-03-r2-independent-substrate-reproduction.v2.json",
            ),
            _ => PathBuf::from(
                "artifacts/component-complete/2026-08-03-r1-independent-substrate-reproduction.v1.json",
            ),
        },
    )
}
