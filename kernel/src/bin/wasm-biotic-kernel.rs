use std::error::Error;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::{
    LocalConfig, LocalMechanisms, OpaqueRootEngine, OpaqueRootManager, RootAdmission, Sha256Digest,
    TrustedCertifier,
};

fn usage(executable: &str) -> String {
    format!(
        "usage:\n  {executable} init <mechanism-state-directory> <trusted-manifest-sha256> <certifier-ed25519-public-key-hex> [operator-config.json]\n  {executable} <admit|serve> [serve-flags] <graph-package-directory> <mechanism-state-directory> [http-material-directory]\n    serve-flags: [--wake-loop] [--max-ticks N] [--tick-interval-ms MS] [--wake-route ROUTE] [--gc-every-ticks K]"
    )
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args_os();
    let executable = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .unwrap_or_else(|| "wasm-biotic-kernel".to_string());
    let command = arguments.next().ok_or_else(|| usage(&executable))?;
    let command = command.to_string_lossy();
    if command == "init" {
        let state = arguments.next().ok_or_else(|| usage(&executable))?;
        let trusted_manifest: Sha256Digest = arguments
            .next()
            .ok_or_else(|| usage(&executable))?
            .into_string()
            .map_err(|_| "trusted manifest digest must be UTF-8")?
            .parse()?;
        let trusted_certifier = TrustedCertifier::from_public_key_hex(
            &arguments
                .next()
                .ok_or_else(|| usage(&executable))?
                .into_string()
                .map_err(|_| "certifier public key must be UTF-8")?,
        )?;
        let certifier_key_id = trusted_certifier.key_id();
        let config = match arguments.next() {
            Some(path) => LocalConfig::from_canonical_json_file(path)?,
            None => LocalConfig::default(),
        };
        if arguments.next().is_some() {
            return Err(usage(&executable).into());
        }
        let state = PathBuf::from(state);
        LocalMechanisms::initialize(&state, config, trusted_manifest, trusted_certifier)?;
        eprintln!(
            "initialized operator capacity at {} trusted-bootstrap={trusted_manifest} trusted-certifier={certifier_key_id}",
            state.display()
        );
        return Ok(());
    }
    if command != "serve" && command != "admit" {
        return Err(format!("unknown command '{command}'; expected init, admit or serve").into());
    }

    let mut wake_loop = false;
    let mut max_ticks: Option<u64> = None;
    let mut tick_interval_ms: u64 = 1_000;
    let mut wake_route = "/tick".to_string();
    let mut gc_every_ticks: u64 = 64;
    let mut positional: Vec<std::ffi::OsString> = Vec::new();

    while let Some(arg) = arguments.next() {
        let s = arg.to_string_lossy();
        if command == "serve" && s.starts_with("--") {
            match s.as_ref() {
                "--wake-loop" => wake_loop = true,
                "--max-ticks" => {
                    let val = arguments
                        .next()
                        .ok_or_else(|| usage(&executable))?
                        .to_string_lossy()
                        .parse::<u64>()?;
                    max_ticks = Some(val);
                }
                "--tick-interval-ms" => {
                    tick_interval_ms = arguments
                        .next()
                        .ok_or_else(|| usage(&executable))?
                        .to_string_lossy()
                        .parse::<u64>()?;
                }
                "--wake-route" => {
                    wake_route = arguments
                        .next()
                        .ok_or_else(|| usage(&executable))?
                        .into_string()
                        .map_err(|_| "wake route must be UTF-8")?;
                }
                "--gc-every-ticks" => {
                    gc_every_ticks = arguments
                        .next()
                        .ok_or_else(|| usage(&executable))?
                        .to_string_lossy()
                        .parse::<u64>()?;
                }
                _ => return Err(usage(&executable).into()),
            }
        } else {
            positional.push(arg);
        }
    }

    let mut pos = positional.into_iter();
    let package = pos.next().ok_or_else(|| usage(&executable))?;
    let state = pos.next().ok_or_else(|| usage(&executable))?;
    let http_materials = pos.next();
    if pos.next().is_some() {
        return Err(usage(&executable).into());
    }
    let state = PathBuf::from(state);
    let mechanisms = match http_materials {
        Some(path) => LocalMechanisms::open_existing_with_http_materials(&state, path)?,
        None => LocalMechanisms::open_existing(&state)?,
    };
    let status_mechanisms = mechanisms.clone();
    let admission = RootAdmission::from_package_directory(package)?;
    let supplied_manifest = admission.manifest_digest;
    let operator_capacity = mechanisms.root_runtime_capacity();
    if command == "admit" {
        let limits = admission.bounded_root_limits(&operator_capacity)?;
        let engine = OpaqueRootEngine::load(admission, mechanisms, limits)?;
        eprintln!(
            "admitted manifest={} root={}",
            engine.binding().manifest_digest,
            engine.binding().composed_root_digest
        );
        return Ok(());
    }
    let active = mechanisms.active_manifest_reference()?;
    let mut manager = match active {
        None => OpaqueRootManager::bootstrap(admission, mechanisms, operator_capacity)?,
        Some(reference) => {
            let selected: Sha256Digest =
                format!("sha256:{}", reference.content_digest.hex).parse()?;
            if selected != supplied_manifest {
                return Err(format!(
                    "package manifest {supplied_manifest} is not the active manifest {selected}"
                )
                .into());
            }
            OpaqueRootManager::boot(mechanisms, operator_capacity)?
        }
    };

    eprintln!(
        "ready manifest={} root={}",
        manager.binding().manifest_digest,
        manager.binding().composed_root_digest
    );
    if wake_loop {
        let mut tick: u64 = 0;
        loop {
            if let Some(limit) = max_ticks
                && tick >= limit
            {
                break;
            }
            let now = status_mechanisms.now_ms();
            let sleep_ms = match status_mechanisms.next_due_wake_deadline_ms()? {
                Some(deadline_ms) if deadline_ms <= now => 0,
                Some(deadline_ms) => (deadline_ms - now).min(tick_interval_ms),
                None => tick_interval_ms,
            };
            if sleep_ms > 0 && tick > 0 {
                thread::sleep(Duration::from_millis(sleep_ms));
            }
            tick = tick.saturating_add(1);
            if let Err(error) = manager.reload_if_changed() {
                eprintln!("activation reload rejected; running verified fallback: {error}");
            }
            let tick_body = status_mechanisms
                .put_blob(
                    "application/json".to_string(),
                    serde_json::to_vec(&serde_json::json!({
                        "tick": tick,
                        "now_ms": status_mechanisms.now_ms(),
                    }))?,
                )
                .map_err(|e| format!("{}: {}", e.code, e.message))?;
            let request = IngressRequest {
                request_id: format!("wake-tick-{tick}"),
                method: "POST".to_string(),
                path: wake_route.clone(),
                headers: Vec::new(),
                body: Some(tick_body),
            };
            let outcome_res = manager.root().handle(&request);
            let outcome_ok = outcome_res.is_ok();
            let mut gc_reclaimed_bytes = 0_u64;
            if gc_every_ticks > 0
                && tick % gc_every_ticks == 0
                && let Ok(rep) = status_mechanisms.compact_and_gc_unreferenced_blobs(512)
            {
                gc_reclaimed_bytes = rep.reclaimed_blob_bytes;
            }
            println!(
                "{}",
                serde_json::json!({
                    "tick": tick,
                    "now_ms": status_mechanisms.now_ms(),
                    "active_manifest": manager.binding().manifest_digest.to_string(),
                    "composed_root": manager.binding().composed_root_digest.to_string(),
                    "outcome_ok": outcome_ok,
                    "wal_frames": status_mechanisms.wal_frame_count().unwrap_or(0),
                    "http_requests_last_hour": status_mechanisms.http_requests_in_last_hour().unwrap_or(0),
                    "gc_reclaimed_bytes": gc_reclaimed_bytes,
                })
            );
        }
        return Ok(());
    }
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Err(error) = manager.reload_if_changed() {
            eprintln!("activation reload rejected; running verified fallback: {error}");
        }
        let request: IngressRequest = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(error) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "error": {
                            "code": "invalid-ingress",
                            "message": error.to_string(),
                        }
                    })
                );
                continue;
            }
        };
        match manager.root().handle(&request) {
            Ok(outcome) => println!("{}", serde_json::to_string(&outcome)?),
            Err(error) => println!(
                "{}",
                serde_json::json!({
                    "error": {
                        "code": "kernel-invocation-failed",
                        "message": error.to_string(),
                    }
                })
            ),
        }
    }
    Ok(())
}
