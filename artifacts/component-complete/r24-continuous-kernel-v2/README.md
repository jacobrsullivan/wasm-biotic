# R24 Continuous Kernel v2 & 120-Hour Open-Ended Autonomous Evolution Marathon

Retained machine-verified qualification dossier for **Path B (`R24`)**: upgrading the 8-interface policy-neutral native substrate (`Kernel v2`, `sha256:a399f123b23ed141c68af373c7c65ba143b30bd0663291552fbbf83b3a62f51e`) with zero WIT contract drift (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`) to sustain multi-day (`120`-hour / `5`-day) unbounded open-ended `.wit` component evolution without external compiler toolchains (`0` `rustc`, `0` `wasm-tools`).

## Retained Artifacts

- `r24-kernel-v2-durability.json` (`wasm-biotic.r24-kernel-v2-durability-attestation.v1`):
  - `O(1)` SHA-256-framed append-only WAL (`mechanisms.wal.jsonl`) + `mechanisms.head` writer fence (`300` frames replayed/compacted), torn-tail power-loss recovery, and mid-WAL tamper fail-closed rejection;
  - Transitive BFS 64-hex CAS blob garbage collector & history compactor reclaiming orphan candidate `.wasm` blobs while preserving `100%` of live/admitted/lineage/HTTP-window roots;
  - `DelegatedCertifierWarrantV2` (`120`-hour = `432,000,000 ms` validity window, `max_delegated_generations = 100,000`, high-generation `> 1,024` verification, and expired-warrant fail-closed rejection) after destroying the offline root Ed25519 private key prior to `G1`;
  - Rolling 1-hour operator HTTP rate & byte ceiling (`max_requests_per_hour <= 10`) preserved across GC cycles, plus policy-neutral `wasm-biotic-kernel serve --wake-loop` heartbeat verification.
- `r24-open-ended-evolution.json` (`wasm-biotic.r24-open-ended-evolution-attestation.v1`):
  - `10` conquered open-ended `.wit` ecological niches across all `8` parametric unbounded-tier families (including `2` 2-component custom-`.wit` pipelines linked in-Wasm via `compose_wit_component_dag_v2`);
  - Anti-reward-hacking structural nontriviality gate (`trivial-reward-hack-rejected`), algebraic metamorphic laws, capability-walled `S3` holdout evaluation (`0` leaked bytes), and `128`-call `0`-byte linear-memory arena stability under Wasmtime `StoreLimits`;
  - `LibrarySnapshotV3` (`ProgramIrV3` `MiFunctionDefV3` procedure extraction + reusable zero-import `.wasm` sub-component promotion inside `library-compressor.wasm`) proving strictly reduced search evaluations and export AST node counts on higher tiers;
  - `[G0 -> G1 -> G2 -> G3]` `SignedReleaseCertificationV3` self-certified lineage verified by `wasm-biotic-independent-substrate verify-lineage` with `0` lost durable jobs.
- `r24-cross-arch-witness.json` (`wasm-biotic.r24-cross-arch-witness.v1`):
  - Ed25519-signed cross-architecture air-gapped witness executed inside an isolated `lo`-only network namespace (`0` external NICs, `0` compiler toolchain) on `navillus` (`x86_64-unknown-linux-gnu`), proving bit-exact output SHA-256 parity with `bobs-mac-mini` (`aarch64-apple-darwin`).
- `r24-niche-catalog.json` (`wasm-biotic.r24-niche-catalog.v1`):
  - Full per-niche specification/fuel catalog, promoted `LibrarySnapshotV3`, and `16/16` fail-closed Wasm negative-control tamper matrix results.
- `r24-continuous-marathon-dossier.json` & `r24-continuous-marathon-decision.json`:
  - Evaluated inside `#![no_std]` `closure-evaluator.wasm` (`status: "closed"`, `external_qualification_claimed: false`, `blockers: []`).

## Offline Verification & Reproduction

```bash
# Verify retained R24 dossier, OpenSSL 3 Ed25519 cross-arch witness, and 16/16 tamper codes:
python3 -m unittest tools/test_r24_continuous_marathon.py

# Re-run the full R24 qualification gate (with live x86_64 air-gapped witness):
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r24-continuous-qualify \
  --out artifacts/component-complete/r24-continuous-kernel-v2 \
  --witness-host navillus

# Run all 9 repository verification scopes:
./scripts/verify.sh all
```
