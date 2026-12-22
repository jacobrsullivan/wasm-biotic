# Engineering Subplan: Project Biotic Genesis (`R21`–`R23` 3-Act Flagship Experiment)

- **Repository Path:** `notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md`
- **Baseline Anchor:** `R0`–`R20` closed (`operational_decision: "closed"`, `r20-multi-interface-wit-qualification.json` `sha256:9653cf5b70e1c6a9a90c0e6a3fd3fc6dabe30b03371e87b18421532f665412e4`)
- **Public Observatory:** `https://jacobrsullivan.github.io/wasm-biotic/` (orphan `gh-pages` branch)

---

## 1. Non-Negotiable Boundary Invariants

1. **Frozen WIT Package (`0` diff lines):** `wit/wasm-biotic/*.wit` (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`) remains untouched.
2. **Frozen 8-Interface Native TCB:** `kernel/src/*.rs` and `kernel/native-tcb.json` (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`) remain untouched.
3. **Frozen Cargo Lock Topology:** All 12 effective Cargo manifests and 13 lockfiles in `tools/verification-lock.json` remain untouched (`0` external crate additions).
4. **Historical Record Continuity:** Historical `R4` (`sha256:659cdf6b...`), `R5`, `R6`–`R10`, `R11`–`R15`, `R16`–`R19`, and `R20` artifacts remain bit-identical.
5. **Active-Surface Secret Hygiene:** Zero provider credentials or secret assignments in tracked files or retained JSON artifacts; verified continuously by `./scripts/verify.sh all` (`9/9` scopes) and `16/16` CI jobs.

---

## 2. Work Breakdown Across Three Acts

### Act I (`R21`): Zero-Toolchain Multi-Component Software Foundry — **CLOSED (`2026-12-22`)**
- **`#![no_std]` Custom-`.wit` Multi-Component DAG Composer (`components/service-policy-core/src/graph_composer.rs` & `components/compiler-tool/src/lib.rs`):**
  - Implemented `ComposeCustomWitGraphRequestV2` (`wasm-biotic.compose-custom-wit-graph.v2`) / `compose_wit_component_dag_v2` inside `#![no_std]` `compiler-tool.wasm` (`sha256:1ef23da52d41c3e15e2435bf23eb0855048890e3e62313a5604180eec99f2bc4`), enforcing DAG acyclicity, outer-import allowlist confinement, and interface compatibility (`0` `wasm-tools compose`, `0` `rustc`).
- **3-Component Target Ecosystem (`package biotic:sentinel-grid@1.0.0`) & Live Multi-Turn CEGIS (`tools/component-graph-package/src/biotic_genesis_r21_foundry.rs`):**
  - Synthesized all 3 interacting components (`anomaly-policy` `sha256:fefd9c47...` [`6,380` B, 4 CEGIS turns vs `0/4` on `gpt-4o-mini`], `audit-vault` `sha256:fed5663f...` [`7,720` B, 1 turn], and `ingest-gateway` `sha256:8b4ccf77...` [`10,203` B, 1 turn]) via live TLS 1.3 OpenRouter synthesis under `HttpTransportConstraintsV2` (`0` leaf SPKI pins, Intermediate CA SPKI `sha256:908769e8...` + `2` embedded RFC 6962 CT-SCT logs).
  - Composed all 3 synthesized components inside `#![no_std]` `compiler-tool.wasm` into `sentinel-grid-composed.wasm` (`sha256:9e1d8bee619d9973788a26341f0fbe5c6afc9252e893c7f9150e90271a366d77`, `25,546` B), verified `128` consecutive Wasmtime v43.0.1 calls with `0` bytes linear-memory growth (`786,432` → `786,432` B) and `128/128` SHA-256 Merkle chain links, and proved `0`-network credential-free cold-boot replay (`0` secret or holdout bytes leaked).
- **Retained Artifact:** `artifacts/component-complete/r21-zero-toolchain-foundry/r21-foundry-evidence.json` (`sha256:205eedd80dd6ce1f526c6167ce4953fbe3781aafb3934094ebfe437cfbbf2746`).

### Act II (`R22`): *"Ship of Theseus"* Warrant-Governed Multi-Organ Self-Replacement ($G_0 \to G_6$)
- **Multi-Epoch Self-Replacement Harness (`tools/component-graph-package/src/biotic_genesis_r22_theseus.rs`):**
  - Boot 25-node `rustc`-baseline $G_0$ under one `DelegatedCertifierWarrantV1` and destroy the offline root private key before $G_1$.
  - **$G_0 \to G_1$:** Replace `planner-worker` + `validator-worker` (`R20` dual-export `worker-workflow` + `component-task`, `37`-flat-param indirect ABI) + `admitted-tool-probe` (`3/25` zero-`rustc`).
  - **$G_1 \to G_2$:** Replace `builder-worker`, `reviewer-worker`, `packager-worker`, and `continuity-worker` (`7/25` zero-`rustc` — **100% of all 6 specialist workers**).
  - **$G_2 \to G_3$:** Replace `scheduling-service`, `validation-service`, `build-service`, and `review-service` (`11/25` zero-`rustc`) across a live mid-run TLS 1.3 leaf-certificate rotation (`Leaf_A -> Leaf_B`).
  - **$G_3 \to G_{\text{fault}} \to G_3$:** Execute (a) Warrant Law 2 privilege-escalation rejection (`http-transport` / `key-service` requested by worker) and (b) Byzantine state-corrupting organ injection ($G_{\text{fault}}$) caught and rolled back atomically by warrant-pinned `simplex-sentinel` with `0` lost `transaction-store` commits.
  - **$G_3 \to G_5 \to G_6$:** Assimilate `supervisor-reducer` + `state-migration` (`13/25` = `52%` zero-`rustc`, $G_5$) and self-certify network-severed $G_6$ (`http-transport` dropped from `SubstrateProfileV2`), recording full $G_0 \to G_6$ `.wasm` byte size and Wasmtime fuel collapse curves.
- **Retained Artifact:** `artifacts/component-complete/r22-ship-of-theseus/r22-ship-of-theseus-lineage.json`.

### Act III (`R23`): Cross-Host `tlsn` MPC-TLS Progenitor → Air-Gapped Multi-Architecture Evolution & Closure
- **2PC `tlsn` MPC-TLS Notarized Synthesis & Air-Gapped Cross-Architecture Verification (`tools/component-graph-package/src/biotic_genesis_r23_cross_host.rs`):**
  - Execute 2-party `tlsn` MPC-TLS notarized provider synthesis across separate physical hosts (`0` credential bytes revealed to verifier).
  - Transfer the signed `G0 -> G6` `v2` warrant-certified lineage + Act I `sentinel-grid` bundle to an air-gapped `x86_64-unknown-linux-gnu` receiver (`http-transport` disabled from birth).
  - Verify `wasm-biotic-independent-substrate verify-lineage`, run `state-migration.wasm` + mid-handoff crash/reopen recovery drill, and execute live 6-worker $G_6$ + Act I `sentinel-grid` workloads offline on both `aarch64-apple-darwin` and `x86_64-unknown-linux-gnu`.
- **In-Wasm Closure Evaluator & `24/24` Negative-Control Tamper Matrix (`components/closure-evaluator/src/biotic_genesis.rs`):**
  - Evaluate `wasm-biotic.biotic-genesis-dossier.v1` → `wasm-biotic.biotic-genesis-decision.v1` inside `#![no_std]` `closure-evaluator.wasm` on booted $G_6$ and prove `24/24` fail-closed tamper rejections (`8` Act I + `8` Act II + `8` Act III).
- **Retained Artifacts & Offline Gate:** `artifacts/component-complete/r23-cross-host-genesis/` + `tools/test_r21_r23_biotic_genesis.py`.

---

## 3. Public Observatory Telemetry Export (`gh-pages`)

- Read-only telemetry export reads committed `r20`/`r21`/`r22`/`r23` JSON artifacts from `main` and emits canonical, secret-free `experiment-telemetry.json` for the isolated `gh-pages` branch (`https://jacobrsullivan.github.io/wasm-biotic/`).
- No web HTML/CSS/JS assets are committed to `main` or `r4-source-baseline`.
