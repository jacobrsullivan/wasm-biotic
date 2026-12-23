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

### Act II (`R22`): *"Ship of Theseus"* Warrant-Governed Multi-Organ Self-Replacement ($G_0 \to G_6$) — **CLOSED (`2026-12-23`)**
- **`#![no_std]` Multi-Interface Organ Generators & `G0 -> G6` Harness (`tools/component-graph-package/src/{biotic_genesis_r22_organs.rs,biotic_genesis_r22_theseus.rs}`):**
  - Booted 25-node `rustc`-baseline $G_0$ (`sha256:d12defbb3e3a6d8c4f0d2cf5d855c7417cab97890107d47fe8bb2cba7896a861`) under one `DelegatedCertifierWarrantV1` (`sha256:daf937339cdd0c27f2d10bcd14537bbb1777aa31bb809f3431aeed7c5993759f`, `max_delegated_generations = 6`, pinning `closure-evaluator` and `simplex-sentinel`) and **permanently destroyed the offline root private key before $G_1$**.
  - **$G_0 \to G_1$ (`sha256:e53ac65d...`, `3/25` = `12%`):** Live TLS 1.3 CA/CT OpenRouter 4-turn CEGIS (`openai/gpt-4.1`, `0` leaf SPKI pins, Intermediate CA SPKI `sha256:908769e8...`, `2` CT logs) synthesized `admitted-tool-probe` (`sha256:f524ea83...`, `4,982` B), alongside `#![no_std]` `MultiInterfaceProgramIrV3` synthesis of dual-export `planner-worker` (`sha256:406ba3db...`, `21,610` B, `37`-flat-param indirect ABI) and `validator-worker` (`sha256:3c2638ac...`, `21,040` B, `2/2` bit-exact matches vs `rustc` $G_0$ + `4/4` `/v1/evolution/shadow` runs).
  - **$G_1 \to G_2$ (`sha256:408087f7...`, `7/25` = `28%`):** Synthesized and replaced `builder-worker` (`20,923` B), `reviewer-worker` (`20,922` B), `packager-worker` (`21,009` B), and `continuity-worker` (`21,024` B) inside `#![no_std]` `compiler-tool.wasm` — **100% of all 6 specialist workers zero-`rustc`**.
  - **$G_2 \to G_3$ (`sha256:7a446a29...`, `11/25` = `44%`):** Verified live mid-run TLS 1.3 leaf-certificate rotation (`Leaf_A -> Leaf_B`, `0` leaf SPKI pins, `0` re-signing, rogue CA & SCT stuffing rejected) and synthesized `scheduling-service` (`13,910` B), `build-service` (`14,627` B), `validation-service` (`14,688` B), and `review-service` (`14,356` B) inside `#![no_std]` `compiler-tool.wasm`.
  - **$G_3 \to G_{\text{fault}} \to G_3$ (generation `4`):** Rejected Warrant Law 2 worker capability-escalation probes (`http-transport` & `key-service`) both pre-signing in `exchange-service.wasm` and at native `OpaqueRootEngine::load` admission, and caught Byzantine `scheduling-service` ($G_{\text{fault}}$ `sha256:f0b7672b...`, silently dropping durable `wasm-biotic.schedule.v1` commits with `successor_self_rollback_suppressed: true`), rolling back atomically to $G_3$ (`rolled-back-to-lkg`) via warrant-pinned `simplex-sentinel` with **`0` lost `transaction-store` jobs** (`4/4` prior jobs intact).
  - **$G_3 \to G_5$ (`sha256:805b21c0...`, `13/25` = `52%` Majority) $\to G_6$ (`sha256:a705f817...`, `0` Network):** Assimilated `supervisor-reducer` (`248,116` B) + `state-migration` (`102,289` B) + `2` V2 macromolecules, then self-certified attenuated `SubstrateProfileV2` ($G_6$, `http_transport` severed), migrated via zero-`rustc` `state-migration.wasm`, erased `http-materials`, cold-rebooted `OpaqueRootManager::boot`, proved outbound HTTP fails closed (`0` succeeded `http-transport` calls), preserved `6/6` healthy jobs, and passed `wasm-biotic-independent-substrate verify-lineage` across `[G0, G1, G2, G3, G5, G6]` (**`-86.68%` 13-organ byte shrinkage**: `4,050,769` → `539,496` B; **`-29.70%` 25-node factory shrinkage**: `11,821,214` → `8,309,941` B).
- **Retained Artifact:** `artifacts/component-complete/r22-ship-of-theseus/r22-ship-of-theseus-lineage.json` (`sha256:bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100`).

### Act III (`R23`): Cross-Host `tlsn` MPC-TLS Progenitor → Air-Gapped Multi-Architecture Evolution & Closure — **CLOSED (`2026-12-23`)**
- **2PC `tlsn` (`v0.1.0-beta.1`) MPC-TLS Notarized Synthesis (`tools/r5-tlsn-witness/src/main.rs` & `tools/component-graph-package/src/biotic_genesis_r23_cross_host.rs`):**
  - Executed live 2-party `tlsn` MPC-TLS 1.3 notarized OpenRouter synthesis (`openai/gpt-4.1`, `HTTP 200`) across two distinct physical hosts (`bobs-mac-mini` Prover ↔ `jacobs-macbook-air` Notary/Witness `vk=037f8052...`, `Authorization` redacted inside MPC circuit, `0` secret bytes disclosed, presentation `sha256:ac4e8455e80ab04fb047418449cc42d055d5245a6c2ca3733f78d620370ce0f9`).
  - Extracted notarized `MultiInterfaceProgramIrV3` (`sha256:52adfe11...`) for `package biotic:airgap-beacon@1.0.0` (`WIT sha256:97cd05c5...`), compiled `notarized-beacon.wasm` (`sha256:77763dd4138346a38977898c2152a8cda98f30067b00a8c6c47eb181e75c9616`, `5,879` B) inside `#![no_std]` `compiler-tool.wasm` (`sha256:1ef23da5...`, `0` `rustc`, `0` `wasm-tools`), and signed `wasm-biotic.r23-tlsn-synthesis-witness.v1` (`statement_digest_hex: f40a0b46...`, witness Ed25519 key `cfbc75b9...`, pairwise distinct from retired root `a18e9e53...` and delegated certifier `13f07022...`).
- **OS-Kernel-Enforced Air-Gapped Linux `x86_64` Ingestion, Crash Recovery & Cross-Arch Parity (`navillus`):**
  - Transferred the signed `[G0..G6]` warrant-certified lineage (`G0` `sha256:5470ae2b...` → `G6` `sha256:c4be7eb2ee86bdb424742c2c44c8bef70e75c7a5759f5634380b9a2e113d26b6`, warrant `sha256:6ba3b137...`, `13/25` = `52.0%` zero-`rustc` organs shrinking `-86.68%`), Act I `sentinel-grid-composed.wasm` (`sha256:4bcd4fd1...`, `25,444` B), and `notarized-beacon.wasm` (`sha256:77763dd4...`) to `navillus` (`x86_64-unknown-linux-gnu`) inside `docker run --rm --network=none` (`/sys/class/net` = `["lo"]`, `0` external NICs, `0` compiler toolchain, `http-transport` disabled from birth).
  - Verified `[G0, G1, G2, G3, G5, G6]` via `wasm-biotic-independent-substrate verify-lineage`, completed 5-hop state migration `G0 -> G1 -> G2 -> G3 -> G5 -> G6` (exercising zero-`rustc` `state-migration.wasm`), survived an injected mid-handoff process crash & cold disk reopen with `0` lost `transaction-store` jobs, completed offline 6-worker `G6` job `job-sha256-9969f750...` (`output sha256:d2b0fef1...`), and proved bit-exact `arm64` == `x86_64` output digests on both `sentinel-grid-composed.wasm` (`7692361c...`, `128` calls, `0` B memory drift) and `notarized-beacon.wasm` (`89d07cd9...`).
- **In-Wasm Closure Evaluator & `24/24` Negative-Control Tamper Matrix (`components/closure-evaluator/src/biotic_genesis.rs`):**
  - Warrant-pinned `#![no_std]` `closure-evaluator.wasm` (`sha256:28550fbd20bf55de798f7b7d376deeb732ff24598edc20d7e073ad7536e1341f`) evaluated `biotic-genesis-dossier.json` (`sha256:0278109051047b76bd78044f70bea042a63091c8059c8fee21a110c0d1c6ab8c`, canonical `sha256:35c428a5...`) inside booted air-gapped `G6` on `navillus` to `biotic-genesis-decision.json` (`status: "closed"`, `sha256:782a86eaedad5bdf7a34b26363a9067eddd43a58264721dad39fac7cd03de939`, canonical `sha256:953f1d6a...`, `external_qualification_claimed: false`) and rejected **`24 / 24` fail-closed Wasm tamper controls** (`negative-controls-24.json` `sha256:94fcc1cb3454754d3b17553dc14fa4b74e4d6899aaac1773286459fe88c48bd7`), re-verified byte-identically on `aarch64-apple-darwin`.
- **Retained Artifacts & Offline Gate:** `artifacts/component-complete/r23-cross-host-genesis/r23-cross-host-evidence.json` (`sha256:49cbe30e06fff1db3986c7355c339bd504d613a9d9cf617d625eb629ddd66ee6`) + `tools/test_r21_r23_biotic_genesis.py`.

---

## 3. Public Observatory Telemetry Export (`gh-pages`)

- Read-only telemetry export reads committed `r20`/`r21`/`r22`/`r23` JSON artifacts from `main` and emits canonical, secret-free `experiment-telemetry.json` for the isolated `gh-pages` branch (`https://jacobrsullivan.github.io/wasm-biotic/`).
- No web HTML/CSS/JS assets are committed to `main` or `r4-source-baseline`.
