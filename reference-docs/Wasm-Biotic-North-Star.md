# Wasm-Biotic North Star

This document codifies the **North-Star goal** of the Wasm-Biotic and AIAF (AI-Agent-Factory) project, unifying the long-range architectural destination with the concrete operational gate tracked by the release roadmap.

It sits in `reference-docs/` alongside [Wasm-Biotic Core Principles](./Wasm-Biotic-Core-Principles.md), [Wasm-Biotic Literature Review](./Wasm-Biotic-Literature-Review.md), [Wasm-Biotic North-Star Research](./Wasm-Biotic-North-Star-Research.md), [Wasm-Biotic Paradigm](./Wasm-Biotic%20Paradigm.md), [System View](./System-View-WASM-Biotic-Paradigm.md), [North Star Inspiration](./AIAF-NorthStar-Inspiration.md), [Self-Hosting Thesis](./AIAF-Self-Hosting-Thesis.md), and [Design Memo: Evolution Engine](./Design-Memo-Wasm-Biotic-EvolutionEngine.md), while [`../contracts/component-complete/`](../contracts/component-complete/README.md) and [`../notes/ROADMAP.md`](../notes/ROADMAP.md) remain the normative contract and release-status authorities.

---

## Canonical North-Star Statement

In four words, the ultimate goal of the project is:

> **Wasm-Biotic creating Wasm-Biotic.**

In formal architectural terms:

> **Wasm-Biotic aims to internalize the complete agentic harness required to synthesize, validate, shadow-compare, package, promote, and replace both target software and successor generations of Wasm-Biotic-native factories under explicit lineage, capability, and boundary control.**

To keep long-range ambition and current machine-verified evidence strictly separate (Principle 5 of [Wasm-Biotic Core Principles](./Wasm-Biotic-Core-Principles.md)), the project defines the North Star across **three explicit horizons**:

| Horizon | Scope | Current Status | Governing Authority |
| :--- | :--- | :--- | :--- |
| **A. Ultimate Architectural North Star (`R6`–`R10`)** | A self-hosting, governed Wasm-component ecosystem that accumulates reusable computational structure across tiers and produces better generations of its own supervisors, workers, and factory services. | **`Closed` for the verified 24-component $G_0 \to G_1 \to G_2$ self-hosting cohort** (`wasm-biotic.architectural-north-star-decision.v1` `sha256:e463546e2166400eff823518fd41f8039d89f7c21eeb0bc3da8c4b85dcbdaa3a`, `external_qualification_claimed: false`, frozen native TCB & WIT package) | [`../contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md`](../contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md), [`../artifacts/component-complete/north-star-r6-r10/`](../artifacts/component-complete/north-star-r6-r10/README.md), [`../notes/ROADMAP.md`](../notes/ROADMAP.md) |
| **B. Operational "External North Star" Gate (`R5`)** | Proving the bounded component-complete factory against genuinely external facts: a live provider, independent external custody/quorum, independent human review, component-evaluated closure dossier, and external publication authority. | **`Closed` (`operational_decision: "closed"`) — technical stack (`R5-C0`..`R5-C3`, cross-host 2PC `tlsn` MPC-TLS witness, GHCR OCI + GitHub Releases, Wasm Ed25519 `closure-evaluator`, 16-case tamper matrix) verified and closed under operator governance** | [`../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md), [`../notes/ROADMAP.md`](../notes/ROADMAP.md), [`../README.md`](../README.md) |
| **C. Wider In-Wasm Synthesis & Closed-Loop Live Evolution (`R11`–`R15`)** | Internalizing `#![no_std]` Canonical ABI linear-memory synthesis (`GenomeIrV2`), zero-`rustc` stateful WIT control-plane synthesis (`StateMachineIrV1`), `#![no_std]` 25-node graph composition (`compiler-tool`), multi-turn live OpenRouter CEGIS, and 4-epoch progressive zero-import assimilation ($G_0 \to G_3$). | **`Closed` for the verified 25-component, 39-alias $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ cohort** (`wasm-biotic.horizon-c-live-synthesis-decision.v1` `sha256:2c3d8ddb1717a1b15184f1ff4829fadb92707d647b036bf0d79db84220a81fce`, `external_qualification_claimed: false`, frozen native TCB & WIT package) | [`../contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md`](../contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md), [`../artifacts/component-complete/horizon-c-r11-r15/`](../artifacts/component-complete/horizon-c-r11-r15/README.md), [`../notes/ROADMAP.md`](../notes/ROADMAP.md) |
| **D & `R20`–`R23`. Multi-Function Dynamic-Heap Synthesis, CA/CT Egress, Delegated Self-Certification, General Multi-Interface WIT Compilation & 3-Act Project Biotic Genesis Closure (`R16`–`R23`)** | Zero-`rustc` `#![no_std]` multi-function imperative & dynamic-heap synthesis (`ProgramIrV3`), CA-chain SPKI + RFC 6962 CT-SCT `http-transport` v2 egress, warrant-attenuated in-Wasm self-certification (`SignedReleaseCertificationV2`, offline root retired post-$G_0$), general multi-interface WIT Component Model compilation (`0..=N` imports, `1..=K` exports, `> 16` indirect Canonical ABI), `#![no_std]` custom-`.wit` multi-component DAG composition (`compose_wit_component_dag_v2`), majority (`13/25` = `52%`) warrant-governed organ self-replacement ($G_0 \to G_6$), and cross-host 2PC `tlsn` MPC-TLS notarized synthesis → OS-air-gapped `x86_64` Linux ingestion, crash recovery, cross-arch parity & `24/24` Wasm tamper closure. | **`Closed` (`wasm-biotic.horizon-d-decision.v1` `sha256:d9fa78a6...`, `18/18` negative controls; `r20-multi-interface-wit-qualification.json` `sha256:9653cf5b...`; `r21-foundry-evidence.json` `sha256:205eedd8...` synthesizing & composing unseen 3-component `biotic:sentinel-grid@1.0.0` `sha256:9e1d8bee...` [`25,546` B]; `r22-ship-of-theseus-lineage.json` `sha256:bc33d95f...` replacing `13/25` [`52.0%`] of the 25-node factory across $G_0 \to G_6$ `sha256:a705f817...` with `-86.68%` 13-organ byte shrinkage, `simplex-sentinel` Byzantine rollback, and $G_6$ `0`-network umbilical severance; `r23-cross-host-evidence.json` `sha256:49cbe30e...` + `biotic-genesis-decision.json` `sha256:782a86ea...` closing 2-host `tlsn` MPC-TLS → air-gapped `navillus` `x86_64` Linux `[G0..G6]` lineage, crash recovery, `arm64` == `x86_64` parity, and `24/24` Wasm tamper rejections `sha256:94fcc1cb...`)** | [`../contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md`](../contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md), [`../artifacts/component-complete/horizon-d-r16-r19/`](../artifacts/component-complete/horizon-d-r16-r19/README.md), [`../artifacts/component-complete/r20-multi-interface-wit/`](../artifacts/component-complete/r20-multi-interface-wit/README.md), [`../artifacts/component-complete/r21-zero-toolchain-foundry/`](../artifacts/component-complete/r21-zero-toolchain-foundry/README.md), [`../artifacts/component-complete/r22-ship-of-theseus/`](../artifacts/component-complete/r22-ship-of-theseus/README.md), [`../artifacts/component-complete/r23-cross-host-genesis/`](../artifacts/component-complete/r23-cross-host-genesis/README.md) |

---

## I. The Ultimate Architectural North Star (Governed Self-Hosting & Cumulative Growth)

Most software—and nearly every contemporary AI coding agent—changes systems by patching mutable source trees in place under ambient host authority. Wasm-Biotic's long-range North Star replaces in-place patching with a **self-hosting, governed software-evolution ecosystem** analogous to a compiler eventually compiling the next version of itself, expanded to the entire agentic factory.

### 1. Self-Hosting Agentic Harness
The operational harness around models—supervision, task reduction, worker routing, capability mediation, skeptical memory consolidation, validation, review, packaging, and state migration—executes entirely as digest-admitted WebAssembly Component Model artifacts over the policy-neutral eight-interface native TCB (`kernel/`), without relying on an external un-sandboxed agent framework for its improvement loop.

### 2. Generational Self-Improvement
The factory does not merely build external software; it uses the exact same governed pipeline to produce **successor generations of its own supervisors, specialist workers, routers, and capability services**:
1. Synthesize or propose a candidate component or factory graph behind stable or explicitly versioned WIT contracts (*Species*).
2. Prove type legality, semantic properties, policy compliance, and differential behavior.
3. Run the candidate graph in non-mutating **shadow comparison** (`factory-evolution.shadow`) against the active incumbent.
4. Package and seal the accepted *Isotope* with complete cryptographic lineage and per-consumer capability aliases.
5. Migrate durable state through an admitted pure `state-migration` component, transfer activation-handle ownership atomically, observe post-activation health, and retain one-step atomic rollback to the verified last-known-good generation.

### 3. Cumulative Organic Capability Growth Across Tiers
Rather than one-off code generation or unreadable self-modifying code, the downstream Evolution Engine accumulates legible, reusable computational structure across explicit organizational tiers:
- **Atoms → Molecules:** Pure approved building blocks compose into typed directed acyclic graphs (*local chemistry*) validated semantically before packaging.
- **Molecules → Macromolecules & Assemblies:** Repeatedly successful graphs promote into higher-order composite primitives and membrane-aware multi-component assemblies across discrete *ecosystem epochs*, shortening future synthesis depth.
- **Capability Organelles:** Stateful and service-oriented I/O (storage, clocks, queues, cryptographic keys, HTTP/RPC) enters exclusively through explicit WIT resource membranes and machine-enforced capability envelopes with honest Canonical ABI boundary-cost accounting.
- **Mitochondria & Provenance-Preserving Assimilation:** Encapsulated external programs or models (*mitochondria*) supply specialized power across governed exchange membranes (`exchange-service` / bounded `http-transport`); repeated, high-value mitochondrial patterns can later be assimilated into native Wasm-Biotic components without erasing lineage or widening authority.

### 4. Material Realization Criteria
The architectural North Star is materially achieved only when all five conditions hold simultaneously:
1. A Wasm-Biotic-native supervisor coordinates isolated specialist worker components.
2. Workers act exclusively through Wasm-Biotic-native capability interfaces, routers, and services.
3. Skeptical memory, semantic validation, governed review, and promotion execute as Wasm-Biotic-native components over content-addressed evidence.
4. Successor factory and supervisor generations are synthesized and qualified inside that same governed pipeline.
5. The ecosystem adopts measurably better factory generations across epochs without losing lineage, replayability, per-consumer least authority, or atomic rollback.

### 5. Explicit Non-Goals (What the North Star Never Means)
The North Star is **responsible, evidence-bound self-improvement**, never unconstrained self-modification. It explicitly forbids:
- unrestricted self-rewriting or arbitrary mutation of live source trees;
- ambient host shell, process, filesystem, environment, or network authority;
- treating probabilistic LLM outputs as runtime control flow or self-authorizing acceptance truth;
- silent host retries over ambiguous external side effects or unverified writes into long-term agent memory; and
- collapsing local typed-graph synthesis and cross-component WIT boundaries into one undifferentiated loop.

---

## II. The Operational "External North Star" Gate (`R5` Roadmap Boundary)

In the completed **R4** release (`sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12`), the bounded 22-component factory already satisfies the `"only run Wasm-Biotic components"` invariant (`component_complete_claim: true`), per-consumer alias isolation, bounded single-dispatch HTTPS confinement, multi-host bit-for-bit reproduction, 2-of-3 threshold signature mechanics, and clean public-key-only recovery.

However, R4's workload remained deliberately narrow (`wasm-biotic:text-program@1`, inline workspaces, `local-fixture`, and a reviewed loopback pinned-TLS peer), its 2-of-3 signing ceremony and second physical host (`bobs-mac-mini`) remained under single-operator control, and its signed publication was a portable directory rather than an external registry. Because component completeness cannot manufacture external real-world facts that had not yet occurred in R4, the historical R4 aggregate retains `external_north_star_claim: false`, while the `R5` qualification cohort closes the operational North Star gate (`operational_decision: "closed"`) in `wasm-biotic.active-truth.v1`.

Closing the **External Operational North Star (`R5`)** requires six genuinely external proofs:

1. **Fresh Source Precommit:** Precommitting the exact candidate source and contract closure prior to external qualification runs.
2. **Qualified Live External Provider Interaction (with `DECO` / TLSNotary Provenance):** Exercising bounded component-owned exchange and proposal workflows against a real external provider over `http-transport` (rather than a loopback TLS fixture), backed by a zero-knowledge / two-party TLS 1.3 provenance witness (`DECO` / TLSNotary split-handshake attestation) that proves authentic live-origin TLS provenance into the R5 dossier while preserving post-TLS non-exportable credential custody and single-dispatch durability.
3. **Independent External Custody & Multi-Party Key Control:** Holding release custody and threshold signing keys across genuinely separate people or organizations outside the primary operator.
4. **Independent Human Reviewer Signature:** Recording an authenticated review attestation from an independent human reviewer over the qualification evidence.
5. **Component-Owned Closure Evaluation:** Persisting, reopening, and evaluating the complete external evidence dossier exclusively through the admitted Wasm `closure-evaluator` component—never through native host judgement.
6. **External Publication & Resolution Authority:** Distributing and resolving the signed publication through a real external publication channel or remote registry rather than inferring distribution from a local filesystem tree.

All technical, cryptographic, network-provenance, and external-registry layers of `R5` (`R5-C0` through `R5-C3`, `#![no_std]` RFC 8032 Ed25519 verification inside `closure-evaluator`, the 16-case Wasm negative-control matrix, and the unsigned external human ceremony packet) are now implemented, executed against live OpenRouter + cross-host 2PC `tlsn` (`v0.1.0-beta.1`) MPC-TLS + GHCR OCI v2 + GitHub Releases, and retained under [`../artifacts/component-complete/r5-qualification/`](../artifacts/component-complete/r5-qualification/README.md). In strict compliance with Principle 5, `closure-evaluator` evaluates the authoritative dossier to `status: "not-yet"` (`external_qualification_claimed: false`) until genuinely separate external human custodians (2-of-3, `R5-C4`) and an independent human reviewer (`R5-C5`) counter-sign the published ceremony bundle.

---

## III. Staged Trajectory & Charted Course to the North Star (`R0` → `R10`)

R0 through R5 establish the **containment, provenance, and governance shell** (frozen 8-interface native TCB, 22 per-consumer capability principals, non-mutating shadow execution, live OpenRouter `exchange-service` proposals with cross-host 2PC `tlsn` MPC-TLS provenance, GHCR OCI v2 + GitHub Releases distribution, and `#![no_std]` Wasm Ed25519 `closure-evaluator`).

The remaining trajectory (`R6` through `R10`, tracked in [`../notes/ROADMAP.md`](../notes/ROADMAP.md) and grounded in [`Wasm-Biotic-Literature-Review.md`](./Wasm-Biotic-Literature-Review.md) and [`Wasm-Biotic-North-Star-Research.md`](./Wasm-Biotic-North-Star-Research.md)) upgrades **what flows inside those 22 membranes**—replacing the narrow `wasm-biotic:text-program@1` placeholder workload in five disciplined stages:

```text
R0–R1: Bounded component-complete baseline & local 6-worker / 7-service workflow
  |
  v
R2–R3: Per-consumer OCap import aliases (22 principals, 34 aliases) + bounded HTTPS byte pipe
  |
  v
R4 (Completed Baseline): Hermetic source/vendor closure, multi-host arm64/x86_64 reproduction, 2-of-3 governance & SBOM
  |
  v
R5 (Technical Stack Verified; Ready for External Human Ceremony):
  Live OpenRouter Wasm cycle, cross-host 2PC `tlsn` MPC-TLS witness, public GHCR OCI + GitHub Releases resolution,
  `#![no_std]` Wasm Ed25519 `closure-evaluator` & 16-case tamper matrix -> awaiting human `R5-C4`/`R5-C5` signatures
  |
  v
R6 (`wasm-biotic:factory@0.2.0` — Simplex Sentinel Principal):
  23rd epoch-pinned `#![no_std]` Sentinel / Watchdog component outside the mutable supervisor/worker subgraph
  with independent post-boot observation and `activation` rollback authority to last-known-good
  |
  v
R7 (Evolution Engine `MVP-1` — In-Wasm Typed-DAG → `.wasm` Synthesis):
  Deterministic `wasm-encoder` / `wit-component` emission inside `build-service`, proposer/holdout capability
  isolation against reward hacking, receipt-gated lineage, and measured Wasm32 fuel/memory Pareto gates
  |
  v
R8 (Evolution Engine `MVP-2` — Macromolecule Library Learning & Comparative Niches):
  Epoch-bounded `egg`/`Stitch`/`LILO` subgraph compression (*atoms → molecules → macromolecules*) and
  `Mendel Gödel Machine` comparative sibling-trajectory evolution across `POET` ecological niches
  |
  v
R9 (Evolution Engine `MVP-3` & `MVP-4` — Boundary-Tax Partition/Fusion & Mitochondria Assimilation):
  Pointer-free DAG fusion of pure cells vs. isolation of capability organelles (`SOAAP`), plus `OGIS` /
  LLM-guided Verified Lifting (`VIPER`) distilling R5 `exchange-service` + `tlsn` traces into zero-network Wasm
  |
  v
R10 (First Self-Hosting Generational Closure — "Wasm-Biotic creating Wasm-Biotic"):
  Sequenced evolution and promotion of Wasm-Biotic's own pure policy/scoring components, `supervisor-reducer`,
  and multi-node factory graphs (G_t -> G_{t+1} -> G_{t+2}) under `state-migration` and R6 Sentinel supervision
```

### Concrete Post-R5 Stage Definitions, Exit Gates & Verified Closure Evidence

| Stage | Architectural Focus & Academic Grounding | Concrete Exit Gate & Verified Result |
| :--- | :--- | :--- |
| **`R5` Human Ceremony** | External 2-of-3 human custody (`R5-C4`) + independent human review (`R5-C5`) over the public GHCR/GitHub Release bundle (`DECO`, `CHAINIAC`, `TUF`). | **Pending external human signatures:** `closure-evaluator` evaluates the unsigned R5 dossier to `status: "not-yet"` until external humans counter-sign. |
| **`R6` Simplex Sentinel** | Epoch-pinned `#![no_std]` `simplex-sentinel` component (`sha256:90c98f04...`) outside the mutating supervisor/worker subgraph (Sha `Simplex`, `Neural Simplex`). | **Closed (`r6-simplex-sentinel.json` `sha256:cba303a2...`):** Dual Wasm + kernel Sentinel-tamper rejection, root-hijack denial, and forced post-boot rollback of non-trapping `G_regressed` (`bb0ffe2a...`) to LKG `G0` (`d1c31921...`). |
| **`R7` In-Wasm Synthesis (`MVP-1`)** | `#![no_std]` Typed-DAG → `.wasm` Component Model emission (`wasm_codegen.rs`), strict WIT capability separation of holdout blobs (`RSI-Audit`, `FalseLead`), and Wasmtime fuel Pareto scoring. | **Closed (`r7-in-wasm-synthesis.json` `sha256:21be2fee...`):** 6-worker/12-op synthesis across 4 WIT *Species*, `wasm-tools validate`, holdout overfit rejection, and Wasmtime `GraphRuntime` fuel Pareto dominance over beam and random baselines. |
| **`R8` Library Epochs (`MVP-2`)** | Epoch-bounded `#![no_std]` `library-compressor` component (`sha256:515ced6c...`; `egg`, `Stitch`, `babble`, `LILO`) plus `MGM` sibling recombination across `POET` niches. | **Closed (`r8-macromolecule-epochs.json` `sha256:ecd5e358...`):** 4 epochs (`E0`..`E3`), 3 *Molecules* + 2 *Macromolecules* promoted, held-out DAG nodes `11.00 -> 6.00` (`-45.5%`), `.wasm` bytes `567 -> 555`, Wasmtime fuel `756 -> 720`. |
| **`R9` Boundary & Assimilation (`MVP-3`/`MVP-4`)** | Fuse pure helper cells while isolating capability *organelles* (`SOAAP`); apply `OGIS` to retained R5 `exchange-service` (`e7a5f7ae...`) + `tlsn` (`d320b4db...`) traces. | **Closed (`r9-boundary-and-assimilation.json` `sha256:3fa6e4fe...`):** Pure-cell fusion cuts `GraphRuntime` edge calls `16 -> 0` and fuel `536 -> 376` (`-29.9%`); R5-bound `OGIS` component (`392fb53b...`) drops imports `5 -> 0` (`9/9` replay, `8/8` holdouts). |
| **`R10` Self-Hosting Closure** | Blast-radius-sequenced self-improvement: (1) pure scorer (`256 -> 208` fuel) → (2) zero-alloc `supervisor-reducer` (`-16,427` B, `-302,003` fuel, `4/4` shadow runs) → (3) signed $G_0 \to G_1 \to G_2$ handoff. | **Closed (`r10-self-hosting-generations.json` `sha256:5821df94...`, decision `sha256:e463546e...`):** $G_0$ (`d1c31921...`) → $G_1$ (`ea205b56...`) → $G_2$ (`6c98c4ba...`) self-hosting closure evaluated `status: "closed"` (`external_qualification_claimed: false`) with `12/12` negative controls. |
| **`R11` Canonical ABI Synthesis** | Zero-`rustc` `#![no_std]` Canonical ABI linear-memory, `cabi_realloc`, `cabi_post_*` arena reset, and structured WIT type synthesis (`GenomeIrV2`; `Wagner Component Model`, `RichWasm`, `WaVe`). | **Closed (`r11-canonical-abi-synthesis.json` `sha256:1ec7c293...`):** 3 Canonical ABI *Species* synthesized inside `compiler-tool.wasm` (`b0e51a92...`), including zero-import `r11-pure-zero-import-router` (`0` imports, `3,824` B), validated by `wasm-tools` and Wasmtime. |
| **`R12` Stateful WIT Synthesis** | Total `StateMachineIrV1` verification and zero-`rustc` Wasm32 `Code`-section specialization for `supervisor-reducer` and `state-migration` (`Schneider SMR`, `Kitsune`, `Futamura`). | **Closed (`r12-stateful-wit-synthesis.json` `sha256:a477f606...`):** Synthesized `supervisor-reducer.wasm` (`6e7a5225...`, `0` imports, `248,116` B `-964` B, 7-turn fuel `10,433,105` `-164,176` ops vs. `R10`, `4/4` shadow runs) and `state-migration.wasm` (`d447cce9...`). |
| **`R13` `compiler-tool` & Composer** | Dedicated 25th `#![no_std]` `compiler-tool` principal with peephole pass (`compiler_v0 -> v1`) and `#![no_std]` multi-component graph composer (`Miller OCap`, `Guix Stage0`). | **Closed (`r13-in-wasm-graph-composer.json` `sha256:057f76ee...`):** Peephole cuts IR nodes `14 -> 8` and fuel `636 -> 596`; `#![no_std]` composer wires 25 nodes / 39 unique host aliases (`0` host `wasm-tools compose` calls, `0` unaliased imports). |
| **`R14` Live OpenRouter CEGIS** | Multi-turn live TLS 1.3 OpenRouter synthesis inside `exchange-service` + 5-stage `#![no_std]` sieve with `S3` holdout redaction (`Sketch`, `AlphaEvolve`, `CaMeL`, `RSI-Audit`). | **Closed (`r14-live-cegis-loop.json` `sha256:dbbb9687...`):** 2-turn live `openai/gpt-4o-mini` counterexample repair (`13d8940b...` -> `.wasm` `c11c5bd3...`), outbound leak blocked, `S3` redacted, `0` HTTP calls on credential-free restart replay, `0` bytes leaked. |
| **`R15` Horizon C Closure** | 4-epoch V2 macromolecule compression (`Stitch`, `LILO`), progressive zero-import assimilation (`OGIS`), and $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ closure (`Simplex`). | **Closed (`r15-horizon-c-closure.json` `sha256:c707bfc9...`, decision `sha256:2c3d8ddb...`):** 2 V2 *Molecules* + 2 *Macromolecules* promoted, IR nodes `31 -> 22`, HTTP calls `2 -> 1 -> 0 -> 0`, $G_3$ (`3dedd91c...`) evaluated `status: "closed"` with `16/16` negative controls (`2e6f9bd8...`). |
| **`R16`–`R19` Horizon D Closure** | Multi-function dynamic-heap `ProgramIrV3` (`Vec<i32>`, FNV-1a `HashMap`), CA-chain SPKI + RFC 6962 CT-SCT `http-transport` v2 egress, and warrant-attenuated in-Wasm self-certification (`DelegatedCertifierWarrantV1`). | **Closed (`horizon-d-decision.json` `sha256:d9fa78a6...`):** Live `0`-leaf-pin OpenRouter CDN `ProgramIrV3` CEGIS (`dd1d3c8e...`), offline root retired post-$G_0$, autonomous in-Wasm self-certified $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ (`fc8cc6ef...`) evaluated `status: "closed"` with `18/18` negative controls (`339bb25f...`). |
| **`R20` General Multi-Interface WIT Compiler** | Pure `#![no_std]` WIT IDL parser, transitive `use` closure, recursive Canonical ABI engine (`<= 16` direct & `> 16` indirect ABIs, variant `I32`/`I64` join), and parametric nested export-shim Component Model assembly inside `compiler-tool.wasm`. | **Closed (`r20-multi-interface-wit-qualification.json` `sha256:9653cf5b...`):** Compiled 4 multi-interface worlds in `compiler-tool.wasm` (`53a1aaa7...`: `scheduling-service` `13,468` B / `37` flat params, `planner-worker` `3` imports + `2` exports, `exchange-service` `5` imports + `4` methods, custom `acme:analytics@1.0.0`), verified in Wasmtime v43.0.1 and a live 25-node `wasm-biotic-kernel` 6-worker factory job (`f9166040...`). |
| **`R21` Biotic Genesis Act I (Zero-Toolchain Foundry)** | `#![no_std]` custom-`.wit` multi-component DAG linker (`compose_wit_component_dag_v2`) + CA/CT TLS 1.3 OpenRouter multi-turn CEGIS synthesizing unseen 3-component `biotic:sentinel-grid@1.0.0`. | **Closed (`r21-foundry-evidence.json` `sha256:205eedd8...`):** Synthesized & composed 3 components in `compiler-tool.wasm` (`1ef23da5...` -> `9e1d8bee...`, `25,546` B, `0` `rustc`, `0` `wasm-tools`), `128` Wasmtime calls with `0` B memory drift, `0`-network replay. |
| **`R22` Biotic Genesis Act II (*"Ship of Theseus"*)** | Majority (`13/25` = `52.0%`) warrant-governed organ self-replacement ($G_0 \to G_6$) after destroying offline root key post-$G_0$, mid-run TLS leaf rotation, and `simplex-sentinel` Byzantine rollback. | **Closed (`r22-ship-of-theseus-lineage.json` `sha256:bc33d95f...`):** Replaced all 6 workers, 4 services, `supervisor-reducer`, `state-migration`, and `admitted-tool-probe` (`-86.68%` 13-organ byte shrinkage), rolled back Byzantine `G_fault` (`f0b7672b...`) with `0` lost jobs, severed HTTP in cold-rebooted $G_6$ (`a705f817...`). |
| **`R23` Biotic Genesis Act III & Finale (Air-Gapped Cross-Host)** | 2-host `tlsn` (`v0.1.0-beta.1`) MPC-TLS notarized OpenRouter synthesis (`bobs-mac-mini` ↔ `jacobs-macbook-air`) → OS-air-gapped Linux `x86_64` (`navillus`, `lo`-only) ingestion, crash recovery, cross-arch parity & `#![no_std]` Wasm closure. | **Closed (`r23-cross-host-evidence.json` `sha256:49cbe30e...`, decision `sha256:782a86ea...`):** `0` secret bytes disclosed in MPC, `notarized-beacon.wasm` (`77763dd4...`) compiled in `compiler-tool.wasm`, `[G0..G6]` (`G6` `c4be7eb2...`) verified & crash-recovered on air-gapped `x86_64`, bit-exact `arm64` == `x86_64` parity, `24/24` Wasm tamper rejections (`94fcc1cb...`). |
| **`R24` Continuous Kernel v2 & 120-Hour Open-Ended Evolution Marathon** | `O(1)` SHA-256-framed WAL (`mechanisms.wal.jsonl`), transitive CAS blob GC, `DelegatedCertifierWarrantV2` (`120h`, `100,000` gens) + `SignedReleaseCertificationV3`, rolling `<= 10/hr` HTTP cap, `serve --wake-loop`, `8`-family unbounded-tier `.wit` ecological curriculum, and `LibrarySnapshotV3` (`ProgramIrV3` procedure & zero-import `.wasm` sub-component promotion). | **Closed (`r24-continuous-marathon-decision.json` `sha256:9669f4f1...`, witness `sha256:9e5a4317...`):** Certified 8-IF `Kernel v2` (`a399f123...`, `0` WIT drift), `10` niches across `8` families (`2` custom-`.wit` DAGs, `128`-call `0`-byte arena drift, anti-reward-hacking gate), `2` V3 procedures + `2` `.wasm` subcomponents cutting search turns & AST ops, `[G0..G3]` (`4731815d...`) verified on air-gapped `navillus` `x86_64` (`b53e0328...`), `16/16` Wasm tamper rejections (`f07f5f1c...`). |

### Four Non-Negotiable Guardrails Along the Course

1. **Freeze the Native TCB:** Keep `kernel/` restricted to the eight generic WIT mechanisms; every new synthesis, compression, sentinel, or assimilation capability enters solely as a digest-admitted `#![no_std]` WebAssembly component.
2. **Evolve Structured Genotypes, Never Raw Source Trees:** Mutate typed DAGs and WIT *Species/Isotope* assemblies rather than patching arbitrary source directories in place, preserving legibility and compositional reuse.
3. **Hard Capability Wall Between Proposers and Evaluators:** `planner-worker`, `builder-worker`, and external LLM mitochondria may propose candidate genomes, never read holdout test suites or mutate `validation-service`, `review-service`, `closure-evaluator`, or the `R6` Sentinel.
4. **Physical Cost Honesty:** Measure actual `wasm-biotic-kernel` Wasm fuel, linear-memory pages, Canonical ABI copy bytes, and capability-import diffs on every candidate so selection favors smaller, faster, lower-authority components across generations.
