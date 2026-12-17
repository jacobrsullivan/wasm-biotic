# R6–R10 Architectural North-Star Qualification Contract

## 1. Scope and Two-Horizon Epistemic Boundary

This contract governs **R6 through R10**—the five downstream technical milestones
that realize Wasm-Biotic's ultimate architectural North Star:

> **Autonomously synthesize, verify, capability-bound, and govern superior
> WebAssembly Component generations of itself over an unchanging,
> policy-neutral 8-interface native mechanism substrate ("Wasm-Biotic creating
> Wasm-Biotic").**

Per Principle 5 (*Machine-Checked Epistemic Honesty*), Wasm-Biotic maintains an
explicit, machine-enforced separation between two orthogonal qualification
horizons evaluated by `closure-evaluator`:

1. **Horizon A — Architectural Self-Hosting Closure (`R6`–`R10`):**
   Evaluated via `wasm-biotic.architectural-north-star-dossier.v1` ->
   `wasm-biotic.architectural-north-star-decision.v1`. Proves epoch-pinned
   Simplex Sentinel post-boot rollback (`R6`), in-Wasm Typed-DAG -> `.wasm`
   Component Model synthesis (`R7`), epoch-bounded macromolecule library
   compression and comparative ecological niches (`R8`), Canonical ABI
   boundary-tax fusion/partition and `OGIS` mitochondria assimilation (`R9`),
   and multi-generation self-hosting factory closure $G_0 \to G_1 \to G_2$
   (`R10`). Architectural closure NEVER asserts external operational human
   ceremony authority (`external_qualification_claimed: false`).
2. **Horizon B — External Operational Ceremony Closure (`R5`):**
   Evaluated via `wasm-biotic.external-north-star-dossier.v1` ->
   `wasm-biotic.external-north-star-decision.v1` (governed by
   [`R5_EXTERNAL_NORTH_STAR.md`](R5_EXTERNAL_NORTH_STAR.md)). Remains `not-yet`
   (`operational_decision: "not_yet"` in active-truth headers) until separate
   external human custodians (`R5-C4`, 2-of-3) and an independent human reviewer
   (`R5-C5`) counter-sign the published ceremony packet.

---

## 2. Frozen Native Substrate & ABI Stability (`wasm-biotic:factory@0.1.0`)

Across all of R6 through R10:

1. **Zero Native TCB Drift:** `kernel/` (`wasm-biotic-kernel`) and
   `kernel/native-tcb.json`
   (`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`)
   remain **100% frozen and unmodified**. No synthesis, library-learning,
   partitioning, assimilation or sentinel health logic may enter native Rust
   host code.
2. **Canonical WIT Package Preservation:** `wit/wasm-biotic/*.wit` remains
   byte-identical at `wasm-biotic:factory@0.1.0`
   (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`):
   - `simplex-sentinel` compiles to `world factory-evolution-component`
     (`import blob-store; import component-runner; import activation; export
     factory-evolution; export component-task;`) as optional graph node kind
     `"simplex-sentinel"`, receiving per-consumer host aliases strictly for
     `blob-store`, `component-runner` and `activation` (never `http-transport`
     or `key-service`).
   - `library-compressor` and assimilated zero-network mitochondrial components
     compile to `world admitted-tool-component` (`import blob-store; export
     component-task;`) as optional graph node kind `"admitted-tool"`.
   - Synthesized pure Wasm *Isotopes* emit valid WebAssembly Component Model
     `.wasm` binaries (`\0asm\x0d\0\x01\0`) conforming to `s32-pair-to-s32@1`
     (`wasm-biotic.kernel-graph.v1`, executed and fuel-metered natively by
     Wasmtime inside `wasm-biotic-kernel::GraphRuntime`) as well as pure
     `#![no_std]` policy/reducer modules.

---

## 3. Milestone Requirements

### 3.1 R6 — Epoch-Pinned Simplex Sentinel Principal (`simplex-sentinel`)

1. **Isolated Principal Identity:** `simplex-sentinel` executes as an
   independent `#![no_std]` Wasm principal outside `factory-control`,
   `supervisor-reducer`, `operations-service`, the six workers and the seven
   capability services.
2. **Single-Owner Activation Handle & Epoch Pinning:** When `simplex-sentinel`
   stages and commits a self-improvement upgrade $G_t \to G_{t+1}$,
   `simplex-sentinel` verifies in Wasm that $G_{t+1}$ preserves the exact
   `"simplex-sentinel"` node digest, world, grants and invocation edges, AND
   retains single-owner custody of the `activation` handle in
   `wasm-biotic-kernel` keyed by `principal_seed`. Any candidate graph that
   alters `simplex-sentinel.wasm` changes its `principal_seed` and is rejected
   fail-closed at both the Sentinel Wasm pre-check and the kernel's
   `verified_graph_principal_handle_key` check (`not-granted`).
3. **Adversarial Post-Boot Rollback:** If an activated successor $G_{t+1}$ boots
   cleanly without trapping, exhibits a post-boot health, liveness or probe
   invariant regression, and suppresses self-rollback inside its own control or
   operations path, `simplex-sentinel` executes post-boot verification via
   `component-runner` + `blob-store` and invokes `activation.rollback` back to
   the verified last-known-good `(G_t, state_t)` pair.

### 3.2 R7 — In-Wasm Typed-DAG to `.wasm` Synthesis (Evolution Engine `MVP-1`)

1. **Structured Typed-DAG Genotypes:** Candidate programs are represented as
   canonical, acyclic, type-checked `wasm-biotic.genome-dag.v1` documents over a
   finite versioned *Atom* library (`wasm-biotic.library-snapshot.v1`), never
   raw source-tree patches.
2. **In-Wasm `#![no_std]` Component Binary Emission:** `build-service` and
   `packaging-service` compile `GenomeDagV1` directly inside `#![no_std]` Wasm
   into standalone WebAssembly Component Model `.wasm` binaries (`CoreModule` +
   `CoreInstance` + `ComponentType` + `CanonLift` + `ComponentExport`), passing
   `wasm-tools validate --features component-model` and executing directly on
   Wasmtime in `wasm-biotic-kernel` without invoking host `rustc`, `cargo` or
   shell processes.
3. **Proposer / Holdout Capability Wall:** `validation-service` evaluates
   candidate isotopes against public example/property vectors AND capability-
   isolated holdout test suites (`wasm-biotic.holdout-suite.v1`) bound strictly
   outside `planner-worker` and `builder-worker` visibility. Any attempt by a
   proposer to read or forge holdout bindings fails closed.
4. **Physical Cost Pareto Accounting:** Candidates across $\ge 3$ nontrivial WIT
   *Species* are ranked on a correctness-gated multi-objective Pareto scorecard
   (`wasm-biotic.pareto-scorecard.v1`: 100% public + holdout pass hard gate,
   real `wasm-biotic-kernel` Wasmtime `fuel_consumed`, Wasm binary byte size,
   linear-memory pages, DAG node count, and zero-import purity), outperforming
   beam-only and random search baselines with kernel-verified lineage receipts.

### 3.3 R8 — Macromolecule Library Compression & Comparative Niches (`MVP-2`)

1. **Epoch-Bounded `#![no_std]` Library Compression:** At discrete ecosystem
   epoch boundaries, `library-compressor` (`components/library-compressor/`)
   mines accepted lineage archives via canonical anti-unification, verifies
   semantic equivalence across test vectors, assigns `LILO`-style typed
   abstraction signatures, enforces strict archive size/deduplication quotas,
   and emits the next epoch's `wasm-biotic.library-snapshot.v1`
   (*atoms -> molecules -> macromolecules*).
2. **Comparative Trajectory Recombination & `POET` Niches:** Evolutionary search
   contrasts paired passing and failing sibling DAG trajectories (`Mendel Gödel
   Machine` comparative mutation) across three ecological niches (`min-fuel`,
   `min-wasm-bytes`, `balanced-pareto`), demonstrating monotonic or strictly
   improved average DAG nodes-to-solution and Wasm fuel across $\ge 3$
   consecutive epochs (`Epoch 0` through `Epoch 3`) on held-out *Species* with
   zero semantic regressions.

### 3.4 R9 — Boundary-Tax Partition/Fusion & Mitochondria Assimilation (`MVP-3` & `MVP-4`)

1. **Pointer-Free Canonical ABI Partition & Fusion:** Over multi-cell typed
   DAGs (`wasm-biotic.assembly-plan.v1`), the synthesis engine emits both
   unfused multi-component `wasm-biotic.kernel-graph.v1` assemblies (crossing
   explicit inter-component WIT edges) and fused single-component `.wasm`
   isotopes for adjacent zero-import pure subgraphs while isolating
   capability-bearing *organelles* (`http-transport`, `key-service`,
   `transaction-store`, `activation`) into minimal-authority principals.
   `wasm-biotic-kernel::GraphRuntime` measures real Wasmtime `fuel_consumed` and
   `edge_calls` Canonical ABI boundary savings alongside principal authority
   exposure.
2. **Mitochondria -> Native Wasm Assimilation (`OGIS` / Verified Lifting):**
   Recurring external `exchange-service` + R5 `tlsn` MPC-TLS authenticated
   decision traces (`wasm-biotic.mitochondria-trace-corpus.v1`) are distilled
   via Oracle-Guided Inductive Synthesis inside `#![no_std]` Wasm into a
   deterministic, zero-network WebAssembly Component (`Imports = ∅`, dropping
   `http-transport`) proven 100% equivalent on all replay traces and
   adversarial holdout vectors (`wasm-biotic.mitochondria-assimilation.v1`).

### 3.5 R10 — Self-Hosting Generational Closure ("Wasm-Biotic creating Wasm-Biotic")

1. **Tier 1 (Pure Policy / Scoring Isotope Evolution):** Synthesize, holdout-
   verify and promote a measurably lower-fuel pure scoring/ranking isotope used
   by factory planning and candidate evaluation.
2. **Tier 2 (`supervisor-reducer` Evolution & Shadow Replay):** Evolve a
   measurably improved zero-import `supervisor-reducer` policy isotope and
   verify 100% deterministic replay equivalence across the historical job corpus
   through `factory-evolution.shadow`.
3. **Tier 3 (Multi-Generation $G_0 \to G_1 \to G_2$ Factory Handoff):**
   Boot signed Sentinel-enabled generation $G_0$ on `wasm-biotic-kernel`,
   synthesize and admit signed successor generation $G_1$, migrate durable state
   via `state-migration`, commit `activation` under `simplex-sentinel`
   supervision, verify post-boot health on $G_1$, and then execute $G_1$ to
   synthetically produce, shadow-verify, migrate, Sentinel-activate and qualify
   generation $G_2$.
4. **Component-Owned Architectural Closure Gate:** `closure-evaluator` resolves
   all R6–R10 evidence artifacts from `blob-store`, checks digest lineage,
   native TCB invariance, Sentinel rollback and tamper rejections, Pareto gains,
   multi-epoch compression, boundary-fusion savings, mitochondrial authority
   reduction, and $G_0 \to G_1 \to G_2$ generational continuity in pure
   `#![no_std]` Wasm before emitting
   `wasm-biotic.architectural-north-star-decision.v1`.

---

## 4. Mandatory R6–R10 Qualification Gates

| Gate | Requirement | Evaluative Authority |
| --- | --- | --- |
| `R6-S1` | Epoch-pinned `simplex-sentinel` blocks Sentinel-mutating upgrades and deterministically rolls back non-trapping post-boot regressed successors suppressing self-rollback | Unmodified `wasm-biotic-kernel` + `simplex-sentinel` + `closure-evaluator` |
| `R7-E1` | In-Wasm `#![no_std]` Typed-DAG -> `.wasm` Component synthesis across $\ge 3$ WIT *Species*, holdout isolation, `wasm-tools` validation, and Wasmtime fuel Pareto dominance over beam/random | `build-service` + `validation-service` + `GraphRuntime` + `closure-evaluator` |
| `R8-L1` | `#![no_std]` `library-compressor` macromolecule promotion + `MGM`/`POET` comparative niches cutting nodes-to-solution & Wasm fuel across 4 epochs (`E0`..`E3`) on held-out *Species* | `library-compressor` + `GraphRuntime` + `closure-evaluator` |
| `R9-B1` | Pure-cell fusion vs. capability-organelle partition measured in `GraphRuntime` (`fuel_consumed` + `edge_calls`) AND `OGIS` assimilation of R5 `exchange-service` traces into a zero-network `.wasm` component | `GraphRuntime` + `OpaqueRootManager` + `closure-evaluator` |
| `R10-G1` | Tier 1 + Tier 2 shadow replay + Tier 3 signed $G_0 \to G_1 \to G_2$ self-hosting generational closure over unmodified `kernel/native-tcb.json` (`sha256:3b7cf13a...`) | `OpaqueRootManager` + `simplex-sentinel` + `closure-evaluator` |
