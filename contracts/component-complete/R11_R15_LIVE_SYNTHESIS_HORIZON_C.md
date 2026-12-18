# R11–R15 Horizon C Qualification Contract: Wider In-Wasm Synthesis & Closed-Loop Live Evolution

## 1. Scope and Three-Horizon Epistemic Boundary

This contract governs **Horizon C (`R11` through `R15`)**—the five milestones
that extend Wasm-Biotic from Horizon A's scalar `s32` self-hosting closure
([`R6_R10_SELF_HOSTING_NORTH_STAR.md`](R6_R10_SELF_HOSTING_NORTH_STAR.md)) and
Horizon B's live external inference & provenance stack
([`R5_EXTERNAL_NORTH_STAR.md`](R5_EXTERNAL_NORTH_STAR.md)) to **rich Canonical
ABI in-Wasm synthesis, stateful WIT control-plane synthesis without `rustc`,
in-Wasm multi-component graph composition, and closed-loop live external CEGIS
evolution**:

> **Synthesize, verify, compose, and progressively assimilate rich Canonical ABI
> and stateful control-plane WebAssembly Components wholly inside `#![no_std]`
> Wasm—driven by single-dispatch replayable live external inference over an
> unchanging 8-interface native mechanism substrate.**

Per Principle 5 (*Machine-Checked Epistemic Honesty*), `closure-evaluator`
evaluates Horizon C independently via:
- `wasm-biotic.horizon-c-live-synthesis-dossier.v1` ->
  `wasm-biotic.horizon-c-live-synthesis-decision.v1`

while preserving all prior R1–R4 (`component-complete-dossier.v1`), R5
(`external-north-star-dossier.v1`), and R6–R10
(`architectural-north-star-dossier.v1`) contracts and machine decisions
unchanged (`external_qualification_claimed: false`).

---

## 2. Frozen Native Substrate & ABI Stability (`wasm-biotic:factory@0.1.0`)

Across all of R11 through R15:

1. **Zero Native TCB Drift:** `kernel/` (`wasm-biotic-kernel`) and
   `kernel/native-tcb.json`
   (`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`)
   remain **100% frozen and unmodified (`0` diff lines)**.
2. **Canonical WIT Package Preservation:** `wit/wasm-biotic/*.wit` remains
   byte-identical at `wasm-biotic:factory@0.1.0`
   (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).
3. **Principal Topology:**
   - `compiler-tool` (`components/compiler-tool/`) compiles to existing
     `world admitted-tool-component` (`import blob-store; export
     component-task;`) as optional graph node kind `"admitted-tool"`, receiving
     only a per-consumer `blob-store` alias (`0` network, key, or activation
     authority).
   - `exchange-service` remains the **sole** principal granted a content-derived
     `http-transport` alias under `SubstrateProfileV3`.
   - `simplex-sentinel` (`sha256:90c98f04cd6c080629b5924eeb1e03b2d2bec8ecd1a6a32b542b55985c544eee`)
     remains epoch-pinned across all generational transitions $G_0 \to G_1 \to
     G_2 \to G_3$.

---

## 3. Milestone Requirements

### 3.1 R11 — Canonical ABI Linear-Memory, `cabi_realloc`, and Structured WIT Codegen (`GenomeIrV2`)

1. **Total Region-Bounded Structured IR (`wasm-biotic.genome-ir.v2`):**
   Extends in-Wasm genotypes from scalar `i32` registers to statically bounded
   linear-memory slices, UTF-8 strings, `list<u8>`, structured JSON fields,
   bounded byte folds (`FoldBytesBounded` with hard compile-time step bounds),
   and `wasm-biotic:factory@0.1.0` Canonical ABI records/results (`digest`,
   `blob-ref`, `document`, `failure`, `result<blob-ref, failure>`).
2. **From-Scratch `#![no_std]` Linear-Memory Component Emission:**
   `compiler-tool` and `service-policy-core` deterministically emit standalone
   WebAssembly Component Model `.wasm` binaries (`\0asm\x0d\0\x01\0`) from
   scratch in `#![no_std]` Wasm—synthesizing linear `memory`, aligned arena
   `cabi_realloc`, `cabi_post_*` arena-reset hooks, lowered `blob-store` calls
   (for `world admitted-tool-component`) or zero-capability pure task exports
   (`PureZeroImportTaskComponent`), and full Component Model `ComponentType`,
   `CanonLift`, `CanonLower`, shim, and `ComponentExport` sections without
   invoking host `rustc`, `cargo`, or `wasm-tools`.
3. **Live Kernel Execution & Trap-Free Safety:** Emitted `.wasm` components pass
   `wasm-tools validate --features component-model`, admit cleanly into
   `wasm-biotic-kernel`, execute natively via `component-runner.start` under
   Wasmtime fuel and memory metering, and fail closed without trapping on
   malformed UTF-8, out-of-bounds slice ranges, and arena-ceiling requests.

### 3.2 R12 — Stateful WIT Policy & Control-Plane Synthesis (`supervisor-reducer` & `state-migration` Without `rustc`)

1. **Declarative Total State-Machine IR (`wasm-biotic.state-machine-ir.v1`):**
   Models stage transition graphs, stage-to-service capability routing bitmasks,
   sequence monotonicity invariants, input-admission predicates, and state
   schema migration bindings as statically verifiable, acyclic/total IRs.
2. **Zero-`rustc` Multi-CoreModule Wasm-in-Wasm Synthesis & Linking:**
   Inside `#![no_std]` Wasm, `compiler-tool` verifies state-machine totality and
   least-authority bounds, compiles `StateMachineIrV1` into synthesized Core
   Wasm32 bytecode (`$synthesized_policy`), and links it with an embedded
   arena-optimized `#![no_std]` Canonical ABI micro-runtime into standalone
   `world supervisor-reducer-component` (`Imports = ∅`, exporting
   `wasm-biotic:factory/supervisor-reducer@0.1.0`) and
   `world state-migration-component` (`export state-migration; export
   component-task;`) `.wasm` binaries—with **zero** host `rustc` or `wasm-tools`
   invocations.
3. **Differential Equivalence, Shadow Replay & Physical Pareto Gain:**
   The in-Wasm-synthesized `supervisor-reducer.wasm` and `state-migration.wasm`
   pass exhaustive transition-pair equivalence verification in
   `validation-service`, match `100%` of `factory-evolution.shadow` historical
   job journals, and achieve strictly smaller `.wasm` binary byte size and lower
   Wasmtime reduction fuel than the `249,085`-byte `R10` `rustc`-compiled
   reducer baseline.

### 3.3 R13 — Dedicated `compiler-tool` Principal & In-Wasm Component Graph Composition

1. **First-Class `compiler-tool` Wasm Principal:** `components/compiler-tool`
   executes as a digest-admitted `#![no_std]` Wasm component (`world
   admitted-tool-component`) invoked via `component-runner`, decoupling compiler
   evolution from host tooling and enabling self-compiled optimization pass
   upgrades (`compiler_v0 -> compiler_v1`).
2. **In-Wasm Top-Level Import Alias Rewriting & Multi-Component Composition:**
   `compiler-tool` and `packaging-service` implement `#![no_std]` Component
   Model top-level `ComponentImportSection` rewriting (`wasm-biotic.per-consumer-host-import.v1`)
   and multi-node static Component Model composition (`factory-root.wasm` plus
   the 6 composed worker authorities), producing `derivation-descriptor.v2`,
   `factory-graph.v1`, and canonical `ReleaseCertificationStatement` bundles
   inside `blob-store` without invoking host `wasm-tools compose`, ready for
   detached `TrustedCertifier` signature and `wasm-biotic-kernel admit`.
3. **Dual-Validator & Principal-Isolation Parity:** In-Wasm-composed
   `factory-root.wasm` and worker binaries pass `wasm-tools validate --features
   component-model`, `wasm-biotic-kernel` strict admission, and
   `tools/independent-substrate` principal-isolation checks (`39` unique host
   aliases across the 25-node cohort, `0` unaliased host imports, `0` privilege
   widenings).

### 3.4 R14 — Closed-Loop Live-LLM CEGIS & 5-Stage Verification Sieve

1. **Component-Owned Multi-Turn Genotype Synthesis (`exchange-service`):**
   Over the existing `exchange-service.create-envelope` ABI and signed
   `https://openrouter.ai:443/api/v1/chat/completions` transport grant,
   `exchange-service` frames structured `GenomeIrV2` / `StateMachineIrV1`
   synthesis and counterexample-repair (`CEGIS`) requests
   (`wasm-biotic.provider-synthesis-turn.v2`), pre-journals every turn in
   `transaction-store` (`ProviderTransportOutbox`), signs canonical proposal
   envelopes via `key-service`, and guarantees **zero network dispatches** on
   restart or campaign replay and **zero credential bytes** in state or logs.
2. **5-Stage `#![no_std]` Verification Sieve & Holdout Redaction Wall:**
   Every live provider proposal must clear:
   - *S1 (`compiler-tool`)*: strict schema, totality, arena-bounds, and WIT type
     verification;
   - *S2 (`validation-service`)*: public specification vectors, metamorphic
     property checks, and bounded differential equivalence;
   - *S3 (`validation-service` Holdout Wall)*: capability-isolated holdout suite
     (`wasm-biotic.holdout-suite.v2`) returning only a coarse boolean code
     (`holdout-suite-regression`) on failure so `0` holdout vector bytes ever
     enter CEGIS feedback prompts;
   - *S4 (`component-runner`)*: real Wasmtime instruction fuel, memory-page, and
     binary-size Pareto dominance; and
   - *S5 (`factory-evolution`)*: full historical journal shadow replay.

### 3.5 R15 — Multi-Epoch Live Evolution, Progressive Assimilation & $G_0 \to G_1 \to G_2 \to G_3$ Closure

1. **Multi-Epoch Closed Loop (`Epoch 0`..`Epoch 3`):** Across $\ge 4$ epochs,
   live `exchange-service` proposals, `library-compressor` rich macromolecule
   extraction (`wasm-biotic.library-snapshot.v2` with `LILO` signatures fed back
   into subsequent prompts), and Canonical ABI pure-cell fusion measurably
   reduce IR node counts and Wasmtime execution fuel on held-out Canonical ABI
   *Species*.
2. **Progressive Zero-Import Assimilation:** Verified `GenomeIrV2` policies
   synthesized during live epochs are compiled into zero-import `#![no_std]`
   `.wasm` task components (`Imports = ∅`, `http_transport_dropped: true`),
   monotonically reducing external `http-transport` invocations across epochs
   from live oracle exploration to zero-network local execution.
3. **Four-Generation Live Self-Hosting Handoff ($G_0 \to G_1 \to G_2 \to G_3$):**
   - $G_0 \to G_1$: admit and Sentinel-activate a live-CEGIS-proposed Canonical
     ABI `GenomeIrV2` tool/policy component (`R11` + `R14`);
   - $G_1 \to G_2$: admit and Sentinel-activate an in-Wasm-synthesized
     `supervisor-reducer.wasm` + `state-migration.wasm` (`R12`, `0` `rustc`
     calls) linked inside `#![no_std]` Wasm (`R13`);
   - $G_2 \to G_{\text{fault}} \to G_2 \to G_3$: prove epoch-pinned
     `simplex-sentinel` post-boot LKG rollback when a non-trapping faulty live
     candidate is staged, then activate and verify generation $G_3$ carrying
     promoted `LibrarySnapshotV2` macromolecules and assimilated zero-import
     components.
4. **In-Wasm Horizon C Closure Evaluation & 16-Case Negative Matrix:**
   Inside booted $G_3$, `#![no_std]` `closure-evaluator.wasm` resolves all five
   `R11`–`R15` evidence blobs from `blob-store`, verifies TCB/WIT invariance,
   Canonical ABI synthesis, zero-`rustc` reducer/migration synthesis, in-Wasm
   graph composition parity, zero-leak single-dispatch live CEGIS replay,
   progressive `http-transport` shedding, and $G_0 \to G_1 \to G_2 \to G_3$
   lineage continuity before emitting `status: "closed"`
   (`external_qualification_claimed: false`), backed by `16/16` fail-closed
   negative controls.
