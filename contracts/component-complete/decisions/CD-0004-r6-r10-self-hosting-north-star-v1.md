# CD-0004: R6–R10 Architectural Self-Hosting North-Star Schemas & ABI Mapping v1

Status: accepted for the R6–R10 architectural North-Star pipeline  
Decision ID: `CD-0004-r6-r10-self-hosting-north-star-v1`

## Decision

R6 through R10 realize epoch-pinned Simplex Sentinel rollback assurance,
in-Wasm Typed-DAG -> WebAssembly Component synthesis, epoch-bounded
macromolecule library learning, Canonical ABI boundary-tax partition/fusion,
`OGIS` mitochondria assimilation, and multi-generation self-hosting factory
closure ($G_0 \to G_1 \to G_2$) **without modifying** `kernel/`
(`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`) or
`wit/wasm-biotic/*.wit`
(`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).

### 1. ABI Mapping onto `wasm-biotic:factory@0.1.0`

1. **`simplex-sentinel` (`R6`):**
   - Optional `node_kind` `"simplex-sentinel"` in
     [`factory-graph.schema.json`](../factory-graph.schema.json) (`is_required ==
     false`, preserving 100% backward compatibility with 22-node R1–R5 cohorts).
   - Targets existing `wasm-biotic:factory/factory-evolution-component@0.1.0`
     world (`import blob-store; import component-runner; import activation;
     export factory-evolution; export component-task;`), ensuring zero
     `http-transport` or `key-service` authority and preserving
     `SubstrateProfileV3`'s single-consumer `exchange-service` HTTP invariant.
   - Invoked dynamically via `component-runner` on its `component-task` export
     (wired from `factory-evolution` and reachable through `/v1/sentinel/run` in
     `factory-control` or direct Sentinel task dispatch) with canonical request
     schema `wasm-biotic.simplex-sentinel-request.v1` (`stage-and-commit` and
     `observe-and-enforce`) returning `wasm-biotic.simplex-sentinel-verdict.v1`.
   - Owns the `activation` handle (`caller_principal_seed =
     S_{\text{simplex-sentinel}}`) across autonomous generation upgrades
     $G_t \to G_{t+1}$, leveraging `wasm-biotic-kernel`'s existing
     `verified_graph_principal_handle_key` mechanism invariant so any successor
     manifest that alters `simplex-sentinel.wasm` is rejected fail-closed at
     commit time.

2. **`library-compressor` (`R8`) & Assimilated Native Components (`R9`):**
   - Admitted as optional `node_kind` `"admitted-tool"` targeting
     `wasm-biotic:factory/admitted-tool-component@0.1.0` (`import blob-store;
     export component-task;`).
   - `library-compressor` consumes `wasm-biotic.epoch-compression-request.v1`
     and emits `wasm-biotic.epoch-compression-result.v1` containing a verified,
     quota-bounded `wasm-biotic.library-snapshot.v1`.

3. **In-Wasm Typed-DAG -> `.wasm` Component Model Synthesis (`R7`–`R9`):**
   - `build-service`, `packaging-service`, `validation-service` and
     `review-service` retain `wasm-biotic.r1-change-request.v1` and R5
     `openrouter-exchange-v1` byte-for-byte unchanged, and additionally process
     `wasm-biotic.evolution-synthesis-request.v1` ->
     `wasm-biotic.evolution-work-state.v1` across the complete six-worker,
     twelve-operation factory workflow.
   - `components/service-policy-core` embeds a deterministic `#![no_std]`,
     `#![forbid(unsafe_code)]` Core-Wasm + WebAssembly Component Model binary
     encoder emitting valid `\0asm\x0d\0\x01\0` Component binaries (`CoreModule`
     `\0asm\x01\0\0\0`, `CoreInstance`, `ComponentType`, `CoreAlias`,
     `CanonLift`, `ComponentExport`) targeting `s32-pair-to-s32@1` single-cell
     and multi-cell `wasm-biotic.kernel-graph.v1` assemblies.
   - `validation-service` enforces holdout capability isolation: proposer
     requests carry only a content digest binding to sealed holdout suites
     (`wasm-biotic.holdout-suite.v1`) resolved exclusively inside the validation
     stage, never readable by `planner-worker` or `builder-worker`.

4. **Architectural North-Star Closure Evaluation (`closure-evaluator`, `R10`):**
   - `closure-evaluator.evaluate` retains
     `wasm-biotic.component-complete-dossier.v1` (R1–R4) and
     `wasm-biotic.external-north-star-dossier.v1` (R5) unchanged, and
     additionally evaluates `wasm-biotic.architectural-north-star-dossier.v1` ->
     `wasm-biotic.architectural-north-star-decision.v1`.
   - Resolves and verifies five content-addressed evidence blobs directly from
     `blob-store` inside `#![no_std]` Wasm:
     1. `wasm-biotic.r6-simplex-sentinel-evidence.v1`
     2. `wasm-biotic.r7-in-wasm-synthesis-evidence.v1`
     3. `wasm-biotic.r8-macromolecule-epoch-evidence.v1`
     4. `wasm-biotic.r9-boundary-assimilation-evidence.v1`
     5. `wasm-biotic.r10-self-hosting-closure-evidence.v1`
   - Always sets `external_qualification_claimed: false` on architectural
     decisions so Horizon A technical closure never conflates with Horizon B
     external human ceremony counter-signatures (`R5-C4` / `R5-C5`).
