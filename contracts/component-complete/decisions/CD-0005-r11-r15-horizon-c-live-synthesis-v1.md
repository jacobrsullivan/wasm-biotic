# CD-0005: R11–R15 Horizon C Wider In-Wasm Synthesis & Closed-Loop Live Evolution Schemas v1

Status: accepted for the R11–R15 Horizon C pipeline  
Decision ID: `CD-0005-r11-r15-horizon-c-live-synthesis-v1`

## Decision

R11 through R15 extend Wasm-Biotic with Canonical ABI linear-memory `.wasm`
synthesis, zero-`rustc` stateful WIT reducer/migration synthesis, in-Wasm
multi-component graph composition, and closed-loop live OpenRouter CEGIS
evolution ($G_0 \to G_1 \to G_2 \to G_3$) **without modifying** `kernel/`
(`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`) or
`wit/wasm-biotic/*.wit`
(`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).

### 1. ABI Mapping onto `wasm-biotic:factory@0.1.0`

1. **`compiler-tool` (`R11`–`R13`):**
   - Admitted as optional `node_kind` `"admitted-tool"` targeting
     `wasm-biotic:factory/admitted-tool-component@0.1.0` (`import blob-store;
     export component-task;`), wired from `factory-evolution` and `worker-router`
     with a single per-consumer `blob-store` alias (`0` network, key, or
     activation grants).
   - Dispatches three canonical `component-task` request schemas:
     - `wasm-biotic.compile-genome-ir.v2` -> `wasm-biotic.compile-genome-ir-result.v2`
     - `wasm-biotic.compile-state-machine-ir.v1` -> `wasm-biotic.compile-state-machine-result.v1`
     - `wasm-biotic.compose-graph-in-wasm.v1` -> `wasm-biotic.compose-graph-in-wasm-result.v1`

2. **Live Multi-Turn CEGIS Over `exchange-service` (`R14`):**
   - Reuses `exchange-service.create-envelope(transfer-request: blob-ref)` and
     the existing `SubstrateProfileV3` single-consumer `http-transport` grant to
     `https://openrouter.ai:443/api/v1/chat/completions`.
   - Adds `wasm-biotic.provider-synthesis-request.v2` ->
     `wasm-biotic.provider-synthesis-envelope.v2` alongside existing R3
     `transfer-request.v1` and R5 `provider-exchange-request.v1`, preserving
     100% backward compatibility with R3, R4, and R5 test suites.
   - Pre-commits every turn in `transaction-store` under namespace `exchange-v1`
     so replay executes zero network calls and leaks zero credential or holdout
     vector bytes.

3. **Rich Macromolecule Compression & Progressive Assimilation (`R15`):**
   - `library-compressor` retains `epoch-compression-request.v1` (R8) and
     additionally processes `wasm-biotic.epoch-compression-request.v2` over
     `GenomeIrV2` lineage archives, emitting `wasm-biotic.library-snapshot.v2`
     with `LILO` typed signatures injected directly into live `R14` prompts.
   - Verified `GenomeIrV2` task policies compile to zero-capability
     `PureZeroImportTaskComponent` binaries (`Imports = ∅`), allowing the
     factory to assimilate live oracle behaviors and shed `http-transport`
     invocations over successive epochs.

4. **Horizon C Closure Evaluation (`closure-evaluator`, `R15`):**
   - `closure-evaluator.evaluate` retains all R1–R4, R5, and R6–R10 dossier
     schemas unchanged and adds `wasm-biotic.horizon-c-live-synthesis-dossier.v1`
     -> `wasm-biotic.horizon-c-live-synthesis-decision.v1`, resolving five
     content-addressed evidence blobs from `blob-store` inside `#![no_std]`
     Wasm:
     1. `wasm-biotic.r11-canonical-abi-synthesis-evidence.v1`
     2. `wasm-biotic.r12-stateful-wit-synthesis-evidence.v1`
     3. `wasm-biotic.r13-in-wasm-graph-composer-evidence.v1`
     4. `wasm-biotic.r14-live-cegis-loop-evidence.v1`
     5. `wasm-biotic.r15-horizon-c-closure-evidence.v1`
   - Always sets `external_qualification_claimed: false` on Horizon C decisions
     to preserve strict separation from Horizon B external human counter-signing
     (`R5-C4` / `R5-C5`).
