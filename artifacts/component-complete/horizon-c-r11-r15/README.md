# Retained `R11`–`R15` Horizon C (Wider In-Wasm Synthesis & Closed-Loop Live Evolution) Qualification Artifacts

This directory retains the machine-verifiable, canonical-JSON, non-secret qualification evidence for **Horizon C** (**Wider In-Wasm Synthesis & Closed-Loop Live Evolution**: `R11` through `R15`), specified normatively in [`../../../contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md`](../../../contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md) and [`../../../contracts/component-complete/decisions/CD-0005-r11-r15-horizon-c-live-synthesis-v1.md`](../../../contracts/component-complete/decisions/CD-0005-r11-r15-horizon-c-live-synthesis-v1.md).

All five milestones execute inside digest-admitted `#![no_std]` WebAssembly Component Model binaries across a 25-node, 39-alias factory graph on the **unmodified, frozen 8-interface native TCB** (`kernel/native-tcb.json` `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`) and the **unmodified, frozen WIT package** (`wasm-biotic:factory@0.1.0` `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).

In strict compliance with Principle 5 ([`../../../reference-docs/Wasm-Biotic-Core-Principles.md`](../../../reference-docs/Wasm-Biotic-Core-Principles.md)), Horizon C closure is tracked on its own schema (`wasm-biotic.horizon-c-live-synthesis-decision.v1`) with `external_qualification_claimed: false`, keeping Horizon B (`R5` External Operational North Star, pending external human `R5-C4`/`R5-C5` counter-signatures) strictly `not_yet`.

## Retained Artifacts & Content-Addressed Digests

| File | Schema | SHA-256 Digest | Summary |
| :--- | :--- | :--- | :--- |
| [`r11-canonical-abi-synthesis.json`](./r11-canonical-abi-synthesis.json) | `wasm-biotic.r11-canonical-abi-synthesis-evidence.v1` | `sha256:1ec7c2933d5ffbb22ac7d0393aecf49723d8a200c3917e67df847339159a1e37` | Zero-`rustc` `#![no_std]` Canonical ABI linear-memory, `cabi_realloc`, and `cabi_post_*` arena-reset `.wasm` Component synthesis inside `compiler-tool.wasm` (`sha256:b0e51a92...`) across 3 WIT *Species*: `r11-utf8-json-schema-validator` (`4,766` B, `1` import), `r11-telemetry-triage-classifier` (`4,458` B, `1` import), and zero-capability `r11-pure-zero-import-router` (`3,824` B, `0` imports), verified by `wasm-tools validate` and Wasmtime execution. |
| [`r12-stateful-wit-synthesis.json`](./r12-stateful-wit-synthesis.json) | `wasm-biotic.r12-stateful-wit-synthesis-evidence.v1` | `sha256:a477f606fa0fb9a7270a442d56a624e7dc90813a058f7d63602a16d5eb622877` | Zero-`rustc`, zero-`wasm-tools` `#![no_std]` `StateMachineIrV1` verification and Wasm32 `Code`-section specialization inside `compiler-tool.wasm`, synthesizing standalone `supervisor-reducer.wasm` (`sha256:6e7a5225...`, `0` imports, `248,116` B vs. `R10` `249,080` B `-964` B, 7-turn Wasmtime fuel `10,433,105` vs. `10,597,281` `-164,176` ops, `4/4` shadow replay runs) and `state-migration.wasm` (`sha256:d447cce9...`, `102,289` B). |
| [`r13-in-wasm-graph-composer.json`](./r13-in-wasm-graph-composer.json) | `wasm-biotic.r13-in-wasm-graph-composer-evidence.v1` | `sha256:057f76ee3afc178b3c8ba900e3e7bbf1a1b9dcb611e0a8fbffee7ecc6889a6f9` | `compiler_v0 -> compiler_v1` peephole optimization (IR nodes `14 -> 8`, Wasmtime fuel `636 -> 596`) plus `#![no_std]` 25-node / 39-alias multi-component graph composition (`0` host `wasm-tools compose` calls, `0` unaliased host imports remaining) emitting `factory-root.wasm` (`7,387,262` B, `sha256:e182bf11...`) and all 6 worker authorities inside `compiler-tool.wasm`. |
| [`r14-live-cegis-loop.json`](./r14-live-cegis-loop.json) | `wasm-biotic.r14-live-cegis-loop-evidence.v1` | `sha256:dbbb9687d981c8a67b2490f0a39799cb83945151541fb4e8bad58c0745d2cec5` | Multi-turn live OpenRouter TLS 1.3 HTTPS CEGIS (`openai/gpt-4o-mini`, signed HTTP constraint `sha256:638bd9e4...`) inside `#![no_std]` `exchange-service.wasm` (`2` live turns, `Turn 0` counterexample -> `Turn 1` repair `r14-live-cegis-e0-turn-1`, signed envelope `sha256:13d8940b...`, zero-import `.wasm` `sha256:c11c5bd3...`), 5-stage sieve (`S1`..`S5`) with `S3` holdout redaction (`"holdout-suite-regression"`), `0` network calls on credential-free disk restart replay, and `0` secret/holdout bytes leaked. |
| [`r15-horizon-c-closure.json`](./r15-horizon-c-closure.json) | `wasm-biotic.r15-horizon-c-closure-evidence.v1` | `sha256:c707bfc95fcd2ed9643676c48805161d0baf322f23ed6a57b5e36c013a050730` | 4-epoch (`E0`..`E3`) closed-loop evolution promoting 2 V2 *Molecules* + 2 V2 *Macromolecules* inside `library-compressor` (`sha256:856ce1d2...`), feeding `LILO` summaries into live `E1` OpenRouter synthesis, cutting held-out IR nodes `31 -> 22` (`-29.0%`) and Wasmtime fuel `6,641 -> 6,632` while dropping `http-transport` invocations `2 -> 1 -> 0 -> 0`, and completing live $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ self-hosting closure under epoch-pinned `simplex-sentinel` (`sha256:90c98f04...`). |
| [`horizon-c-live-synthesis-dossier.json`](./horizon-c-live-synthesis-dossier.json) | `wasm-biotic.horizon-c-live-synthesis-dossier.v1` | `sha256:810533241eb56bb0374c5aa3806a4834f911a16904c1c2dff1d5361db8abf22b` | Content-addressed dossier binding $G_0$ (`38e9c6e4...`), $G_1$ (`281ce9b6...`), $G_2$ (`ecc09b17...`), $G_{\text{fault}}$ (`e27552c0...`), $G_3$ (`3dedd91c...`), pinned `simplex-sentinel`, `compiler-tool`, frozen Native TCB, frozen WIT package, and all five `R11`–`R15` evidence blobs. |
| [`horizon-c-live-synthesis-decision.json`](./horizon-c-live-synthesis-decision.json) | `wasm-biotic.horizon-c-live-synthesis-decision.v1` | `sha256:2c3d8ddb1717a1b15184f1ff4829fadb92707d647b036bf0d79db84220a81fce` | Emitted inside `#![no_std]` `closure-evaluator.wasm` running on booted Generation $G_3$: `status: "closed"`, `scope: "horizon-c-live-synthesis-closure-r11-r15"`, `blockers: []`, `external_qualification_claimed: false`. |
| [`negative-controls.json`](./negative-controls.json) | `wasm-biotic.r11-r15-negative-controls.v1` | `sha256:2e6f9bd8f0e46ea50c1a9f7236a7c79ea59a76c600d19ce3e590aedcd6f2f7bf` | 16/16 fail-closed tamper controls (`nc01`–`nc16`) rejected inside `#![no_std]` `closure-evaluator.wasm` on booted Generation $G_3$. |

## Reproduction & Verification

Verify the retained artifacts and invariants offline via Python `unittest` (included automatically in `./scripts/verify.sh python`):

```bash
python3 -m unittest tools/test_r11_r15_horizon_c.py -v
```

Re-execute the complete live `R11`–`R15` qualification driver (requires an OpenRouter credential file and OpenSSL 3 for live TLS 1.3 leaf SPKI pin extraction):

```bash
WASM_BIOTIC_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl \
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  horizon-c-qualify \
  --out-dir artifacts/component-complete/horizon-c-r11-r15 \
  --openrouter-secret-file /path/to/openrouter_api_key.txt \
  --openssl /opt/homebrew/opt/openssl@3/bin/openssl
```
