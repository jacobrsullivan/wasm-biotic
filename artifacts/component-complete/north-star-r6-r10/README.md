# Retained `R6`–`R10` Architectural Self-Hosting North-Star Qualification Artifacts

This directory retains the machine-verifiable, canonical-JSON, non-secret qualification evidence for Horizon A (**Architectural Self-Hosting North Star**: `R6` through `R10`, *"Wasm-Biotic creating Wasm-Biotic"*), specified normatively in [`../../../contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md`](../../../contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md) and [`../../../contracts/component-complete/decisions/CD-0004-r6-r10-self-hosting-north-star-v1.md`](../../../contracts/component-complete/decisions/CD-0004-r6-r10-self-hosting-north-star-v1.md).

All five milestones execute inside digest-admitted `#![no_std]` WebAssembly Component Model binaries on the **unmodified, frozen 8-interface native TCB** (`kernel/native-tcb.json` `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`) and the **unmodified, frozen WIT package** (`wasm-biotic:factory@0.1.0` `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).

In strict compliance with Principle 5 ([`../../../reference-docs/Wasm-Biotic-Core-Principles.md`](../../../reference-docs/Wasm-Biotic-Core-Principles.md)), Horizon A architectural self-hosting closure is tracked on its own schema (`wasm-biotic.architectural-north-star-decision.v1`) with `external_qualification_claimed: false`, keeping Horizon B (`R5` External Operational North Star, pending external human `R5-C4`/`R5-C5` counter-signatures) strictly `not_yet`.

## Retained Artifacts & Content-Addressed Digests

| File | Schema | SHA-256 Digest | Summary |
| :--- | :--- | :--- | :--- |
| [`r6-simplex-sentinel.json`](./r6-simplex-sentinel.json) | `wasm-biotic.r6-simplex-sentinel-evidence.v1` | `sha256:cba303a29be70e74484665041a19aafcd2bc28914d27eae654e864d40dc9b683` | Epoch-pinned `simplex-sentinel` (`sha256:90c98f04...`, `principal_seed` `sha256:dbdc0791...`): Wasm + kernel tamper rejections, root-hijack denial (`not-granted`), post-boot probe rollback of non-trapping `G_regressed` (`sha256:bb0ffe2a...`) to LKG `G0` (`sha256:d1c31921...`), and disk restart recovery. |
| [`r7-in-wasm-synthesis.json`](./r7-in-wasm-synthesis.json) | `wasm-biotic.r7-in-wasm-synthesis-evidence.v1` | `sha256:21be2fee6cb1c231f6459422ba2eea4554a43945ddf1e0551a56f2caed1988c2` | 6-worker, 12-operation in-Wasm Typed-DAG → `.wasm` Component synthesis across 4 WIT *Species* (`saturating-affine-controller`, `piecewise-risk-scorer`, `bitmix-avalanche-mixer`, `deadband-quota-governor`), `wasm-tools validate`, proposer/holdout capability isolation, overfit lookup rejection, and Wasmtime `GraphRuntime` fuel Pareto dominance over beam and random baselines. |
| [`r8-macromolecule-epochs.json`](./r8-macromolecule-epochs.json) | `wasm-biotic.r8-macromolecule-epoch-evidence.v1` | `sha256:ecd5e358f65dbfb5764630bbf4f677c8a53805b6d561796d541fdb2ef49b1c95` | 4-epoch (`E0`..`E3`) in-Wasm `library-compressor` (`sha256:515ced6c...`) promoting 3 *Molecules* and 2 *Macromolecules* across 3 `POET` niches (`balanced-pareto`, `min-fuel`, `min-wasm-bytes`), cutting held-out average DAG nodes `11.00 -> 6.00` (`-45.5%`), `.wasm` bytes `567 -> 555`, and Wasmtime fuel `756 -> 720` with zero regressions. |
| [`r9-boundary-and-assimilation.json`](./r9-boundary-and-assimilation.json) | `wasm-biotic.r9-boundary-assimilation-evidence.v1` | `sha256:3fa6e4fe7e5f6bb6dbcbe797f41d1ac21e56c935691bff5d16606fcacb3654c2` | 3-cell unfused vs. 1-cell fused pure pipeline in `GraphRuntime` (`edge_calls` `16 -> 0`, Canonical ABI copy bytes `48 -> 24`, Wasmtime fuel `536 -> 376` `-29.9%`) while isolating 2 capability organelles, plus `OGIS` distillation of retained R5 traces (`e7a5f7ae...`, `tlsn` `d320b4db...`) into zero-import `.wasm` `sha256:392fb53b...` (`Imports: 5 -> 0`, `9/9` replay, `8/8` holdouts). |
| [`r10-self-hosting-generations.json`](./r10-self-hosting-generations.json) | `wasm-biotic.r10-self-hosting-closure-evidence.v1` | `sha256:5821df94414183abd1fd7343135efaae5fbc65e90bd97c86dd3dccc01a8a69a9` | Tier 1 pure scorer fuel `256 -> 208` (`-18.8%`), Tier 2 zero-alloc `supervisor-reducer` size `265,512 -> 249,085` B (`-16,427` B) and Wasmtime fuel `10,899,278 -> 10,597,275` (`-302,003` ops) with `4/4` shadow runs, and Tier 3 live $G_0 \to G_1 \to G_2$ self-hosting synthesis, `state-migration`, Sentinel post-boot verification, post-activation 6-worker job, and disk-restart recovery. |
| [`architectural-north-star-dossier.json`](./architectural-north-star-dossier.json) | `wasm-biotic.architectural-north-star-dossier.v1` | `sha256:3cbec8c557445da6dfa5c4ffe49dd39d78e948c84fb654a6975ebdb9587366fd` | Content-addressed dossier binding $G_0$ (`d1c31921...`), $G_1$ (`ea205b56...`), $G_2$ (`6c98c4ba...`), frozen Native TCB, frozen WIT package, and all five `R6`–`R10` evidence blobs. |
| [`architectural-north-star-decision.json`](./architectural-north-star-decision.json) | `wasm-biotic.architectural-north-star-decision.v1` | `sha256:e463546e2166400eff823518fd41f8039d89f7c21eeb0bc3da8c4b85dcbdaa3a` | Emitted inside `#![no_std]` `closure-evaluator.wasm` running on booted Generation $G_2$: `status: "closed"`, `scope: "architectural-self-hosting-north-star-r6-r10"`, `blockers: []`, `external_qualification_claimed: false`. |
| [`negative-controls.json`](./negative-controls.json) | `wasm-biotic.r6-r10-negative-controls.v1` | `sha256:a09cf21586329c5c1e6f017ec3c6d4ba27199ea0f0973c0d9fc63466610a744e` | 12/12 adversarial tamper controls (`nc01`–`nc12`) rejected fail-closed inside `closure-evaluator.wasm` and `wasm-biotic-kernel` on Generation $G_2$. |

## Reproduction & Verification

Verify the retained artifacts and invariants offline via Python `unittest` (included automatically in `./scripts/verify.sh python`):

```bash
python3 -m unittest tools/test_r6_r10_north_star.py -v
```

Re-execute the complete live `R6`–`R10` generational qualification driver from scratch on `wasm-biotic-kernel`:

```bash
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  north-star-qualify --out-dir artifacts/component-complete/north-star-r6-r10
```
