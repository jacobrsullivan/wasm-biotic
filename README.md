# Wasm-Biotic

**Governed software and AI-agent infrastructure where every supervisor, worker, compiler, and capability service runs as an isolated, content-addressed WebAssembly Component—never under ambient host authority.**

[**Live Interactive Observatory →**](https://jacobrsullivan.github.io/wasm-biotic/?s=gh) · [**5-Minute Quickstart**](#5-minute-quickstart-clone--verify) · [**What Is Wasm-Biotic?**](#what-is-wasm-biotic-for-first-time-readers) · [**Milestone Map (`R1`–`R24`)**](#milestone-progression-at-a-glance) · [**Native Boundary**](#the-native-boundary) · [**Claim Boundary**](#claim-boundary) · [**Roadmap**](notes/ROADMAP.md)

Wasm-Biotic is a bounded, local-first factory whose production workload is a
versioned, content-addressed graph of WebAssembly Component Model components.

> A Wasm-Biotic factory is a versioned, content-addressed graph of Wasm
> components. Its native substrate may instantiate, meter, persist,
> communicate and enforce declared capabilities, but may not implement factory
> roles, services, workflows or policy.

Rust is welcome inside the factory when it is compiled to a component and
admitted by digest. Native Rust is limited to substrate mechanism. The native
`aiaf-v1` control plane and capability services at the repository root are
transitional reference implementations, not the final architecture.

<!-- wasm-biotic.active-truth.v1:begin -->
{"schema":"wasm-biotic.active-truth.v1","operational_decision":"closed","historical_phase04_scope":"historical_record_completeness_only","historical_lineage_decision":"closed","federation_posture":"bounded_local_first_no_public_federation","roadmap_status_authority":"notes/ROADMAP.md","claim_catalog_version":"1.0.0","claim_catalog_digest":"sha256:0e97558e40d96a173fcc06fcbae0a009d2d18ede62ddee4076ce3923aaa3058e"}
<!-- wasm-biotic.active-truth.v1:end -->

---

## What is Wasm-Biotic? (For first-time readers)

Most software automation—and nearly every contemporary AI coding agent—modifies systems by editing mutable source trees in place with ambient access to the host shell, filesystem, environment, and network. When something goes wrong, blast radius is unbounded, provenance is opaque, and rollback is guesswork.

**Wasm-Biotic inverts that architecture:**

1. **Everything with meaning is a WebAssembly Component (`components/`):** Supervision, event reduction, task routing, six specialist workers (`planner`, `builder`, `validator`, `reviewer`, `packager`, `continuity`), seven capability services, state migration, `#![no_std]` Wasm compilation/composition (`compiler-tool`), health rollback (`simplex-sentinel`), and cryptographic closure evaluation (`closure-evaluator`) all execute inside sandboxed Wasm components (`wasm32-wasip2`).
2. **Tiny, policy-neutral 8-interface Rust kernel (`kernel/`):** The standalone native host implements **only eight generic mechanisms** (`blob-store`, `transaction-store`, `clock`, `component-runner`, `http-transport`, `key-service`, `activation`, `audit-log`). There is no shell, no process spawner, no ambient filesystem, and no native policy fallback.
3. **Per-consumer least authority:** Each component's WIT imports are rewritten at composition time into unique, content-derived host aliases (`34` aliases across the `22`-node `R4` baseline; `39` aliases across the `25`-node self-hosting graph). A pure component with zero host aliases physically cannot touch storage, clocks, keys, or the network.
4. **Evidence before adoption & warrant-governed self-hosting:** Candidate components and successor factory generations are synthesized, checked against capability-walled holdouts, compared in non-mutating shadow execution, signed under capability-attenuated warrants (`DelegatedCertifierWarrantV1`), and promoted atomically—with automatic one-step rollback (`simplex-sentinel`) if post-activation invariants fail.
5. **Strict claim discipline:** Every document and artifact separates *what is machine-verified today* from *what is explicitly not claimed* (see [Claim boundary](#claim-boundary)).

```text
+-----------------------------------------------------------------------------+
|                Wasm-Biotic Component Graph (22 R4 / 25 R20 Nodes)           |
|                                                                             |
|  Control & Safety:  factory-control · supervisor-reducer · simplex-sentinel |
|  Routing & Tools:   worker-router · capability-router · compiler-tool       |
|                     library-compressor · admitted-tool-probe                |
|  6 Workers:         planner · builder · validator · reviewer · packager     |
|                     continuity-worker                                       |
|  7 Services:        build · validation · review · packaging · continuity    |
|                     scheduling · operations                                 |
|  Evolution & Trust: factory-evolution · state-migration · exchange-service  |
|                     closure-evaluator                                       |
+--------------------------------------+--------------------------------------+
                                       |
          34 (R4) / 39 (R20) Per-Consumer Cryptographic WIT Host Aliases
                                       |
+--------------------------------------v--------------------------------------+
|             Standalone Policy-Neutral Native Kernel (kernel/)               |
|   blob-store · transaction-store · clock · component-runner · audit-log     |
|   http-transport (pinned TLS 1.3 / CA+CT) · key-service · activation        |
+-----------------------------------------------------------------------------+
```

---

## 5-minute quickstart (clone & verify)

### 1. Fast zero-compile audit (`< 5 seconds`, Python 3.9+ only)

Verify the signed `R4` release record and deterministic source-baseline invariants immediately without compiling Rust:

```bash
git clone https://github.com/jacobrsullivan/wasm-biotic.git
cd wasm-biotic
python3 scripts/verify-r4-record.py
```

### 2. Run targeted Rust & Wasm component suites

Requires pinned **Rust `1.97.1`** (`rustup toolchain install 1.97.1 --target wasm32-wasip2`), **OpenSSL 3**, and **`wasm-tools 1.255.0`** (for the `component-build` scope):

```bash
# Verify the standalone 8-interface native kernel:
./scripts/verify.sh kernel

# Verify the #![no_std] Wasm components (including R20 multi-interface WIT codegen):
./scripts/verify.sh components

# Verify the graph packager, independent verification substrate, and Wasmtime gates:
./scripts/verify.sh rust-tools

# Run all 9 verification scopes end-to-end (preflight, record, python, components,
# kernel, rust-tools, oracle, format, component-build):
./scripts/verify.sh all
```

### 3. Explore interactively in the browser

Visit the [**Wasm-Biotic Live Observatory**](https://jacobrsullivan.github.io/wasm-biotic/?s=gh) to inspect the 25-node component graph, WIT capability membranes, `R1`–`R23` proof digests, and the completed **3-Act Biotic Genesis Experiment** ([`notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md`](notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md), [`artifacts/component-complete/r23-cross-host-genesis/`](artifacts/component-complete/r23-cross-host-genesis/README.md)).

---

## Milestone progression at a glance

| Milestone | Nodes / Aliases | What Was Proven | Evidence & Contracts |
| :--- | :--- | :--- | :--- |
| **`R1`–`R4` Release Baseline** | `22` nodes / `34` aliases | Component-complete bounded factory, per-consumer alias isolation, single-dispatch TLS 1.3 confinement, 2-of-3 threshold governance, reproducible `arm64` + `x86_64` builds, SPDX SBOM, `17/17` tamper rejections (`component_complete_claim: true`). | [`artifacts/component-complete/r4-releases/`](artifacts/component-complete/r4-releases/), [`notes/R4-SOURCE-BASELINE.md`](notes/R4-SOURCE-BASELINE.md) |
| **`R5` Operational North Star** | `22` nodes / `34` aliases | Live OpenRouter HTTPS proposals in `#![no_std]` Wasm, cross-host 2-party `tlsn` MPC-TLS provenance, GHCR OCI v2 + GitHub Releases resolution, Wasm Ed25519 `closure-evaluator`, `16/16` tamper matrix (`operational_decision: "closed"`). | [`contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md), [`artifacts/component-complete/r5-qualification/`](artifacts/component-complete/r5-qualification/README.md) |
| **`R6`–`R10` Horizon A** | `24` nodes / `38` aliases | Epoch-pinned `simplex-sentinel` rollback, `#![no_std]` Typed-DAG → `.wasm` synthesis, macromolecule compression (`library-compressor`), pure-cell boundary fusion, and $G_0 \to G_1 \to G_2$ self-hosting closure. | [`contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md`](contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md), [`artifacts/component-complete/north-star-r6-r10/`](artifacts/component-complete/north-star-r6-r10/README.md) |
| **`R11`–`R15` Horizon C** | `25` nodes / `39` aliases | Zero-`rustc` `#![no_std]` Canonical ABI linear-memory synthesis (`GenomeIrV2`), stateful control-plane synthesis (`StateMachineIrV1`), in-Wasm 25-node graph composition (`compiler-tool`), and capability-walled live OpenRouter CEGIS ($G_0 \to G_3$). | [`contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md`](contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md), [`artifacts/component-complete/horizon-c-r11-r15/`](artifacts/component-complete/horizon-c-r11-r15/README.md) |
| **`R16`–`R19` Horizon D** | `25` nodes / `39→38` aliases | Multi-function imperative & `memory.grow` dynamic-heap (`Vec` + `HashMap`) synthesis (`ProgramIrV3`), CA-SPKI + RFC 6962 CT-SCT rotation-resilient egress, and warrant-attenuated in-Wasm self-certification after retiring the offline root key post-$G_0$. | [`contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md`](contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md), [`artifacts/component-complete/horizon-d-r16-r19/`](artifacts/component-complete/horizon-d-r16-r19/README.md) |
| **`R20` General Multi-Interface WIT** | `25` nodes / `39` aliases | Pure `#![no_std]` WIT IDL parser, transitive `use` closure, recursive W3C Canonical ABI layout engine (`<= 16` direct & `> 16` indirect ABIs, `37` flat params), and multi-import/multi-export Component Model compiler inside `compiler-tool.wasm` (`0` `rustc`, `0` `wasm-tools`). | [`artifacts/component-complete/r20-multi-interface-wit/`](artifacts/component-complete/r20-multi-interface-wit/README.md) |
| **`R21` Biotic Genesis Act I (Foundry)** | `25` nodes + 3-node custom `.wit` DAG | `#![no_std]` general custom-`.wit` multi-component DAG linker (`compose_wit_component_dag_v2`) + live CA/CT TLS 1.3 OpenRouter multi-turn CEGIS synthesizing & composing unseen 3-component `biotic:sentinel-grid@1.0.0` (`sha256:9e1d8bee...`, `25,546` B, `128`-call `0`-byte arena drift, `0`-network replay, `0` `rustc`, `0` `wasm-tools compose`). | [`artifacts/component-complete/r21-zero-toolchain-foundry/`](artifacts/component-complete/r21-zero-toolchain-foundry/README.md) |
| **`R22` Biotic Genesis Act II (Ship of Theseus)** | `25` nodes ($G_0 \to G_6$, `13/25` = `52%` zero-`rustc`) | Warrant-governed multi-organ self-replacement after retiring offline root key post-$G_0$ (`sha256:d12defbb...` → $G_6$ `sha256:a705f817...`): `100%` of all 6 dual-export workers + 4 capability services + `supervisor-reducer` + `state-migration` + `admitted-tool-probe` (`-86.68%` 13-organ `.wasm` byte shrinkage, mid-run TLS 1.3 leaf rotation, `simplex-sentinel` Byzantine rollback, $G_6$ `0`-network umbilical severance). | [`artifacts/component-complete/r22-ship-of-theseus/`](artifacts/component-complete/r22-ship-of-theseus/README.md) |
| **`R23` Biotic Genesis Act III & Finale (Air-Gapped Cross-Host)** | `25` nodes + 3-host `tlsn` → air-gapped `x86_64` | 2-host `tlsn` (`v0.1.0-beta.1`) MPC-TLS notarized OpenRouter synthesis (`bobs-mac-mini` ↔ `jacobs-macbook-air`, `0` secret bytes disclosed) compiling `notarized-beacon.wasm` (`sha256:77763dd4...`) in `#![no_std]` `compiler-tool.wasm` → OS-kernel-enforced air-gapped Linux `x86_64` (`navillus`, `lo`-only) `[G0..G6]` lineage verification, 5-hop `state-migration` + mid-handoff crash/reopen survival, bit-exact `arm64` == `x86_64` execution parity, and `#![no_std]` `closure-evaluator.wasm` closure (`status: "closed"`, `sha256:782a86ea...`) with **`24/24` Wasm tamper rejections** (`sha256:94fcc1cb...`). | [`artifacts/component-complete/r23-cross-host-genesis/`](artifacts/component-complete/r23-cross-host-genesis/README.md), [`notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md`](notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md) |
| **`R24` Continuous Kernel v2 & 120-Hour Open-Ended Evolution Marathon** | `25` nodes (`Kernel v2` `sha256:a399f123...`, `0` WIT drift) | `O(1)` SHA-256-framed WAL (`mechanisms.wal.jsonl` + torn-tail power-loss recovery & mid-log tamper rejection), transitive 64-hex CAS blob GC, `DelegatedCertifierWarrantV2` (`120h`, `100,000` generations, `> 1,024` slot & expiry enforcement) + `SignedReleaseCertificationV3`, rolling `<= 10/hr` HTTP cap, `serve --wake-loop`, `10` open-ended `.wit` niches across `8` unbounded-tier families (`2` multi-component DAGs, `128`-call `0`-byte arena drift, anti-reward-hacking gate), `LibrarySnapshotV3` (`ProgramIrV3` procedure & zero-import `.wasm` sub-component promotion), air-gapped `navillus` `x86_64` witness (`sha256:9e5a4317...`), and `#![no_std]` `closure-evaluator.wasm` closure (`status: "closed"`, `sha256:9669f4f1...`) with **`16/16` Wasm tamper rejections** (`sha256:f07f5f1c...`). | [`artifacts/component-complete/r24-continuous-kernel-v2/`](artifacts/component-complete/r24-continuous-kernel-v2/README.md) |

---

## Current status

R4 is the current bounded release. It freezes the exact R3 component graph and
`r3-bounded-external-transport-v1` profile inside a reproducible two-platform
publication. It retains R2's per-consumer least-authority model: each of the 22
graph nodes has a sealed principal record, and the graph's 34 residual host
imports are rewritten to 34 unique content-derived aliases.
The kernel resolves each alias to that exact consumer's declared capability,
scope and constraints. Guest-supplied metadata cannot select or widen the
principal.

R3 adds one content-derived `http-transport` alias for the `exchange-service`
component. A signed constraint fixes the exact origin, path, address rule, TLS
peer, methods, visible headers, byte/time/concurrency limits, redirect denial
and credential placement. Operator configuration may disable or narrow the
grant, never widen it. Provider choice, request construction, response meaning,
accounting, retry, fallback and workflow decisions remain in Wasm components;
native code transports opaque bytes and records generic durable operation facts.

The incumbent and successor were composed, strictly validated, signed,
admitted and run. They retain the bounded software-change workflow established
in R1, R2's graph-qualified activation handoff/rollback and per-consumer
isolation, and add exact single-dispatch HTTP durability. The production gate
passed 76/76 tests. A one-shot pinned TLS peer saw exactly one TLS 1.3
`POST /exchange`; restart replay saw no second request. Production and
separately implemented substrates agree on the signed transport and principal
boundaries.

R4 adds exact source and vendor closure, deterministic archives, independent
physical component witnesses, closed arm64 and x86_64 native targets,
threshold-signature governance, an exact SBOM, public installation and fresh
post-publication recovery. Its final aggregate records R4-C0 through R4-C7
`pass`, no blockers, `component_complete_claim: true` and
`external_north_star_claim: false` for one exact cohort.

The 2-of-3 policy proves threshold-signature mechanics, not that separate
people or organisations held the keys. The durable verified copy on Bobs Mini
is operator custody, not independent external custody. The signed publication
is portable operator publication, not a remote registry.

To close those external technical boundaries without manufacturing human facts
that have not yet occurred, the R5 qualification stack
([`contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md),
[`artifacts/component-complete/r5-qualification/`](artifacts/component-complete/r5-qualification/README.md))
adds and verifies precommitted live OpenRouter HTTPS proposals inside `#![no_std]`
Wasm (`exchange-service`), single-dispatch restart replay with zero secret
leakage, cross-host 2PC `tlsn` (`v0.1.0-beta.1`) MPC-TLS origin provenance, live
GHCR OCI v2 and GitHub Releases distribution and clean-directory HTTPS
resolution, `#![no_std]` RFC 8032 Ed25519 signature verification inside
`closure-evaluator`, a 16-case Wasm tamper matrix, and a ready-to-sign external
human ceremony packet. With the `R5` technical, cryptographic, cross-host `tlsn`
MPC-TLS, and public GHCR/GitHub Releases qualification stack verified and
accepted under operator governance (`R5` closed), `operational_decision` in the
active-truth header is **`closed`** (while the historical unsigned ceremony
packet in `r5-qualification/` continues to record its detached external-human
counter-signature instructions transparently).

In parallel, Horizon A — the **Architectural Self-Hosting North Star** (`R6`
through `R10`, *"Wasm-Biotic creating Wasm-Biotic"*;
[`contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md`](contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md),
[`artifacts/component-complete/north-star-r6-r10/`](artifacts/component-complete/north-star-r6-r10/README.md))
— is implemented and verified on the unmodified 8-interface native TCB
(`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`)
and frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).
It adds an epoch-pinned `#![no_std]` `simplex-sentinel` principal
(`sha256:90c98f04cd6c080629b5924eeb1e03b2d2bec8ecd1a6a32b542b55985c544eee`)
owning post-boot probe rollback outside the mutable subgraph (`R6`), an in-Wasm
`#![no_std]` Typed-DAG → `.wasm` Component Model emitter with capability-isolated
holdout evaluation and Wasmtime `GraphRuntime` fuel Pareto dominance across four
WIT *Species* (`R7`), 4-epoch macromolecule library compression inside
`library-compressor` cutting held-out DAG nodes by `45.5%` and reducing Wasmtime
fuel (`R8`), multi-component pure-cell boundary fusion (`16 -> 0` cross-component
edge calls, `-29.9%` Wasmtime fuel) plus R5-bound `OGIS` distillation into a
zero-import `.wasm` component (`R9`), and a live three-tier self-hosting
generational closure ($G_0$ `sha256:d1c31921...` → $G_1$ `sha256:ea205b56...` →
$G_2$ `sha256:6c98c4ba...`, including a zero-alloc `supervisor-reducer` cutting
`-16,427` bytes and `-302,003` Wasmtime instructions, `R10`). Inside booted $G_2$,
`closure-evaluator` evaluates the `R6`–`R10` dossier
(`sha256:3cbec8c557445da6dfa5c4ffe49dd39d78e948c84fb654a6975ebdb9587366fd`) to
`status: "closed"` (`sha256:e463546e2166400eff823518fd41f8039d89f7c21eeb0bc3da8c4b85dcbdaa3a`)
with `external_qualification_claimed: false` and `12/12` fail-closed negative
controls (`sha256:a09cf21586329c5c1e6f017ec3c6d4ba27199ea0f0973c0d9fc63466610a744e`).

Building directly on Horizon A without altering a single line of `kernel/` or
`wit/wasm-biotic/*.wit`, **Horizon C — Wider In-Wasm Synthesis & Closed-Loop
Live Evolution** (`R11` through `R15`;
[`contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md`](contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md),
[`artifacts/component-complete/horizon-c-r11-r15/`](artifacts/component-complete/horizon-c-r11-r15/README.md))
internalizes the remaining compilation, multi-component composition, and live
LLM CEGIS loops inside a 25-node, 39-alias `#![no_std]` component graph:
zero-`rustc` `#![no_std]` Canonical ABI linear-memory, `cabi_realloc`, and
`cabi_post_*` arena-reset `.wasm` synthesis (`GenomeIrV2`, including zero-import
`PureZeroImportTaskComponent`, `R11`); zero-`rustc` stateful WIT control-plane
synthesis emitting standalone `supervisor-reducer.wasm` (`248,116` B, `-964` B
and `-164,176` Wasmtime instructions below `R10`) and `state-migration.wasm`
(`R12`); a dedicated `#![no_std]` `compiler-tool` principal
(`sha256:b0e51a929f5e01533b81f60c59893fcd2dae59807e70b8df295414da05206683`)
performing peephole optimization and `#![no_std]` 25-node / 39-alias graph
composition with `0` host `wasm-tools compose` calls (`R13`); multi-turn live
OpenRouter TLS 1.3 HTTPS CEGIS inside `exchange-service` with capability-walled
`S3` holdout redaction and `0`-network-call credential-free restart replay
(`R14`); and 4-epoch V2 macromolecule compression (`31 -> 22` held-out IR nodes,
`2 -> 1 -> 0 -> 0` `http-transport` invocations) culminating in live
$G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ self-hosting
closure evaluated inside `closure-evaluator` on booted $G_3$
(`sha256:3dedd91c365fdc89a705d721bf11787ddcb1ca51179c1249281f1fc422012d2e`) to
`status: "closed"`
(`sha256:2c3d8ddb1717a1b15184f1ff4829fadb92707d647b036bf0d79db84220a81fce`,
`external_qualification_claimed: false`) with `16/16` fail-closed negative
controls (`sha256:2e6f9bd8f0e46ea50c1a9f7236a7c79ea59a76c600d19ce3e590aedcd6f2f7bf`, `R15`).

Extending Horizon C without altering `wit/wasm-biotic/*.wit` (`0` diff lines) or
adding any external crate dependency, **Horizon D — Multi-Function Dynamic-Heap
Synthesis, Rotation-Resilient CA/CT Egress & Capability-Attenuated Delegated
Self-Certification** (`R16` through `R19`;
[`contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md`](contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md),
[`artifacts/component-complete/horizon-d-r16-r19/`](artifacts/component-complete/horizon-d-r16-r19/README.md))
closes the three post-Horizon-C architectural frontiers on the 8-interface
native TCB (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`):
zero-`rustc` `#![no_std]` multi-function imperative control-flow (`IfElse`,
step-bounded `WhileBounded`) and `memory.grow`-backed dynamic heap synthesis
(growable `Vec<i32>` + open-addressed FNV-1a `HashMap<Slice, i32>`,
`ProgramIrV3`, `R16`); `wasm-biotic.http-transport-constraints.v2` supporting
minimal-verified-chain Intermediate/Root CA SPKI pinning (`issuer_spki_sha256`)
and RFC 6962 X.509v3 embedded `SignedCertificateTimestampList`
(`OID 1.3.6.1.4.1.11129.2.4.2`) verification across zero-downtime leaf
certificate rotation and live `0`-leaf-pin OpenRouter CDN synthesis (`R17`); and
`wasm-biotic.release-certification.v2` capability-attenuated in-Wasm package
self-certification via one offline-signed `DelegatedCertifierWarrantV1`
(`sha256:93b08c82c0d7a3034857d364312334f25c1c9fbd87aace35ee0a9cb78a701d9f`) and
a non-exportable `key-service` Ed25519 key operated inside `exchange-service.wasm`
under five kernel- and independent-substrate-enforced non-escalation laws (`R18`).
After retiring the offline root private key post-$G_0$
(`sha256:d13743820a503c638f69b26dfa7f676ea41074bb16eb34fbd36b0eb47e1a3f3f`), the
25-node factory synthesizes, composes in-Wasm, and warrant-self-certifies
$G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ (attenuating
`http-transport` out of $G_3$
`sha256:fc8cc6ef2e71e8e31e0311244e00019b08cfc6184233f592edb1c996703259fa`),
evaluated inside `closure-evaluator` on booted $G_3$ to `status: "closed"`
(`sha256:d9fa78a66b1c5303e0ea4ff535a74905acfcf79c9da09de639505cab0f829c15`,
`external_qualification_claimed: false`) with `18/18` fail-closed negative
controls (`sha256:339bb25f33e022d0de3301ed9c8aad81a20a2aa91a7008471a1a5a0c88a2f5a2`, `R19`).

Widening `ProgramIrV3` and `#![no_std]` `compiler-tool.wasm`
(`sha256:53a1aaa78f4807855c1722237d4a5eaa3b5ca5348b6f5d188b5ece42918b471c`)
further with zero `kernel/`, WIT, or `Cargo.lock` changes, **`R20` — General
Multi-Interface WIT Component Compilation**
([`artifacts/component-complete/r20-multi-interface-wit/`](artifacts/component-complete/r20-multi-interface-wit/README.md),
qualification report `sha256:9653cf5b70e1c6a9a90c0e6a3fd3fc6dabe30b03371e87b18421532f665412e4`)
adds a pure `#![no_std]` WIT IDL lexer/parser, transitive `use` dependency
resolver across all 24 `wasm-biotic:factory@0.1.0` worlds and arbitrary external
`.wit` packages, recursive W3C Canonical ABI layout/flattening engine (`<= 16`
direct register and `> 16` indirect pointer ABIs, variant flat-slot
`join(I32, I64) = I64`, `record`/`variant`/`enum`/`flags`/`option`/`result`/`tuple`/`list<T>`/`u64`/`string`),
in-Wasm FIPS 180-4 64-round SHA-256 hex, and parametric `$shim` + `$fixup` +
nested export-shim W3C Component Model binary assembly (`0..=N` imported
interfaces, `1..=K` exported interfaces, `1..=M` functions per interface, zero
`rustc` and zero `wasm-tools`). Verified in `compiler-tool.wasm` and Wasmtime
v43.0.1 across `scheduling-service-component` (`37` flat params, `13,468` B,
`sha256:361b0ee7...`), `planner-worker-component` (`3` imports + `2` exports,
`14,978` B, `sha256:d7e73139...`), `exchange-service-component` (`5` imports +
`4`-method export, `13,963` B, `sha256:9228e55f...`), and custom
`acme:analytics@1.0.0` (`7,876` B, `sha256:20da3559...`), and executed live in
a 25-node in-Wasm-composed `factory-root.wasm` graph (`sha256:f9166040...`)
completing a 6-worker factory job (`job-sha256-206b50df...` -> `resolved`) on
`wasm-biotic-kernel` and `wasm-biotic-independent-substrate`.

In **Project Biotic Genesis Acts I–III (`R21`–`R23`, Closed)**, the unmodified
8-interface native TCB (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`)
and frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`)
culminate in a three-act end-to-end demonstration spanning external
multi-component foundry synthesis, majority warrant-governed self-replacement,
and cross-host air-gapped multi-architecture verification: **Act I (`R21`)**
([`artifacts/component-complete/r21-zero-toolchain-foundry/`](artifacts/component-complete/r21-zero-toolchain-foundry/README.md),
`sha256:205eedd8...`) synthesizes all 3 components of unseen
`biotic:sentinel-grid@1.0.0` over live CA/CT TLS 1.3 OpenRouter CEGIS and links
them inside `#![no_std]` `compiler-tool.wasm` into `sha256:9e1d8bee...` (`25,546` B,
`128`-call `0`-byte arena drift, `0`-network replay); **Act II (`R22` —
*"Ship of Theseus"*)**
([`artifacts/component-complete/r22-ship-of-theseus/`](artifacts/component-complete/r22-ship-of-theseus/README.md),
`sha256:bc33d95f...`) permanently destroys the offline root Ed25519 private key
after $G_0$ (`sha256:d12defbb...`) and across six warrant-governed self-certified
epochs ($G_0 \to G_1 \to G_2 \to G_3 \to [G_{\text{fault}} \to G_3] \to G_5 \to G_6$)
replaces **`13 / 25` (`52.0%`)** of the active factory—including **100% of all 6
dual-export specialist workers**, 4 capability services (`scheduling`, `build`,
`validation`, `review`), `supervisor-reducer`, `state-migration`, and
`admitted-tool-probe`—shrinking those 13 organs by **`86.68%`** (`4,050,769` →
`539,496` B) and the full 25-node factory by **`29.70%`** (`11.82` → `8.31` MB),
surviving mid-run TLS 1.3 leaf rotation and a Byzantine `scheduling-service`
canary rolled back atomically by `simplex-sentinel` with `0` lost jobs, and
severing external HTTP authority in cold-rebooted $G_6$ (`sha256:a705f817...`);
and **Act III (`R23` — Cross-Host `tlsn` → Air-Gapped Linux `x86_64` Finale)**
([`artifacts/component-complete/r23-cross-host-genesis/`](artifacts/component-complete/r23-cross-host-genesis/README.md),
`sha256:49cbe30e...`) executes live 2-party `tlsn` (`v0.1.0-beta.1`) MPC-TLS
notarized OpenRouter synthesis across `bobs-mac-mini` and `jacobs-macbook-air`
(`Authorization` redacted in MPC, `0` secret bytes disclosed, compiling
`notarized-beacon.wasm` `sha256:77763dd4...` in `#![no_std]` `compiler-tool.wasm`),
transfers the signed `[G0..G6]` lineage (`G6` `sha256:c4be7eb2...`) to an
OS-kernel-enforced air-gapped Linux `x86_64` container on `navillus` (`lo`-only,
`0` external NICs, `0` compiler toolchain, `http-transport` disabled from birth),
verifies `[G0, G1, G2, G3, G5, G6]` via `wasm-biotic-independent-substrate`,
survives a mid-handoff process crash & cold disk reopen after `G0 -> G6` state
migration with `0` lost jobs, proves bit-exact `arm64` == `x86_64` execution
parity, and evaluates `biotic-genesis-dossier.json` (`sha256:02781090...`) inside
`#![no_std]` `closure-evaluator.wasm` (`sha256:28550fbd...`) to `status: "closed"`
(`biotic-genesis-decision.json` `sha256:782a86ea...`,
`external_qualification_claimed: false`) with **`24 / 24` fail-closed Wasm tamper
rejections** (`negative-controls-24.json` `sha256:94fcc1cb...`, byte-identical
across `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin`).

The baseline R4 workload remains deliberately narrow (`wasm-biotic:text-program@1`,
inline workspace, `local-fixture`, and local content-addressed package/evidence
stores). While `R5`–`R23` verify pinned/CA+CT TLS 1.3 OpenRouter synthesis, 2PC
`tlsn` MPC-TLS provenance, GHCR/GitHub Releases distribution, in-Wasm
multi-interface WIT compilation, `13/25` warrant-governed self-replacement, and
air-gapped cross-architecture closure, the project still does not claim arbitrary
Rust/Cargo builds inside the graph, unrestricted repository editing, general
internet access, multi-organization human key custody, or public multi-factory
federation. The operational North Star decision (`operational_decision`) is
**Closed** for the bounded local-first factory scope.

[`notes/ROADMAP.md`](notes/ROADMAP.md) is the status authority. Historical test
counts and native-reference milestones prove only the exact reference trees
and scopes named by their evidence; they do not prove the component graph.

## Exact production-shaped evidence

The exact signed R4 release completed on 2026-08-04 is summarized below.

| Evidence item | Exact identity or result |
| --- | --- |
| Signed publication root | [`sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12`](artifacts/component-complete/r4-releases/sha256-659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12/) |
| Publication root document / claim | `sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12` / `sha256:fbe0d53a4ea75aec14961ae730b3e8dc94ebc2e1767f1f16e8d78f2eea8fec98` |
| Final post-publication aggregate | `sha256:60a8cd54195e479f766c03cf5ecae4418e1f20b7ba895727273e46862fa975ae`; Python 3.9/3.14 verification pass; R4-C0 through R4-C7 pass; blockers empty; bounded component-complete true; external North Star false |
| Durable Bobs operator custody | `/Users/bob/Developer/wasm-biotic-releases/sha256-659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12` |
| Source snapshot / deterministic source archive | `sha256:db64731d0e461bf3e146e30702c45fff9547f3ba9fb89f73385b8b15471e2716` / `sha256:50b96f7d1c62825d0405c30557a8c813db34b6dac33e0b9c86ba1727278d40c7` |
| Component release archive / component set | `sha256:b009fcd4f0fc098dc8cf43c0011f416a08a44ca9446b49831a5b1d85767791f0` / `sha256:deb8f0df03d85f286239d8c01d106b962dd0dd9787e0b518d1c7a52ba74c908d` |
| Component witness reports | Jacob's MacBook Pro `sha256:051309111901f55fa583cf31574bbe5654215203cb7fe4f7c2a1cf0ffed6df28`; Bobs Mini `sha256:aaed26520c3c777b5f09a16418d82f62f2a92a676c4b0bed2c65d658d7efa333` |
| Install archive / SPDX SBOM / coverage | `sha256:71dcac03c222bcf07dafc110d0754d41f6b74fe5d6b9fc0be84972faf6c110e7` / `sha256:9fa6f2f6d7b3f4f7c2ee3a08bdeee2d574ff003c4b4f86f37960ab9261b84ca1` / `sha256:efc4bff0573c5225ec8a96044e926ba3c5b7057c51f9fdd6fac5b67245ba47b4` |
| Incumbent / successor graph | `sha256:ef9c8aac3b08848d3df56d069df0df405251786e4afb3dd95e1098dd08195eb4` / `sha256:f98f2f8b6be93e3d9342472a54c08ffa7e976d49a796e8f300a116650d6bbebd` |
| Closed native targets | `aarch64-apple-darwin` reproduced on Jacob's MacBook Pro and Bobs Mini; `x86_64-unknown-linux-gnu` built and attested on `navillus` |
| Linux kernel / lifecycle runner | `sha256:acec1a22242a29cc29f4a1f15cc87075c069141ad556379068297ec9883e3b53` / `sha256:3b5d20e5758beef40e38e19673f23ac4ea5bffc3fcfd2f4a37151cb1c6442f5f` |
| Arm64 kernel / lifecycle runner | `sha256:e89b932d8a39d6fceb2b2495e077172e233e8bdaaeeb1f118a47be2608e98ece` / `sha256:3e0cbb54d90b03dc44f93a8f2c87066dfc6e0a2b8323591661a0261ab8440cdd` |
| Native witness reports | Jacob's MacBook Pro `sha256:67c864101b6cde1b82cf8ff53b8bb747011e81bbe02cb23ae34af8b754547464`; Bobs Mini `sha256:4b620fcb56c0762620d87c4a9422b3519f3de9b6dbdf4179dd508a76d1635fd9`; `navillus` `sha256:b0b37e5b964664e9cbf4db96882f8b5cc1b4bdcc68c47749a8d4cb03d631e0f2` |
| Governance / package trust | Policy `sha256:f14378e9ec55233a0fe1519e566605f65be586479c97758724460a267680ed3f`; ceremony report `sha256:e19747f3100b9d8c64ddf558b946454af292c34d81d8bf125b7682d0b18cfd25`; 2-of-3 generation-1 signatures; package leaf-key identity `sha256:7bbbb6a94cb24edf5ccbaa34129598698deaf3aa5115130abb85602ab68f3014` |
| Public install lifecycle | `sha256:273ad23971cd12fd9974698dd645eb63ddcfefb71b20149e21cf1c56d8f4cb4d`; exact operator capacity `sha256:f6e5ff0abb5e32a4fdc39f63a6c443f0bfe73f63ed2dcf820a5c29fb4b0bf6b8` |
| Pre-publication negative controls | `sha256:b9ac7e3aae6232c535d85c7272252b5ce819ced4a0b5d01521f47852ba071b0b`; pass; blockers empty |
| Reproduction matrix / publication negatives | `sha256:bddb4e8520d6d30b3757504337dace9f6cd43304142b1572de205c84f35649e8` / `sha256:1ef51f0a9234dcbc533b553c5d802d4d70803e01aa724b5db75ede68044b0a07`; pass; blockers empty |
| Fresh Bobs post-publication recovery / lifecycle | `sha256:08b7c9957ce51886c793ed623b7312e90834180b3ffeb1fc92fcd5426659aa2e` / `sha256:8b42a8a221e6ffd30bd6c949ae21d343fca9e39b1e757fa4c58b81240904565e`; canonical, public-only and pass |
| Signing-material retirement | Temporary R4 governance private keys destroyed after final custody verification; ceremony, publication, aggregate and byte-identical publication negatives reverified with them absent |
| Test closure | 196/196 under Python 3.9 and 3.14 in the working source and fresh source-archive extraction |

R4 changes release reproducibility, governance and recovery, not the factory's
bounded service semantics. The retained exact R3 runtime release completed on
2026-08-03 is:

| Evidence item | Exact identity or result |
| --- | --- |
| Durable signed release root | [`sha256:ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9`](artifacts/component-complete/releases/sha256-ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9/) |
| Signed claim manifest | `sha256:d4004e13e7e4b4bfdea4a77ad6a217e575a82df91af9b9c5dec156448bf74d74`; profile `r3-bounded-external-transport-v1`; component-complete true; external North Star false; C0–C7 `pass`; blockers empty |
| Incumbent / successor graph | `sha256:ef9c8aac3b08848d3df56d069df0df405251786e4afb3dd95e1098dd08195eb4` / `sha256:f98f2f8b6be93e3d9342472a54c08ffa7e976d49a796e8f300a116650d6bbebd` |
| Incumbent / successor principal inventory | `sha256:c010527b30e7da663b50c3f11c202a92ac8c5e3625198a40827be9c835686f48` / `sha256:0cfff11ab294c9c9f6c2a0311f8e1e544cf220ff02d66a1888a9e720639572b5`; 22 principals and 34 unique host-import aliases in each graph |
| Per-consumer derivation descriptor | `sha256:2dd99c6f220ae0a724aa61f3d5cdfde96cab3b51eb613d2ba27914412c19250a` for both graph packages |
| Capability profile / WIT / HTTP constraint | `sha256:2fb2661abe9fa3d6f4bc390e0b6f4d4d2c86a6f4aa821c793148562940660719` / `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633` / `sha256:1c8129a9af4cd3fdd7d1a355de8f82182255d160ce65ddf2a6f499490f746bf8` |
| Certified kernel TCB / optimized substrate | `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0` / `sha256:4e5f138bed257dd644e9d7738d9679985552c2c6e988e997e36e2a8aa9337df9`; `aarch64-apple-darwin` |
| Incumbent / successor certificates | `sha256:4d520c4ba12e90fc7eb459dc133e2f9688de247174620ae7c8237c2d688e4333` / `sha256:ff35d0ad652fbc3f384d8d95f7f517bc18eb079a5d4d49bf37a6397d0a758313` |
| Certifier public key | Raw Ed25519 key `033212831d4f2022bce8bc70e8f4d7d970b41e1d32a35a207dd0d7731db9352a`; identity `sha256:7bbbb6a94cb24edf5ccbaa34129598698deaf3aa5115130abb85602ab68f3014` |
| Signed semantic admission / lifecycle | `sha256:1fe8505236908af56e20c10f7a2b4fde96fb7230580197ba6ab8b0d32048b750` / `sha256:5dff70d768861479ef967b54e4e7f0cf6dde464e209817f29eb43dd685b1d70d` |
| Principal / transport confinement | `sha256:e9dd426d9547265bdce371e9f37174b752ec167ac5cfe71c0f44ab5e99964333` / `sha256:769dd9cedaef040b166b07d48bba6540cf6f5d81e139bb0e8a14f3e082ebdb16` |
| Behavioural / adversarial / durability | `sha256:dddccefcdacc4342570551554cbf867bc0c5c53762b063c2d6202d95a916680f` / `sha256:242dca1a6558232ce10455e174ad707d71a522f978fbcbc5a9f72e4066029abd` / `sha256:09ed7cfa28140a2141551f4f493ff2822980523744ea55a75cb42559149e5ca2` |
| Candidate shadow / independent substrate | `sha256:b29c9d1447ac3d702adeaaee23c58d385135d418fb55bedec9430ff000cd7d36` / `sha256:7e638f17f3b6f3fa92fb43ca193334bbb6cdf8f58e081fd692fb9d0d471a7ed2` |
| Native build attestation | `sha256:968ccf4bbd3dbb28c16178009398f12f883f570d2db353f5e0b74a458a5b3993` |
| Post-publication bundle negatives | 17/17 tamper controls rejected; report `sha256:dfac56a36bcfa2c11e068857c5e472230a29bbabd8832b8db248c90848575be3`; pristine 239-file closure unchanged |
| Retained closure | Both exact package trees, native executable and source, public key, normative contract, signed admission and all mandatory R3 reports under bundle-relative paths |

The R3 root above remains the retained runtime-release authority. The R4 signed
publication and external post-publication aggregate are current. R2 remains preserved at
[`sha256:0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52`](artifacts/component-complete/releases/sha256-0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52/)
as the historical per-consumer bounded-local baseline. R1 and R0 retain their
earlier scopes.

## What the bounded factory represents

The present component graph represents a governed, evidence-bound factory
workflow, not an unrestricted autonomous computer. Its components can:

- accept and durably inspect a factory job;
- reduce supervisor events into durable state and commands;
- route the fixed six-stage workflow through planner, builder, validator,
  reviewer, packager and continuity workers;
- open and snapshot an inline workspace, apply one exact-CAS text patch, and
  schedule the resulting local job;
- compile a declared `wasm-biotic:text-program@1` program (and, in the 25-node
  `R11`–`R20` self-hosting cohort, compile general multi-interface WIT Component
  Model worlds directly from `ProgramIrV3` inside `#![no_std]` `compiler-tool`),
  discover and run tests, and block packaging when validation or review fails;
- obtain a deterministic `local-fixture` proposal (or pinned/CA+CT TLS 1.3
  provider synthesis proposal in `R5`/`R14`/`R17`), review it, publish and
  verify a local content-addressed package, and publish and resolve evidence;
- store immutable inputs, state, outputs, receipts and audit material by
  content digest;
- perform bounded exchange, state-migration, graph-evolution, warrant-attenuated
  in-Wasm self-certification (`R18`), and closure evaluation semantics;
- invoke a graph-admitted tool component by exact digest; and
- expose the component-owned factory API through the generic root launcher.

The bounded R4 cycle executes 12 service operations across all seven service
families. R3 also demonstrates signed admission, component-owned evolution and
rollback, admitted-tool execution, isolated successor shadowing,
restart-stable state, exact replay and per-consumer enforcement on two
substrates. It does not claim exhaustive useful-work coverage of all 27 named
operations. It has no host filesystem, shell or native-process escape. HTTP is
available only through an exact signed, consumer-bound `http-transport` grant.

## The component graph (22-node R4 baseline & 25-node self-hosting graph)

The signed R4 22-node topology is frozen in
[`tools/component-graph-package/release-v1.json`](tools/component-graph-package/release-v1.json).
Horizons A, C, D, and `R20` add three `#![no_std]` self-hosting principals
(`simplex-sentinel`, `library-compressor`, and `compiler-tool`) to form the
25-node, 39-alias self-hosting graph without changing any existing WIT world or
native mechanism.

| Group | Component nodes | R4 Count | R20 Count |
| --- | --- | ---: | ---: |
| Durable control and routing | `factory-control`, `supervisor-reducer`, `worker-router`, `capability-router` (+ `simplex-sentinel` in `R6+`) | 4 | 5 |
| Workers | `planner-worker`, `builder-worker`, `validator-worker`, `reviewer-worker`, `packager-worker`, `continuity-worker` | 6 | 6 |
| Capability services | `build-service`, `validation-service`, `review-service`, `packaging-service`, `continuity-service`, `scheduling-service`, `operations-service` | 7 | 7 |
| Evolution and protocols | `factory-evolution`, `state-migration`, `exchange-service`, `closure-evaluator` (+ `library-compressor` in `R8+`) | 4 | 5 |
| Admitted tools & in-Wasm compiler | `admitted-tool-probe` (+ `compiler-tool` in `R13+`) | 1 | 2 |
| **Total** |  | **22** | **25** |

The seven capability services own the 27 operation meanings carried from the
native oracle. The exhaustive semantic and operation map is in
[`contracts/component-complete/README.md`](contracts/component-complete/README.md).

The bounded operation inventory is:

| Capability-service component | Component-owned operations |
| --- | --- |
| `build-service` | `workspace-open`, `workspace-snapshot`, `workspace-patch`, `candidate-build`, `command-execute` |
| `packaging-service` | `package-publish`, `package-verify` |
| `validation-service` | `validation-prove`, `validation-compare`, `factory-execute`, `factory-provider-proposal`, `factory-shadow` |
| `review-service` | `review-candidate` |
| `continuity-service` | `evidence-publish`, `evidence-resolve` |
| `scheduling-service` | `schedule-job` |
| `operations-service` | `deployment-initialize`, `deployment-activate`, `deployment-observe`, `deployment-rollback`, `operations-inspect`, `factory-initialize`, `factory-state-migrate`, `factory-activate`, `factory-observe`, `factory-rollback`, `factory-inspect` |

The operation token, request and response meanings are evaluated in those
components. The substrate sees only the primitive requested, an opaque scope,
immutable constraints and bytes needed for enforcement.

## The native boundary

The standalone [`kernel/`](kernel/) crate is the production native substrate.
It does not depend on the transitional `aiaf-v1` package. It may implement only
these eight WIT interfaces:

| Native mechanism | What it may do | What remains component-owned |
| --- | --- | --- |
| `blob-store` | Verify, quota, put and get immutable bytes | Meaning of packages, evidence and workspaces |
| `transaction-store` | Opaque namespaced reads and atomic reference updates | State transitions, retries and invariants |
| `clock` | Return time and deliver an explicitly requested wake | Scheduling, deadlines and retry policy |
| `component-runner` | Verify, instantiate, meter, interrupt and collect a result | Role selection and success meaning |
| `http-transport` | Enforce declared byte-oriented destination, size and time bounds | Provider choice, prompts, parsing and retry policy |
| `key-service` | Hold non-exportable keys, sign or verify digests, provide entropy | Authorization, promotion and what should be signed |
| `activation` | Stage or atomically select an exact verified graph digest and restore last-known-good | Promotion, health, migration and rollback policy |
| `audit-log` | Append and resolve opaque hash-chained bytes | Event meaning and success evidence |

There is no production native worker, supervisor, scheduler, provider, service
router, workflow, policy engine, shell, process launcher, ambient filesystem or
ambient environment interface. `command-execute` means running an admitted
tool component, never spawning a native command.

“Self-contained” therefore means the complete component graph plus explicit,
versioned WIT imports. It does not mean the graph needs no Wasm engine,
operating system or hardware.

## Authority and composition model

Every raw component, manifest, WIT package, constraint document, composition
configuration and derived executable is content-addressed. The release tooling
checks declared WIT surfaces and reproducible composition; the kernel verifies
the sealed digest chain and enforces grants and resource ceilings before
instantiation.

R3 uses **per-consumer least authority**, not a graph-union principal. For each
R4 release graph, deterministic derivation produces:

- 22 graph-qualified principals, one for every component node (`25` in the
  self-hosting `R13`–`R20` graph);
- 22 scoped component artifacts, one for every graph node (`25` in `R13`–`R20`); and
- 34 unique content-derived import aliases (`39` in `R13`–`R20`), each bound to
  one consumer, capability, scope and constraint digest.

The package certificate seals the graph, derivation descriptor, principal
inventory, capability profile and native TCB identities. At admission the
kernel reconstructs and verifies that closure. At execution it identifies the
caller from the resolved import alias, not guest metadata, and keys mechanism
state by the graph-qualified runtime principal. Cross-principal access to runs,
wakes, clocks, idempotency records and activation handles fails closed.

Corresponding nodes retain a stable principal seed across graph versions, but
their runtime identities include the graph digest. Activation commit can move
ownership only from the admitted incumbent graph to its admitted successor for
the same seed and exact activation import. Rollback hands it back to the
last-known-good graph. Both transitions are atomic, stale owners are denied and
the ownership mapping survives restart.

## Verify a clean developer checkout

The normal Git checkout uses the pinned Rust 1.97.1 toolchain and checked-in
lockfiles. Its single verification entry point is:

```bash
./scripts/verify.sh
```

The default runs the source-import and toolchain preflight, compact R4 record
verification, Python release-tool tests, component/kernel/tool/oracle Rust
tests, and the `wasm32-wasip2` component build. The build scope requires the
exact R4 `wasm-tools 1.255.0` release. Python cryptographic verification
requires OpenSSL 3; set `WASM_BIOTIC_OPENSSL` to its absolute path when it is
not the host default. The compact record check itself is hash-only and does not
require OpenSSL. Individual scopes are documented in
[`notes/R4-SOURCE-BASELINE.md`](notes/R4-SOURCE-BASELINE.md).

Git contains the exact signed 325-file project closure at commit
`f19bed964e562c8c24d081ab01611b6422477e11`. The separate 25,441-file Cargo
vendor closure remains in the content-addressed R4 source archive rather than
Git. That archive supplies the generated offline Cargo configuration. The
branch tip is a later development closure and is not itself a signed R4 cohort.

## Build graph packages

The graph packager builds the raw components, composes the root and dynamic
targets twice, checks byte reproducibility and WIT surfaces, writes a
content-addressed graph package, and runs its kernel integration probe. It
accepts `--out` and `--wasm-tools`; the final two output lines report the graph
manifest digest and exact package directory. Aggregate signing and durable
closure are a separate release-bundle step.

```bash
RUSTUP_HOME=/tmp/wasmbiotic-rustup \
CARGO_HOME=/tmp/wasmbiotic-cargo \
CARGO=/tmp/wasmbiotic-cargo/bin/cargo \
WASM_TOOLS=/tmp/wasmbiotic-cargo/bin/wasm-tools \
/tmp/wasmbiotic-cargo/bin/cargo run --locked \
  --manifest-path tools/component-graph-package/Cargo.toml -- \
  --certifier-pkcs8 /tmp/wasm-biotic-certifier.pk8 \
  --certifier-identity local-offline-strict-validator \
  --out /tmp/wasm-biotic-component-graph
```

Do not infer a package directory name in advance: it contains the computed
manifest digest. Retained historical package trees remain in their immutable
R0–R3 releases. The current R4 publication binds the frozen R3 package pair,
both closed native targets, source/install archives and SBOM as one exact
cohort. Temporary build output is not release authority; a later build is
authoritative only after it is assembled, signed and verified as a new
content-addressed publication.

Verify the retained R3 closure with only its independently pinned public key:

```bash
python3 tools/component-release-bundle.py verify \
  artifacts/component-complete/releases/sha256-ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9 \
  --expected-public-key-hex \
  033212831d4f2022bce8bc70e8f4d7d970b41e1d32a35a207dd0d7731db9352a
```

## Admit and serve a sealed graph

The policy-neutral launcher syntax is:

```bash
# One-time initialization: persist immutable operator capacity and the exact
# graph digest trusted for first bootstrap.
cargo run --locked --manifest-path kernel/Cargo.toml \
  --bin wasm-biotic-kernel -- \
  init PATH_TO_MECHANISM_STATE TRUSTED_MANIFEST_SHA256 \
  CERTIFIER_PUBLIC_KEY_HEX kernel/operator-config.example.json

# Verify, store and instantiate an inactive candidate without switching it.
cargo run --locked --manifest-path kernel/Cargo.toml \
  --bin wasm-biotic-kernel -- \
  admit PATH_TO_GRAPH_PACKAGE PATH_TO_MECHANISM_STATE

# Bootstrap or boot the active graph, then process one typed JSON ingress
# envelope per stdin line and emit one typed JSON result per stdout line.
cargo run --locked --manifest-path kernel/Cargo.toml \
  --bin wasm-biotic-kernel -- \
  serve PATH_TO_ACTIVE_GRAPH_PACKAGE PATH_TO_MECHANISM_STATE
```

`init` must happen before either other command. It records the operator-reviewed
generic mechanism ceilings, opaque transaction namespaces and exact manifest
trusted for first bootstrap. Omitting the optional config uses safe defaults
with no transaction namespaces; the current graph therefore uses the explicit
canonical example config. `admit` may verify and store another inactive
candidate, but first `serve` rejects a package whose manifest is not the
immutable bootstrap digest.

`serve` is a generic stdin/stdout transport. Route meaning and response policy
remain in the `factory-control` component. After bootstrap, the launcher
verifies that the supplied package is the durable active manifest, reloads a
newly activated verified graph, and retains a verified last-known-good graph
for boot failure.

The R3 admission evidence uses a canonical operator-capacity document and the
exact incumbent and successor packages named above. The production kernel
admits both signed closures, boots the incumbent, transfers graph-qualified
activation ownership to the successor and hands it back on rollback. The
component boundary probe and HTTP request/response meaning remain
component-owned; the launcher exposes only typed ingress and generic bounded
transport.

Verify the standalone kernel independently with:

```bash
CARGO_TARGET_DIR=/tmp/wasmbiotic-kernel-target \
./scripts/verify.sh kernel
```

## Transitional native reference oracle

The repository root package, `aiaf-v1`, contains the mature native control
plane, workers and capability services developed before the component-complete
boundary was made normative. It remains valuable for fixtures, compatibility,
behavioural comparison and historical evidence. It is not the production
factory.

Its operator binary is deliberately excluded from the default build. Invoke it
only when intentionally running the transitional oracle:

```bash
CARGO_TARGET_DIR=/tmp/aiaf-v1-target \
cargo run --locked --features transitional-native-reference \
  --bin aiaf-v1-runner -- list-scenarios
```

Only `aiaf-v1-runner` is feature-gated. The root library compiles normally
because tests use it as the behavioural oracle and the release packager uses
its offline graph validator. That build-time dependency is not linked into the
standalone production kernel.

Nothing launched through `aiaf-v1-runner` is evidence that the canonical
component factory is component-complete. The production kernel does not link
that binary or its native domain implementations. Build-time graph validation
may use host tooling outside the factory; such tools are not reachable from a
launched graph.

## Claim boundary

The architectural invariant, historical release records, and active operational
scope remain strictly separate:

| Question | Current answer |
| --- | --- |
| Is the intended production workload a digest-bound component graph? | **Yes.** The contract, WIT, component sources, release definition and standalone kernel encode that architecture. |
| Is the native domain runtime the final architecture? | **No.** It is a transitional oracle; its `aiaf-v1-runner` binary is feature-gated. |
| Have exact incumbent and successor graphs executed successfully? | **Yes.** Incumbent `sha256:ef9c8a...` and successor `sha256:f98f2f...` completed substantive source-change cycles across graph-qualified activation, rollback and restart, and `R6`–`R20` extend this across 24- and 25-node self-hosting cohorts. |
| Is authority isolated per component consumer? | **Yes.** R4 seals 22 principals and 34 content-derived import aliases (`25` principals and `39` aliases in the `R13`–`R20` self-hosting graph); production and independent substrates pass the isolation campaigns. |
| Does the exact bounded path satisfy the “only run components” architecture invariant? | **Yes.** Components own roles, services, workflow, synthesis and policy; native code exposes and enforces only the eight generic WIT mechanisms. |
| Is the formal aggregate `component_complete_claim` true? | **Yes, for the exact R4 release.** The final aggregate joins the threshold-signed publication, pre-publication matrix, negatives and fresh recovery with R4-C0 through R4-C7 `pass` (`external_north_star_claim: false` on that historical R4 record). |
| Does `#![no_std]` `compiler-tool` compile general multi-interface WIT components without `rustc` (`R20`)? | **Yes.** `ProgramIrV3` / `compiler-tool.wasm` parses WIT packages, computes recursive Canonical ABI layouts (`<= 16` direct & `> 16` indirect ABIs), and emits valid Component Model `.wasm` binaries inside Wasm. |
| Is the 3-Act Project Biotic Genesis experiment (`R21`–`R23`) closed across multi-component foundry synthesis, `13/25` warrant-governed self-replacement, and air-gapped cross-host verification? | **Yes (`biotic-genesis-decision.json` `sha256:782a86ea...`, `status: "closed"`, `24/24` Wasm tamper controls).** Proven across 3 physical hosts (`bobs-mac-mini` + `jacobs-macbook-air` `aarch64-apple-darwin` → `lo`-only air-gapped `navillus` `x86_64-unknown-linux-gnu`) with `external_qualification_claimed: false` (physical host/architecture/air-gap separation, not multi-organization human key custody). |
| Is the operational North Star (`R5`) closed for the bounded local-first factory? | **Yes (`operational_decision: "closed"`).** Live OpenRouter HTTPS proposals, cross-host 2PC `tlsn` MPC-TLS provenance, GHCR OCI v2 + GitHub Releases resolution, Wasm Ed25519 `closure-evaluator`, and `16/16` tamper controls are verified under operator governance. |
| Does Wasm-Biotic claim arbitrary Rust/Cargo builds inside the graph, unrestricted repo editing, general internet access, or public multi-factory federation? | **No.** All synthesis runs over typed in-Wasm IRs (`GenomeIrV2`, `StateMachineIrV1`, `ProgramIrV3`), network egress is restricted to signed `http-transport` constraints, and federation posture remains `bounded_local_first_no_public_federation`. |

## Transitional-oracle validation lineage (retained)

The facts below are retained because they are evidence-bound history for the
transitional native oracle, whose operator runner is feature-gated. They are
not production component-graph results.

The immutable R8 reference point is
[`artifacts/baseline/2026-07-31/m5-m7-hardened-detached-clean-evidence.json`](artifacts/baseline/2026-07-31/m5-m7-hardened-detached-clean-evidence.json),
synthetic commit `3204a1a60c289be98b2b77ac78c6451fbccc2159`, tree
`28de5fa7fece9d2ecf18ae242da84bedbec32ce0`. It recorded 967 tests and a
`NotYet` decision for that exact historical tree. The reserved R9 path is
`artifacts/baseline/2026-08-01/m5-m7-accounting-hardened-detached-clean-evidence.json`;
current-candidate validation remains conditional on that record existing and
validating. Neither record is component-factory release evidence.

The validation attempts keep reports, inferences and results distinct:

- R4, commit `c79c255ebfe48d3540adcccf37731ef3e41b16a7`, had two later
  individual passes that were operator-reported, reused a post-run target and
  were not evidence-bound. Their location supports a contention inference; it
  does not prove one.
- R5, commit `e5dbcfc385d99b8f870bfc75082f1ab28f0d9d73`, is an interrupted,
  non-authoritative attempt. The operator reported that the transcript
  invocation was attempted. Retained evidence has the invocation argv and
  empty stdout/stderr, but no start, exit, or terminal metadata. It does not
  independently establish that nested Cargo started; no canonical result
  exists.
- R6, commit `d84b491b48d96438cf3b8d8a3e60aed8664ca573`, passed five focused
  checks and was stopped during manifest preflight. It has no canonical result.
- R7, commit `eb3858f21024ab1363f224e844e63a0c64c2624a`, observed Cargo stdout
  at or above 33,561,477 bytes and combined output at or above 33,569,491
  bytes, beyond the 33,554,432-byte caps. It retained no transcript, Cargo
  exit, terminal summary, test count or cause. Later diagnostic runs are not
  evidence-bound and do not identify its cause. The repair retains no raw
  output, only an untrusted and possibly incomplete bounded hint; a fresh
  canonical run remains required.

One exact M6 diagnostic later passed in 1,473.39 seconds with 230 bytes of
stdout and no competing harness observed at 23 checkpoints sampled during the
run. An earlier process-wide file-limit attempt was an instrumentation
non-result. These observations were not evidence-bound.

A separate operator-observed stress run found that parallel M6 fixtures could
cross Bobs-mini's 256-descriptor soft limit. It is not evidence-bound here and
is not release evidence; it motivated a test-harness concurrency cap, not a
production capability claim.

## Repository layout

```text
wasm-biotic/
  wit/wasm-biotic/              # frozen versioned Component Model WIT contracts
  contracts/component-complete/ # semantic map, native TCB rules & R1-R19 contracts
  components/                   # #![no_std] Wasm component implementations (25 nodes)
  kernel/                       # standalone 8-interface policy-neutral Rust substrate
  tools/component-graph-package/# deterministic release packager & qualification gates
  tools/independent-substrate/  # independent lineage & warrant verifier
  artifacts/component-complete/ # signed R4 index + retained R5-R23 proof dossiers
  notes/ROADMAP.md              # release status authority & milestone ledger
  reference-docs/               # Core Principles, North Star, Literature Review & design docs
  Cargo.toml, src/, tests/      # transitional native reference oracle (aiaf-v1) & fixtures
```

## Key documents

- **First-Time Orientation & Principles:**
  - [**Live Interactive Observatory**](https://jacobrsullivan.github.io/wasm-biotic/?s=gh) — interactive 25-node component explorer, capability membranes, and 3-Act Biotic Genesis tracker
  - [`reference-docs/Wasm-Biotic-Core-Principles.md`](reference-docs/Wasm-Biotic-Core-Principles.md) — the five core architectural principles
  - [`reference-docs/Wasm-Biotic-North-Star.md`](reference-docs/Wasm-Biotic-North-Star.md) — canonical North Star statement and four horizons
  - [`reference-docs/Wasm-Biotic-Literature-Review.md`](reference-docs/Wasm-Biotic-Literature-Review.md) — academic & systems research survey
- **Normative Authorities & Contracts:**
  - [`notes/ROADMAP.md`](notes/ROADMAP.md) — authoritative milestone status (`R0`–`R23`) and separate claims table
  - [`notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md`](notes/SUBPLAN-BIOTIC-GENESIS-3ACT.md) — engineering subplan & verified record for the 3-Act Biotic Genesis flagship experiment (`R21`–`R23`)
  - [`notes/R4-SOURCE-BASELINE.md`](notes/R4-SOURCE-BASELINE.md) — exact signed source import, external vendor closure, and clean-checkout verification model
  - [`contracts/component-complete/README.md`](contracts/component-complete/README.md) — normative component ownership and capability inventory
  - [`contracts/component-complete/NATIVE_TCB.md`](contracts/component-complete/NATIVE_TCB.md) — allowed and forbidden native responsibilities
  - [`contracts/component-complete/CONFORMANCE.md`](contracts/component-complete/CONFORMANCE.md) — mandatory claim gates
- **Code & Release Entry Points:**
  - [`wit/wasm-biotic/`](wit/wasm-biotic/) — exact WIT package
  - [`kernel/README.md`](kernel/README.md) — standalone kernel operation
  - [`tools/component-graph-package/README.md`](tools/component-graph-package/README.md) — release packaging workflow
  - [`artifacts/component-complete/r4-releases/`](artifacts/component-complete/r4-releases/) — compact Git-resident index for the signed R4 publication

Historical material under `reference-docs/` remains design and research lineage;
[`notes/ROADMAP.md`](notes/ROADMAP.md) and [`contracts/component-complete/`](contracts/component-complete/README.md)
remain the normative status and contract authorities.

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
