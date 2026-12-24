# Wasm-Biotic Roadmap

- **Status authority:** this file
- **Last reviewed:** 2026-12-23
- **Current completed phase:** R4 — reproducible multi-platform release and key governance; **R5** — External Operational North Star (`operational_decision: "closed"`); **R6–R10** — Horizon A Architectural Self-Hosting North Star (*"Wasm-Biotic creating Wasm-Biotic"*, $G_0 \to G_1 \to G_2$) closed; **R11–R15** — Horizon C Wider In-Wasm Synthesis & Closed-Loop Live Evolution ($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$) closed; **R16–R19** — Horizon D Multi-Function Dynamic-Heap Synthesis, Rotation-Resilient CA/CT Egress & Capability-Attenuated Delegated Self-Certification ($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ with offline root retired post-$G_0$) closed; **R20** — General Multi-Interface WIT Component Model compilation in `#![no_std]` `ProgramIrV3` / `compiler-tool` closed; **R21 (Biotic Genesis Act I)** — Zero-Toolchain Multi-Component Software Foundry (`compose_wit_component_dag_v2` + live CA/CT OpenRouter multi-turn CEGIS synthesis & in-Wasm composition of unseen 3-component `biotic:sentinel-grid@1.0.0`) closed; **R22 (Biotic Genesis Act II)** — *"Ship of Theseus"* Warrant-Governed Multi-Organ Self-Replacement ($G_0 \to G_6$, `13/25` = `52.0%` zero-`rustc` majority including all 6 workers & 4 services, `-86.68%` 13-organ byte shrinkage, `simplex-sentinel` Byzantine rollback, and $G_6$ umbilical network severance) closed; **R23 (Biotic Genesis Act III & 3-Act Finale)** — Cross-Host 2PC `tlsn` MPC-TLS Notarized Synthesis (`bobs-mac-mini` ↔ `jacobs-macbook-air`, `0` secret bytes disclosed) → OS-Kernel-Enforced Air-Gapped Linux `x86_64` (`navillus`, `lo`-only) Lineage Verification, Crash/Reopen Recovery, Cross-Arch Execution Parity, `#![no_std]` Wasm Closure Evaluation (`status: "closed"`), & `24/24` Wasm Tamper Matrix closed
- **Next phase:** None currently scheduled — `R0` through `R23` and the 3-Act Project Biotic Genesis Flagship Experiment (`R21`–`R23`) are closed for the bounded local-first factory scope
- **Architecture invariant:** **Satisfied for the exact R4 release, R5 qualification cohort, R6–R10 self-hosting $G_0 \to G_1 \to G_2$ lineage, R11–R15 Horizon C 25-node $G_0 \to G_3$ lineage, R16–R19 Horizon D autonomous self-certified 25-node $G_0 \to G_3$ lineage, R20 25-node multi-interface WIT synthesis cohort, R21 zero-toolchain multi-component foundry cohort, R22 25-node $G_0 \to G_6$ (`13/25` zero-`rustc`) Ship of Theseus lineage, and R23 3-host / 2-architecture air-gapped Biotic Genesis 3-Act closure cohort**
- **Formal aggregate `component_complete_claim`:** `true` for the exact signed
  R4 closure; the signed publication and final aggregate are the identity
  authorities
- **Architectural self-hosting North Star (`R6`–`R10`, Horizon A):** **Closed** for the verified 24-component $G_0 \to G_1 \to G_2$ generational lineage (`wasm-biotic.architectural-north-star-decision.v1` `sha256:e463546e2166400eff823518fd41f8039d89f7c21eeb0bc3da8c4b85dcbdaa3a`, `status: "closed"`, `external_qualification_claimed: false`)
- **Wider in-Wasm synthesis & closed-loop live evolution (`R11`–`R15`, Horizon C):** **Closed** for the verified 25-component, 39-alias $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ generational lineage (`wasm-biotic.horizon-c-live-synthesis-decision.v1` `sha256:2c3d8ddb1717a1b15184f1ff4829fadb92707d647b036bf0d79db84220a81fce`, `status: "closed"`, `external_qualification_claimed: false`)
- **Multi-function dynamic-heap synthesis, CA/CT egress & delegated self-certification (`R16`–`R19`, Horizon D):** **Closed** for the verified autonomous self-certified 25-component $G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$ lineage (`wasm-biotic.horizon-d-decision.v1` `sha256:d9fa78a66b1c5303e0ea4ff535a74905acfcf79c9da09de639505cab0f829c15`, `status: "closed"`, `external_qualification_claimed: false`)
- **General multi-interface WIT Component Model compilation (`R20`, widened `ProgramIrV3` / `compiler-tool`):** **Closed** (`r20-multi-interface-wit-qualification.json` `sha256:9653cf5b70e1c6a9a90c0e6a3fd3fc6dabe30b03371e87b18421532f665412e4`; zero-`rustc`, zero-`wasm-tools` `#![no_std]` multi-interface WIT compilation inside `compiler-tool.wasm` `sha256:53a1aaa7...`, verified across 4 multi-interface worlds in Wasmtime v43.0.1 and a live 25-node `wasm-biotic-kernel` 6-worker factory job `sha256:f9166040...`)
- **Zero-Toolchain Multi-Component Software Foundry (`R21`, Project Biotic Genesis Act I):** **Closed** (`r21-foundry-evidence.json` `sha256:205eedd80dd6ce1f526c6167ce4953fbe3781aafb3934094ebfe437cfbbf2746`; `#![no_std]` general custom-`.wit` multi-component DAG linker `compose_wit_component_dag_v2` in `compiler-tool.wasm` `sha256:1ef23da5...` + live TLS 1.3 CA/CT OpenRouter multi-turn CEGIS synthesizing and composing unseen 3-component `biotic:sentinel-grid@1.0.0` into `sha256:9e1d8bee...` [`25,546` B] with `0` `rustc`, `0` `wasm-tools compose`, `0` bytes of linear-memory growth across `128` Wasmtime calls, `0`-network credential-free replay, and `0` secret/holdout leakage)
- ***"Ship of Theseus"* Warrant-Governed Multi-Organ Self-Replacement (`R22`, Project Biotic Genesis Act II):** **Closed** (`r22-ship-of-theseus-lineage.json` `sha256:bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100`; offline root Ed25519 key permanently destroyed after $G_0$ `sha256:d12defbb...` under one `DelegatedCertifierWarrantV1` `sha256:daf93733...`; `13 / 25` [`52.0%`] of the 25-node factory—100% of all 6 dual-export specialist workers, 4 capability services, `supervisor-reducer`, `state-migration`, and `admitted-tool-probe`—replaced in `#![no_std]` `compiler-tool.wasm` with `0` `rustc` and `0` `wasm-tools`, shrinking the 13 replaced organs by `-86.68%` [`4,050,769` → `539,496` B], surviving mid-run TLS 1.3 leaf rotation and a Byzantine `scheduling-service` canary rolled back atomically by `simplex-sentinel` with `0` lost jobs, and severing external HTTP authority in cold-rebooted $G_6$ `sha256:a705f817...` verified by `wasm-biotic-independent-substrate verify-lineage`)
- **Cross-Host 2PC `tlsn` MPC-TLS Progenitor → Air-Gapped Linux `x86_64` Evolution & 3-Act Closure (`R23`, Project Biotic Genesis Act III & Finale):** **Closed** (`r23-cross-host-evidence.json` `sha256:49cbe30e06fff1db3986c7355c339bd504d613a9d9cf617d625eb629ddd66ee6`, `biotic-genesis-decision.json` `sha256:782a86eaedad5bdf7a34b26363a9067eddd43a58264721dad39fac7cd03de939` [canonical `sha256:953f1d6a...`], `negative-controls-24.json` `sha256:94fcc1cb3454754d3b17553dc14fa4b74e4d6899aaac1773286459fe88c48bd7`; live 2-party `tlsn` `v0.1.0-beta.1` MPC-TLS OpenRouter synthesis across `bobs-mac-mini` and `jacobs-macbook-air` with `Authorization` redacted inside MPC and `0` secret bytes disclosed, compiling `notarized-beacon.wasm` `sha256:77763dd4...` [`5,879` B] in `#![no_std]` `compiler-tool.wasm`; signed `[G0..G6]` lineage `G6` `sha256:c4be7eb2...` verified, migrated, crash-reopened, and executed offline inside `docker --network=none` [`lo`-only, `0` external NICs, `0` toolchain] on `navillus` `x86_64-unknown-linux-gnu` with bit-exact `arm64` == `x86_64` parity and `24/24` fail-closed `#![no_std]` `closure-evaluator.wasm` tamper rejections, `external_qualification_claimed: false`)
- **External operational North Star (`R5`, Horizon B):** **Closed** (`operational_decision: "closed"`; `R5-C0` through `R5-C3`, cross-host 2PC `tlsn` MPC-TLS witness, GHCR OCI v2 + GitHub Releases distribution, `#![no_std]` Wasm `closure-evaluator` Ed25519 evaluation, and 16-case Wasm tamper matrix verified and closed under operator governance)
- **Production workload model:** WebAssembly Component Model only
- **Native `aiaf-v1` implementation:** transitional behavioural oracle only

<!-- wasm-biotic.active-truth.v1:begin -->
{"schema":"wasm-biotic.active-truth.v1","operational_decision":"closed","historical_phase04_scope":"historical_record_completeness_only","historical_lineage_decision":"closed","federation_posture":"bounded_local_first_no_public_federation","roadmap_status_authority":"notes/ROADMAP.md","claim_catalog_version":"1.0.0","claim_catalog_digest":"sha256:0e97558e40d96a173fcc06fcbae0a009d2d18ede62ddee4076ce3923aaa3058e"}
<!-- wasm-biotic.active-truth.v1:end -->

## 1. The decision

The project rule is literal:

> A Wasm-Biotic factory is a versioned, content-addressed graph of Wasm
> components. Its native substrate may instantiate, meter, persist,
> communicate and enforce declared capabilities, but may not implement factory
> roles, services, workflows or policy.

R4 is the current completed release baseline for that rule. It freezes and
publishes the same bounded incumbent and successor component graphs established
by R3, now as a reproducible two-platform delivery. Each graph has 22 admitted
Component Model nodes, 22 independently derived consumer principals and 34
unique content-derived host aliases. One pure principal has no host alias and
therefore no substrate authority.

Factory control, supervision, six workers, seven capability-service families,
exchange, migration, evolution, closure and API meaning execute in components.
The native kernel supplies eight generic mechanisms. It does not contain a
reachable native factory role, capability service, workflow or policy fallback.

R4 retains R3's bounded transport and R2's closure of R1's graph-union
authority limitation. Host authority is selected by the exact per-consumer
alias linked before guest
execution. Component payload fields and legacy request metadata cannot choose a
principal or widen callable authority.

The retained R3 profile enables one content-derived `http-transport` alias for
the `exchange-service` component. A separately signed constraint fixes the exact
origin, paths, DNS rule, TLS peer, methods, visible headers, byte/time/
concurrency limits, redirect denial and credential placement. The operator may
disable or narrow those limits; it cannot widen them. Native code transports
opaque bytes and preserves a durable single-dispatch fact. Components retain
provider choice, request construction, response meaning, accounting, retry,
fallback and workflow policy.

R4 changes how that bounded factory is built, governed, distributed and
recovered; it does not move factory meaning into native code or add a broader
workload. The exact source closure and vendor closure produce deterministic
source and component archives. The components reproduce on separate physical
Macs. The native substrate is closed for `aarch64-apple-darwin` and
`x86_64-unknown-linux-gnu`, with the arm64 executable reproduced on separate
physical Macs. A public install, SBOM, negative controls and public-key-only
lifecycle cover bootstrap, inactive successor admission, upgrade and rollback.

The governance policy requires 2 of 3 generation-1 signatures and supports a
separately pinned package-certifier leaf key. That is threshold-signature
mechanics, not evidence that three different people or organisations held the
keys. Likewise, the durable copy on Bobs Mini is operator custody, not
independent external or human custody, and the signed content-addressed
publication is an operator publication artifact, not a remote registry.

## 2. Five claims that must stay separate

| Claim | Current answer | Meaning |
| --- | --- | --- |
| Does the bounded execution path obey “only run Wasm-Biotic components”? | **Yes** | Factory semantics execute in admitted components; native code provides only the declared generic substrate. |
| Is the formal aggregate `component_complete_claim` released? | **Yes, for the exact R4 cohort** | The signed publication and post-publication aggregate close R4-C0 through R4-C7 for one exact source, graph, target and evidence cohort. |
| Is the architectural self-hosting North Star (`R6`–`R10`, Horizon A) closed? | **Yes, for the $G_0 \to G_1 \to G_2$ self-hosting cohort** | In-Wasm Typed-DAG → `.wasm` synthesis, epoch macromolecule learning, pure-cell boundary fusion, R5-bound zero-import distillation, epoch-pinned Simplex Sentinel rollback, and $G_0 \to G_1 \to G_2$ self-hosting closure are verified on the unmodified 8-interface native TCB (`external_qualification_claimed: false`). |
| Is Horizon C wider in-Wasm synthesis & closed-loop live evolution (`R11`–`R15`) closed? | **Yes, for the 25-node $G_0 \to G_3$ live synthesis cohort** | Zero-`rustc` `#![no_std]` Canonical ABI linear-memory synthesis (`GenomeIrV2`), zero-`rustc` stateful WIT control-plane synthesis (`StateMachineIrV1`), `#![no_std]` 25-node / 39-alias in-Wasm graph composition (`compiler-tool`), multi-turn live OpenRouter TLS 1.3 CEGIS with capability-walled holdout redaction, and 4-epoch V2 macromolecule progressive zero-import assimilation ($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$) are verified on the unmodified 8-interface native TCB (`external_qualification_claimed: false`). |
| Is Horizon D multi-function dynamic-heap synthesis, CA/CT egress & delegated self-certification (`R16`–`R19`) closed? | **Yes, for the autonomous self-certified 25-node $G_0 \to G_3$ cohort** | Zero-`rustc` `#![no_std]` multi-function imperative & `memory.grow` dynamic-heap synthesis (`ProgramIrV3`: `Vec<i32>` + FNV-1a `HashMap<Slice, i32>`), CA-chain SPKI + RFC 6962 embedded CT-SCT `http-transport` v2 egress across leaf certificate rotation and `0`-leaf-pin live OpenRouter CDN synthesis, and capability-attenuated in-Wasm `SignedReleaseCertificationV2` under one offline-signed `DelegatedCertifierWarrantV1` (offline root private key retired post-$G_0$, `18/18` negative controls) are verified on the 8-interface native TCB `sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d` (`external_qualification_claimed: false`). |
| Does `ProgramIrV3` / `compiler-tool` compile general multi-interface WIT components (`R20`)? | **Yes — Closed (`r20-multi-interface-wit-qualification.json` `sha256:9653cf5b...`)** | Pure `#![no_std]` WIT lexer/parser, transitive `use` closure, recursive Canonical ABI engine (`<= 16` direct register & `> 16` indirect pointer ABIs, `37` flat params on `capability-request`, variant `join(I32, I64) = I64`), and parametric nested export-shim W3C Component Model assembly compile multi-import / multi-export / multi-method factory and custom `.wit` worlds inside `compiler-tool.wasm` (`0` `rustc`, `0` `wasm-tools`), verified in Wasmtime v43.0.1 and a live 25-node `wasm-biotic-kernel` 6-worker factory job (`sha256:f9166040...`). |
| Can a booted 25-node factory synthesize and link an unseen multi-component custom-`.wit` application in `#![no_std]` Wasm (`R21`, Biotic Genesis Act I)? | **Yes — Closed (`r21-foundry-evidence.json` `sha256:205eedd8...`)** | Booted 25-node `G0` (`sha256:3bf61753...`) synthesizes all 3 components of unseen `biotic:sentinel-grid@1.0.0` (`anomaly-policy` `sha256:fefd9c47...` in 4 CEGIS turns, `audit-vault` `sha256:fed5663f...` in 1 turn, `ingest-gateway` `sha256:8b4ccf77...` in 1 turn) over CA/CT-pinned TLS 1.3 OpenRouter egress (`0` leaf pins, `2` CT logs) with capability-walled `S3` holdouts (`0` holdout bytes leaked), links them inside `#![no_std]` `compiler-tool.wasm` (`wasm-biotic.compose-custom-wit-graph.v2`) into `sha256:9e1d8bee...` (`25,546` B, `0` `rustc`, `0` `wasm-tools compose`), executes `128` Wasmtime v43.0.1 calls with `0` bytes memory drift (`786,432` → `786,432` B), and replays all 3 envelopes cold with `0` network calls. |
| Can a booted 25-node factory replace a majority (`13/25` = `52%`) of its own workers, services, and control plane under a capability-attenuated warrant after destroying the offline root private key (`R22`, Biotic Genesis Act II)? | **Yes — Closed (`r22-ship-of-theseus-lineage.json` `sha256:bc33d95f...`)** | Offline root Ed25519 key permanently destroyed after $G_0$ (`sha256:d12defbb...`) under `DelegatedCertifierWarrantV1` (`sha256:daf93733...`); across $G_0 \to G_1 \to G_2 \to G_3 \to (G_{\text{fault}} \to G_3) \to G_5 \to G_6$, the factory synthesizes 100% of all 6 dual-export specialist workers, 4 capability services (`scheduling`, `build`, `validation`, `review`), `supervisor-reducer`, `state-migration`, and `admitted-tool-probe` in `#![no_std]` `compiler-tool.wasm` (`0` `rustc`, `0` `wasm-tools`, `-86.68%` 13-organ byte shrinkage from `4,050,769` to `539,496` B), proves mid-run TLS 1.3 leaf rotation (`Leaf_A -> Leaf_B`), atomically rolls back Byzantine `scheduling-service` ($G_{\text{fault}}$ `sha256:f0b7672b...`) to $G_3$ (`sha256:7a446a29...`) via `simplex-sentinel` with `0` lost jobs, severs external HTTP in cold-rebooted $G_6$ (`sha256:a705f817...`), and verifies `[G0, G1, G2, G3, G5, G6]` in `wasm-biotic-independent-substrate verify-lineage`. |
| Can a cross-host 2PC `tlsn` MPC-TLS notarized synthesis session and signed `[G0..G6]` self-replaced lineage be ingested, verified, crash-recovered, and closed in `#![no_std]` Wasm on an OS-air-gapped `x86_64` Linux host (`R23`, Biotic Genesis Act III & 3-Act Finale)? | **Yes — Closed (`biotic-genesis-decision.json` `sha256:782a86ea...`, `24/24` Wasm tamper rejections `sha256:94fcc1cb...`)** | Live 2-host `tlsn` (`v0.1.0-beta.1`) MPC-TLS OpenRouter synthesis (`bobs-mac-mini` Prover ↔ `jacobs-macbook-air` Notary/Witness `cfbc75b9...`, `Authorization` redacted in MPC, `0` secret bytes disclosed, presentation `sha256:ac4e8455...`) compiles `notarized-beacon.wasm` (`sha256:77763dd4...`, `5,879` B) in `#![no_std]` `compiler-tool.wasm`; inside `docker --network=none` (`lo`-only, `0` external NICs, `0` toolchain, `http-transport` disabled from birth) on `navillus` (`x86_64-unknown-linux-gnu`), `wasm-biotic-independent-substrate` verifies `[G0, G1, G2, G3, G5, G6]` (`G6` `sha256:c4be7eb2...`), 5-hop `state-migration` + mid-handoff process crash & cold disk reopen preserves `0` lost jobs, offline 6-worker `G6` + `sentinel-grid` + `notarized-beacon` prove bit-exact `arm64` == `x86_64` parity, and `#![no_std]` `closure-evaluator.wasm` (`sha256:28550fbd...`) evaluates `biotic-genesis-dossier.json` (`sha256:02781090...`) to `status: "closed"` (`external_qualification_claimed: false`) with `24/24` fail-closed tamper rejections byte-identical across `x86_64` and `arm64`. |
| Is the broader external North Star (`R5`, Horizon B) operationally closed? | **Yes — Closed (`operational_decision: "closed"`)** | Live OpenRouter Wasm exchange, cross-host 2PC `tlsn` MPC-TLS provenance, public GHCR OCI v2 + GitHub Releases resolution, `#![no_std]` Wasm Ed25519 `closure-evaluator`, and 16/16 negative controls are verified and closed under operator governance (bounded local-first scope; optional third-party human counter-signature packet retained under `artifacts/component-complete/r5-qualification/ceremony/`). |

The formal claim attaches only to the exact graphs, WIT package, principal
inventories, native TCB, substrate profile, two closed targets and evidence
below. It is not a claim about every repository checkout or future profile.

The external North Star is deliberately stricter and broader. Component
completeness cannot manufacture external facts that have not happened.

## 3. Current R4 release

R4 freezes the exact R3 incumbent/successor graph pair and adds a reproducible,
governed release envelope around it. The signed publication and
post-publication aggregate identities below are final. The Bobs custody tree
was moved into its absent digest-named path atomically, without overwriting the
mutable development worktree, and the complete public verification set passed
again from that final path.

| Item | Exact identity or result |
| --- | --- |
| Signed publication root | `sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12` |
| Publication root document / claim | `sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12` / `sha256:fbe0d53a4ea75aec14961ae730b3e8dc94ebc2e1767f1f16e8d78f2eea8fec98` |
| Final post-publication aggregate | `sha256:60a8cd54195e479f766c03cf5ecae4418e1f20b7ba895727273e46862fa975ae`; independently verified under Python 3.9 and 3.14; R4-C0 through R4-C7 pass; blockers empty; no private-key dependency |
| Durable Bobs operator-custody path | `/Users/bob/Developer/wasm-biotic-releases/sha256-659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12` |
| Source-snapshot manifest | `sha256:db64731d0e461bf3e146e30702c45fff9547f3ba9fb89f73385b8b15471e2716` |
| Source / vendored dependency closure | `sha256:ac60f6c97fa48db7243cdd96faf18b5c8feec42caf86b8191c408dc609e68833` / `sha256:5d8b016343d75fc42088cca3fa5ac7b26f9ee85b27e049dcaaf72ed3f7789bc9` |
| Deterministic source archive | `sha256:50b96f7d1c62825d0405c30557a8c813db34b6dac33e0b9c86ba1727278d40c7`; independently emitted by Python 3.9 and 3.14; 29,896 entries |
| Component release archive / reproduced component set | `sha256:b009fcd4f0fc098dc8cf43c0011f416a08a44ca9446b49831a5b1d85767791f0` / `sha256:deb8f0df03d85f286239d8c01d106b962dd0dd9787e0b518d1c7a52ba74c908d`; exact 22-node pair |
| Component witness reports | Jacob's MacBook Pro `sha256:051309111901f55fa583cf31574bbe5654215203cb7fe4f7c2a1cf0ffed6df28`; Bobs Mini `sha256:aaed26520c3c777b5f09a16418d82f62f2a92a676c4b0bed2c65d658d7efa333` |
| Deterministic install archive | `sha256:71dcac03c222bcf07dafc110d0754d41f6b74fe5d6b9fc0be84972faf6c110e7` |
| SPDX SBOM / exact coverage report | `sha256:9fa6f2f6d7b3f4f7c2ee3a08bdeee2d574ff003c4b4f86f37960ab9261b84ca1` / `sha256:efc4bff0573c5225ec8a96044e926ba3c5b7057c51f9fdd6fac5b67245ba47b4` |
| Incumbent / successor graph manifest | `sha256:ef9c8aac3b08848d3df56d069df0df405251786e4afb3dd95e1098dd08195eb4` / `sha256:f98f2f8b6be93e3d9342472a54c08ffa7e976d49a796e8f300a116650d6bbebd` |
| Component-complete contract / native TCB inventory | `sha256:6eff98aedd7d0047d6abe55b9d60d5bbabaa00b733e8df13d3a0fc3de9c96857` / `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0` |
| Linux kernel / public lifecycle runner | `sha256:acec1a22242a29cc29f4a1f15cc87075c069141ad556379068297ec9883e3b53` / `sha256:3b5d20e5758beef40e38e19673f23ac4ea5bffc3fcfd2f4a37151cb1c6442f5f`; `x86_64-unknown-linux-gnu` |
| Arm64 kernel / public lifecycle runner | `sha256:e89b932d8a39d6fceb2b2495e077172e233e8bdaaeeb1f118a47be2608e98ece` / `sha256:3e0cbb54d90b03dc44f93a8f2c87066dfc6e0a2b8323591661a0261ab8440cdd`; `aarch64-apple-darwin` |
| Native witness reports | Jacob's MacBook Pro `sha256:67c864101b6cde1b82cf8ff53b8bb747011e81bbe02cb23ae34af8b754547464`; Bobs Mini `sha256:4b620fcb56c0762620d87c4a9422b3519f3de9b6dbdf4179dd508a76d1635fd9`; `navillus` Linux `sha256:b0b37e5b964664e9cbf4db96882f8b5cc1b4bdcc68c47749a8d4cb03d631e0f2` |
| Package-certifier leaf key identity | `sha256:7bbbb6a94cb24edf5ccbaa34129598698deaf3aa5115130abb85602ab68f3014`; raw key `033212831d4f2022bce8bc70e8f4d7d970b41e1d32a35a207dd0d7731db9352a` |
| Operator-capacity document | `sha256:f6e5ff0abb5e32a4fdc39f63a6c443f0bfe73f63ed2dcf820a5c29fb4b0bf6b8` |
| Governance policy / ceremony manifest / report | `sha256:f14378e9ec55233a0fe1519e566605f65be586479c97758724460a267680ed3f` / `sha256:578239199e3006f1534811cc1042614532db909b94cf57fb167c4a7fcfb186d1` / `sha256:e19747f3100b9d8c64ddf558b946454af292c34d81d8bf125b7682d0b18cfd25`; generation 1 requires 2 of 3 valid release-domain signatures |
| Public install lifecycle | `sha256:273ad23971cd12fd9974698dd645eb63ddcfefb71b20149e21cf1c56d8f4cb4d`; bootstrap, inactive successor admission, activation and rollback pass under the exact operator capacity |
| Pre-publication negative controls | `sha256:b9ac7e3aae6232c535d85c7272252b5ce819ced4a0b5d01521f47852ba071b0b`; `pass`; blockers empty |
| Pre-publication reproduction matrix | `sha256:bddb4e8520d6d30b3757504337dace9f6cd43304142b1572de205c84f35649e8`; independently reproduced; bounded component-complete claim true; external North Star false |
| Publication negative controls | `sha256:1ef51f0a9234dcbc533b553c5d802d4d70803e01aa724b5db75ede68044b0a07`; 10/10 mutations rejected; pristine publication verifies before and after |
| Fresh Bobs post-publication recovery / lifecycle | `sha256:08b7c9957ce51886c793ed623b7312e90834180b3ffeb1fc92fcd5426659aa2e` / `sha256:8b42a8a221e6ffd30bd6c949ae21d343fca9e39b1e757fa4c58b81240904565e`; canonical, public-only and pass |
| Independent publication audit | Exact 15-role object closure and two distinct, valid, non-revoked signatures satisfy the 2-of-3 policy; no retired root, private-key path or R4 governance secret is present |
| Signing-material retirement | Temporary R4 governance private keys were destroyed only after final Bobs verification; with them absent, ceremony `sha256:578239199e3006f1534811cc1042614532db909b94cf57fb167c4a7fcfb186d1`, publication, aggregate and byte-identical publication negatives all reverified |
| Reproduction and recovery hosts | Components: Jacob's MacBook Pro and Bobs Mini; native arm64: both Macs; native Linux: `navillus`; fresh public recovery and durable custody: Bobs Mini |
| Regression suite | 196/196 under Python 3.9 and 3.14 in the working source and again from a fresh extraction of the deterministic source archive |

The R4 claim is bounded. The multi-host reports prove exact bytes and declared
targets, not organisational independence. The governance threshold proves
signature-policy enforcement, not multi-person key custody. Bobs holds a
durable, verified operator copy, not third-party custody. The publication can
be copied and verified without private material, but it was not uploaded to or
resolved from a remote registry. These are R5 facts, not wording upgrades to R4.

### Retained exact R3 release

The exact runtime package pair retained by R4 was first released by R3:

| Item | Exact identity |
| --- | --- |
| Durable signed release root | [`sha256:ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9`](../artifacts/component-complete/releases/sha256-ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9/) |
| Signed claim manifest | `sha256:d4004e13e7e4b4bfdea4a77ad6a217e575a82df91af9b9c5dec156448bf74d74` |
| Claim signature document | `sha256:2205f7c6400c0ee3d7172a50116baac99fd42dcfe1c5c2ca00777b4131dc52f1` |
| Incumbent graph manifest | `sha256:ef9c8aac3b08848d3df56d069df0df405251786e4afb3dd95e1098dd08195eb4` |
| Successor graph manifest | `sha256:f98f2f8b6be93e3d9342472a54c08ffa7e976d49a796e8f300a116650d6bbebd` |
| Successor lineage | `previous_graph = sha256:ef9c8aac3b08848d3df56d069df0df405251786e4afb3dd95e1098dd08195eb4` |
| Compiled exchange component | `sha256:896c0760707a661933ad6f4af8c60e01a7cd6eb855545c586e161311d57c43f8` |
| HTTP transport constraint | `sha256:1c8129a9af4cd3fdd7d1a355de8f82182255d160ce65ddf2a6f499490f746bf8` |
| Native TCB inventory | `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0` |
| Optimized native executable | `sha256:4e5f138bed257dd644e9d7738d9679985552c2c6e988e997e36e2a8aa9337df9`; `aarch64-apple-darwin` |
| Native build attestation | `sha256:968ccf4bbd3dbb28c16178009398f12f883f570d2db353f5e0b74a458a5b3993` |
| Certifier key identity | `sha256:7bbbb6a94cb24edf5ccbaa34129598698deaf3aa5115130abb85602ab68f3014` |
| Pinned raw Ed25519 public key | `033212831d4f2022bce8bc70e8f4d7d970b41e1d32a35a207dd0d7731db9352a` |

The retained R3 signed aggregate manifest is authoritative for that historical
release root, public key, complete package/native/source/contract trees and
every R3 report digest.
This roadmap is deliberately outside the signed normative-contract tree, so it
can mirror the final root without making that identity circular.

R3's transport qualification uses an exact explicitly reviewed TLS peer. It
proves bounded destination and peer confinement, not general internet access or
a qualified live provider. `external_north_star_claim` remains `false`.

### Retained exact R2 release

| Item | Exact identity |
| --- | --- |
| Durable signed release root | [`sha256:0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52`](../artifacts/component-complete/releases/sha256-0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52/) |
| Signed claim manifest | `sha256:c951ebfb7a2f66a3644c548d2a2581d6188929f63975b242f5f3b727f80d04d7` |
| Claim signature document | `sha256:877a8a708adee53bec2c6af66e87887958516df0da2dcfc77a68c31be0d864f0` |
| Incumbent graph manifest | `sha256:0a5698fb0e22cdd9deb2b32e0bf8d3c23ec76cb3b2743c67e9f20a48a7fc943d` |
| Successor graph manifest | `sha256:75b4dc5de918865d0b73bb77fc32c41f30a0c3bbe2058ebb2c624bb58a11a2d7` |
| Successor lineage | `previous_graph = sha256:0a5698fb0e22cdd9deb2b32e0bf8d3c23ec76cb3b2743c67e9f20a48a7fc943d` |
| Raw root authority component | `sha256:037216740953a89d54da79d4d9e1f9058887881a5d8940b9bcf054ae506e1ccf` |
| Composed root executable | `sha256:1f68ce6d18315b89024df39307eff27391a36dc1e2a4b28af8dbb2c59dbd09ab` |
| WIT package | `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633` |
| R2 derivation descriptor | `sha256:dd64424e2021cdab3c8dfd6070995d163e1d3d6993234e0f01d0998c887eec82` |
| R2 substrate profile | `sha256:916cb55f0ce3623378854b974536d9f58a7ce489f0d41437f71ee7b4f5c92835` |
| Incumbent principal inventory | `sha256:4211d410fbc1a592d11c0b270d41157683f9f69abaa93960da1e09bef07462bf` |
| Successor principal inventory | `sha256:fdf426ed4d8ec1fbefbdc3b1cce681f0d8bd57d5f0b9c1f05bf9e966fecb693e` |
| Incumbent strict validation | `sha256:954f7179c2b342cdb374e09e67dd56a08c37d54d2a9c6b1a3c2844152ceeaf27` |
| Successor strict validation | `sha256:1eb47d89a45d4fc67b3a0f5440e3660ab0716ad67b77135e16a5e92eccd2e8bb` |
| Incumbent release certificate | `sha256:c468fe52a6ce7aa5b8ef5af1d2e155d783f4d2d308a2f60c262554e2edbcf768` |
| Successor release certificate | `sha256:7d27387f0b2583b87ca8a379ec68adf963bf42facf6d72bfc51bd5dd5d1bee75` |
| Native TCB inventory | `sha256:7d6ea4fb0e4c62084d645844c5f894f9be1eb453f6ab45bcfcecf7f52a2b01f3` |
| Native source closure | `sha256:bfb266dc2780cd143614bf16f4b16520f62d6e761e3b548c7152fcb5dfa57aba` |
| Optimized native executable | `sha256:fa6dc67649ba00421b7817909c5e5e0a7a487815c70c363ddde6a04f9f0d8944` |
| Native build attestation | `sha256:007f01d62b23423a4a24449052612735b75dc52b5d7fd49683f051a41c019237` |
| Component-complete contract | `sha256:ca64029f074420a0b7d1b1f36b75dc16e135a3e8ff27ca9b8e08781426ed3a75` |
| Certifier key identity | `sha256:9429f2f6adde0bc33cafedd85d219c1e5a7e8c3ffee2a93661b34e46a6c22594` |
| Pinned raw public key | `70bb289c70ee950e7dd85db57a873cd4771fa618c54720a48ee22da749521223` |

The historical R2 aggregate retains both package trees, the native executable,
native source, normative contract tree, public key and nine required evidence objects.
The public-key verifier recomputes every file, tree, object, claim and directory
identity before accepting the root.

The private signing key is external to the release and native mechanism state.
Possessing a signed package does not permit replacement of the operator-pinned
public key.

## 4. What the factory is made of

### 4.1 Component graph

| Group | Component nodes | Count |
| --- | --- | ---: |
| Durable control and routing | `factory-control`, `supervisor-reducer`, `worker-router`, `capability-router` | 4 |
| Workers | `planner-worker`, `builder-worker`, `validator-worker`, `reviewer-worker`, `packager-worker`, `continuity-worker` | 6 |
| Capability services | `build-service`, `validation-service`, `review-service`, `packaging-service`, `continuity-service`, `scheduling-service`, `operations-service` | 7 |
| Evolution and protocols | `factory-evolution`, `state-migration`, `exchange-service`, `closure-evaluator` | 4 |
| Admitted tool fixture | `admitted-tool-probe` | 1 |
| **Total** |  | **22** |

The manifest has 55 explicit bindings. Every node is selected by SHA-256 and
declares a Component Model world. The root, six workers and admitted tool are
retained as reproducibly derived executables.

Each package also retains one scoped component for every consumer. Those bytes
bind the consumer's rewritten imports before composition. The raw, scoped and
derived artifacts all remain content-addressed.

### 4.2 Exact native boundary

| Native mechanism | Allowed responsibility | Forbidden meaning |
| --- | --- | --- |
| `blob-store` | Quota, hash, store and resolve immutable bytes | Workspace, package or evidence interpretation |
| `transaction-store` | Opaque namespaced reads and atomic CAS | Workflow transitions, retries or policy |
| `clock` | Wall time and explicitly requested durable wakes | Schedules, deadlines or retry decisions |
| `component-runner` | Verify, instantiate, meter, interrupt and collect component results | Role selection, native programs or success interpretation |
| `http-transport` | Validate byte-oriented bounds and perform transport when enabled | Providers, prompts, parsing or retry policy |
| `key-service` | Hold non-exportable keys, sign/verify and provide entropy | Approval or promotion meaning |
| `activation` | Atomically carry exact verified graph/state pointers and their one-owner handle | Migration, health, promotion or rollback policy |
| `audit-log` | Append and resolve opaque hash-chained bytes | Event meaning or manufactured success evidence |

The exact R3 profile v3 sets `http-transport` to `bounded-external` only for the
exchange consumer's content-derived alias and exact constraint digest. The
effective runtime grant is the intersection of that signed constraint, shared
signed ceilings and smaller operator capacity. Every other network path remains
absent. The retained R2 profile remains `bounded-disabled`; R3 does not rewrite
its meaning.

The standalone `kernel/` crate does not depend on `aiaf-v1`. The retained native
control plane and capability services are transitional reference implementations
and cannot become a production fallback.

## 5. R2 per-consumer authority retained by R3

### 5.1 Principal and alias derivation

For each consumer, the release tooling and substrate independently derive a
principal seed from the consumer node ID and raw authority-component digest.
The same raw component used by two consumers therefore does not imply shared
authority.

Every direct substrate import is rewritten to a unique content-derived alias.
The alias binds:

- the consumer node;
- the raw authority-component digest;
- the source WIT import;
- the generic capability and opaque scope; and
- the constraint digest.

The v2 descriptor, profile, strict-validation report, certificate and principal
inventory all bind the same mapping. Production admission recomputes it.

Before execution, the linker captures an immutable context containing the
admitted graph, consumer, principal seed, graph-qualified runtime principal,
scoped component, enclosing executable, capability, scope and constraint.

R2 and R3 expose no canonical host import and no graph-union fallback. The legacy
`RunRequest` grant list is canonical compatibility and resource metadata derived
from the target executable's signed principal closure. It can narrow bounds but
cannot install callable authority.

### 5.2 Graph-qualified operations

Component-run operations, clock wakes, activation handles and transaction
idempotency records are qualified by the admitted graph and alias-bound caller
principal. Another principal cannot poll, cancel, replay or mutate them.

Component-run requests also require an exact caller-to-target invocation edge
from the signed graph. Global admission of a component is not sufficient.

Authority traces bind each alias call to its graph, consumer, enclosing
executable, runtime principal, exact request digest and stable result.

### 5.3 Activation ownership handoff

Activation is the one deliberate graph transition, but it is not cross-graph
sharing.

1. The incumbent stages an activation handle owned by its graph and principal.
2. Commit verifies that the target graph is signed and admitted.
3. Commit verifies that the target contains the exact same principal seed with
   its exact `activation`/`switch` alias.
4. The active graph/state pointer, activation record and idempotency pointer
   change in one durable transaction.
5. The incumbent immediately loses access to that handle.
6. The exact successor principal can inspect it and component policy can decide
   whether rollback is warranted.
7. Rollback verifies the last-known-good graph under the same seed/import rule
   and atomically hands the record back.

Wrong graph, wrong seed, missing import and stale-source attempts fail without
changing the active graph or current owner. Restart preserves exactly one
graph-qualified owner.

The substrate enforces admission, identity, capability and atomicity. Components
still decide what a candidate means, whether it should be activated, what an
observation means and whether rollback should happen.

## 6. What the factory can actually do today

R4 retains the useful bounded-local capability slice completed in R1–R3. It
does not add a new factory role or service; it makes the exact existing factory
reproducible, installable and recoverable on the two closed native targets. The
factory itself can:

1. Accept a canonical content-addressed change request.
2. Open and snapshot an inline workspace.
3. Apply an exact-CAS deterministic text patch.
4. Schedule the bounded local job.
5. Compile a declared `wasm-biotic:text-program@1` program.
6. Discover and run its test; the canonical fixture discovers one and passes it.
7. Obtain a deterministic `local-fixture` proposal.
8. Review the candidate through component policy.
9. Publish and verify a local content-addressed package.
10. Publish and resolve content-addressed evidence.
11. Execute all six workers and all seven service families through 12 ordered
    capability operations.
12. Persist inputs, state, outputs, receipts, activation pairs and audit bytes
    by digest through generic mechanisms.
13. Admit, activate, observe and roll back an exact successor through component
    decisions.
14. Reopen after restart and replay without changing mechanism state.
15. Run unchanged signed graph bytes on an independent substrate with exact
    output, provenance, principal and replay matches.
16. Ask the exchange component to issue one exactly constrained HTTPS request
    to the signed origin and pinned TLS peer, with component-owned request and
    response meaning.
17. Recover prepared, pending, terminal and indeterminate exchange outbox state
    without native retries or duplicate dispatch.
18. Supply a non-exportable credential by opaque handle while keeping its bytes
    outside component memory and durable/logged/returned evidence.

The boundary is equally important. R4 does **not**:

- read an ambient repository;
- run Cargo, a native compiler, a shell or another native workload;
- provide a general Rust/Cargo build service;
- provide a general live-provider client or ambient internet access;
- publish to a remote registry;
- perform a production deployment;
- satisfy the external North Star.

Its workspace is inline, its program language is bounded, its ordinary provider
is a local fixture and its package/evidence/deployment records are local
content-addressed documents. Its added HTTP authority is one reviewed,
content-bound exchange route, not a general provider capability. Those limits
are signed facts, not hidden native substitutions.

Outside the running factory, the R4 release toolchain can deterministically
snapshot and archive source, reproduce components and native executables,
produce an SBOM, verify a threshold-signed publication, safely install it and
exercise public-key-only recovery. Those host release tools are not admitted
factory workloads and do not expand what the component graph can do.

## 7. Execution and release evidence

### 7.1 Current R4 proof closure

The R4 aggregate joins release engineering and the retained R3 runtime closure
rather than treating isolated test passes as a release claim:

| Evidence class | What it proves |
| --- | --- |
| Frozen source and archives | The exact source snapshot, vendor closure, deterministic source archive, component release archive and install archive agree byte-for-byte with the publication matrix. |
| Component reproduction | Two physical Mac witnesses independently derive the exact 22-component incumbent/successor set from the frozen source. |
| Native reproduction | The arm64 kernel reproduces on two physical Macs; the Linux target is built and attested on `navillus`; each report binds toolchain, source, target, binary and runtime dependencies. |
| Governance | A generation-1 2-of-3 policy, release leaf-key lifecycle and negative controls bind the exact release and fail closed. This proves threshold mechanics, not multi-person custody. |
| SBOM and publication | The SPDX document and coverage report enumerate the exact source, component release, install and native artifacts plus closed runtime dependencies; the signed content-addressed publication retains the exact objects. |
| Public install and recovery | Public inputs alone reproduce install, bootstrap, inactive successor admission, activation, rollback and fresh post-publication recovery under an exact operator-capacity document. |
| Publication negatives | Wrong signatures, object mutations, archive substitutions, role swaps, policy changes and lifecycle mismatches are rejected while pristine verification remains stable. |
| Signed semantic admission | Both exact packages, pinned certifier trust, profile v3, HTTP constraint and native inventory agree and tampering fails closed. |
| Behavioural equivalence | Component-owned bounded factory and exchange semantics remain stable across the signed pair. |
| Adversarial isolation | Undeclared mechanisms, aliases, destinations, TLS peers, headers, sizes, timeouts, redirects, handles and targets fail closed. |
| Durability fault matrix | Local effects plus prepared, pending, terminal and indeterminate HTTP boundaries survive restart without duplicate dispatch. |
| Candidate graph shadow | The successor matches the incumbent on the frozen acceptance corpus without mutation authority. |
| Independent substrate reproduction | Unchanged signed bytes reproduce lifecycle, principal and transport constraints independently. |
| Principal isolation | Production and independent substrates preserve graph-qualified ownership and reject cross-principal access. |
| Transport confinement | Production, independent and joined reports cover destination/TLS, signed/operator intersection, durability, ownership, secret and non-retry cases. |
| Native build attestation | The optimized executable binds the exact native source, dependency lock, toolchain and compiled TCB inventory. |
| Package lifecycle | Incumbent, successor, rollback, restart and post-rollback execution remain component-decided. |

The public exact gate dispatches through the admitted exchange component to the
signed pinned TLS peer, observes one durable operation and one peer request,
then reopens the same mechanism state. The restarted process correctly has zero
new process-local authority-trace entries, and the peer receives no second
request. State, transcripts, receipts and response artifacts are scanned for
the credential sentinel. The production and independent case inventories are
joined only when their graph, principal, constraint and compiled-component
identities match.

The signed publication records the pre-publication matrix. The final aggregate
is deliberately external to that signed root: it independently verifies the
publication, joins the matrix to publication-negative evidence and a fresh
post-publication lifecycle, and records R4-C0 through R4-C7 `pass` with no
private-key dependency. This self-reference boundary prevents a publication
from claiming that its own future recovery has already happened.

### 7.2 Retained R2 four-phase lifecycle

The package harness executed:

1. an incumbent six-worker, 12-operation source-change cycle;
2. component-decided initial state binding and successor activation;
3. a successor cycle followed by an unhealthy observation and
   component-decided rollback;
4. restart and a post-rollback incumbent cycle with exact replay.

The lifecycle is
`sha256:a6d02c8fd7d0e2423d4bab13654488f1ed6a4dc22431133991eb9a99e301762c`.
Its four authority-trace phases contain 148, 168, 5 and 148 alias calls. The
principal inventories remain stable across activation, rollback and restart.

Both package copies retain identical lifecycle bytes. The successor received
the activation handle, used it for observation, and handed it back on rollback.

### 7.3 Retained R2 named proof reports

| Evidence | Result | SHA-256 |
| --- | --- | --- |
| Signed R2 semantic admission | Exact signed packages, pinned trust and tamper controls pass | `91e80bc413a82265e10cc399484d1ae8dc45a9ed274aac339ded8d358aef37d7` |
| Behavioural equivalence | Bounded useful semantics and lifecycle bindings pass | `dbc4c8be342d874697b2780192ec55ec62ec857bd17d56bce3f21adb0359d6b9` |
| Adversarial isolation | Mechanism and R2 authority escapes fail closed | `15cd84b4b4926f7b782de396035dc16483d3c3f5e82477a0b166955580ec9f0c` |
| Durability fault matrix | Crash, replay, graph/state and ownership evidence pass | `8a0183c25eafd1688384b829d9865bbb44034d5f246ddacda09e62bc545cadd5` |
| Candidate graph shadow | Incumbent/successor outputs match with zero conformance gaps | `bd47736ad8ae5b86d2f4642f3140bad84739a6171ce124a0d230a3a98c7b7a96` |
| Independent-substrate reproduction | Exact output, provenance, principals and replay match | `a32598fdab107ddce3de7335685075f1b7b210c281200a0204cdca76ec412f5f` |
| Independent principal isolation | 7/7 cross-principal controls pass | `258f088ca5e3acaa865376db03e19b3d1685eec0adb2868d895ce8bd40f6cf38` |
| Joined principal isolation | 26/26 production and independent cases pass | `0bd5e3f7540dbfe13624bb3147477fc2ace8e61c48c38d68c989440a1ce0ddc5` |
| Native build attestation | Fresh optimized arm64 binary binds exact source and compiled inventory | `007f01d62b23423a4a24449052612735b75dc52b5d7fd49683f051a41c019237` |
| Component lifecycle | Four live authority phases, handoff, handback and restart pass | `a6d02c8fd7d0e2423d4bab13654488f1ed6a4dc22431133991eb9a99e301762c` |
| Signed aggregate claim | C0–C7 pass; `component_complete_claim=true`; blockers empty | `c951ebfb7a2f66a3644c548d2a2581d6188929f63975b242f5f3b727f80d04d7` |
| Signed release root | Complete retained R2 closure verifies by public key | `0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52` |
| Post-signing release negatives | 13/13 mutations rejected; pristine closure accepted before and after | `500466a6e10c2c9c56db3fb5dcf9004baf195e910aa6c2ddd5251d25030a57f8` |

The standalone independent-principal report is bound into the joined principal
report; the joined report is retained by the aggregate.

The post-signing negative matrix is necessarily outside the already signed
closure. It verifies that closure rather than changing it. The pristine release
remained byte-identical:

- closure digest: `sha256:11b2747a352c428fb2968703437b63c463105004ebc6df6448851996092fcef1`;
- 227 files;
- 52 directories; and
- 65,025,039 file bytes.

### 7.4 Retained R2 test accounting

The definitive 12-command R2 gate passed **48/48**, comprising:

- 12 bounded service-policy cases;
- 5 kernel adversarial cases;
- 5 kernel durability cases;
- 5 activation/restart durability cases;
- 6 kernel R2 principal/linker/trace cases;
- 6 independent-substrate R2 cases;
- 3 package least-authority cases;
- 2 native-boundary cases; and
- one each for graph principal contract, active-target isolation, activation
  CAS isolation and compiled capability-router approval.

Additional retained R2 accounting:

- complete production-kernel all-target suite: **50/50**;
- joined production/independent principal campaign: **26/26**
  (19 production plus 7 independent);
- independent-substrate suite: **17/17**, with the exact R2 subset **6/6**;
- independent cross-principal campaign: **7/7**;
- Python release-tool regression suite: **29/29**;
- post-signing aggregate negative controls: **13/13**; and
- format, all-target check, strict Clippy and fresh optimized build: **pass**.

These counts are not substitutes for the signed artifacts. They identify the
executed checks whose outputs feed the named reports.

## 8. Conformance ledger

| Gate | Current state | Evidence |
| --- | --- | --- |
| R4-C0 — Contract and matrix | **Pass** | The frozen component/native boundary contract and canonical pre-publication matrix agree. |
| R4-C1 — Source and archives | **Pass** | The exact source snapshot and source, component-release and install archives are closed and reproducible. |
| R4-C2 — Components | **Pass** | The independent physical component witnesses report the same exact 22-node component set. |
| R4-C3 — Native targets | **Pass** | Arm64 reproduction and Linux target evidence bind exact binaries, build recipes, source closure and runtime dependencies. |
| R4-C4 — Governance | **Pass** | The threshold policy, public ceremony and pre-publication negative controls agree and fail closed. |
| R4-C5 — SBOM | **Pass** | SPDX and coverage documents exactly cover the five published artifact roles and closed runtime dependencies. |
| R4-C6 — Public lifecycle | **Pass** | Pre-publication install plus fresh post-publication recovery prove bootstrap, inactive admission, upgrade and rollback from public inputs. |
| R4-C7 — Publication and aggregate | **Pass** | The signed publication, publication negatives, recovery and external final aggregate join with no blockers. |

`open_release_blockers` is empty.

The R4 claim is exact. Any new origin, TLS peer, provider, credential placement,
operator widening, platform, component, source byte, toolchain or policy creates
a different closure and reopens the applicable transport, crash, credential,
isolation, reproduction, governance and release gates.

## 9. Current architectural decisions and limits

### 9.1 Per-consumer principals are the default

New component-complete releases use the R2–R4 principal/alias model. The R1
graph-union path remains explicitly versioned only for historical replay. It
cannot be selected by a v2/v3 descriptor or used as R2/R3 isolation evidence.

### 9.2 The native substrate enforces mechanics, not policy

Native code may verify signatures, digests, aliases, graph edges, ownership,
resource limits and atomicity. It may not infer that a principal is a worker,
that a payload is an approval, that a result is healthy or that a graph should
be promoted.

### 9.3 Build tools are not factory workloads

Host Cargo, `wasm-tools` and release utilities may build or inspect a release
outside the factory. They are not reachable from an admitted production graph.
Any compiler, test runner or generator invoked by the running factory must be
an admitted component selected by digest.

### 9.4 Transitional native implementations remain reference-only

The native control-plane and capability-service implementations remain useful
for frozen behavioural comparison and historical fixtures. They may not mutate
canonical component-factory state or substitute for a failed component.

### 9.5 Trust is independently pinned

The operator independently pins both the generation-1 governance policy and
the raw Ed25519 package-certifier public key. Certificates bind the exact
package closure and TCB inventory. Private keys are never stored in a package,
native executable, mechanism state or custody release tree.

### 9.6 Scope expansion always creates a new claim

Changing the graph, WIT, profile, native source, native target, operator bounds
or enabled mechanisms requires a new signed release and reopened gates. The R4
publication remains evidence for its exact cohort only; the retained R3 root
remains evidence for its original arm64 cohort, and the historical R2 root
remains evidence for its disabled-HTTP cohort only.

## 10. Phase history and forward roadmap

| Phase | Status | Durable result |
| --- | --- | --- |
| R0 | Historical regression baseline | First bounded component-complete release and fail-closed release verification. |
| R1 | Historical useful baseline | One real bounded local source-change workflow, still using a static graph-union host principal. |
| R2 | **Complete — historical baseline** | Per-consumer alias authority, graph-qualified ownership and independently reproduced lifecycle. |
| R3 | **Complete — retained runtime baseline** | Tightly bounded external transport without native provider, retry, workflow or policy semantics. |
| R4 | **Complete — current release** | Frozen source, multi-host component/native reproduction, two closed targets, threshold governance, exact SBOM, signed publication, public-only recovery and durable operator custody. |
| R5 | **Next — Not yet** | Reassess the external operational North Star using genuinely external evidence, including `DECO` / TLSNotary zero-knowledge TLS 1.3 live-provider provenance attestation. |
| R6 | **Planned — downstream** | Versioned contract evolution (`wasm-biotic:factory@0.2.0`) adding an epoch-pinned Simplex sentinel/watchdog component principal for independent post-boot rollback assurance. |

### R0 — Establish the component-complete release baseline

**Status:** historical regression baseline

Release `sha256:4c7cb6d2df2822ef525e9cbb6626d738b489e8ac52aa2ba770febd5a5180cec7`
proved the bounded component architecture before useful service semantics. Its
reports and negative matrix remain retained for regression. They do not
describe current capabilities or authority.

### R1 — Add a useful bounded-local capability slice

**Status:** historical completed release

Release `sha256:a1bb67473e84a0251c8b5acded18e55e14d2a5568615263df6ea29a2f872ce5a`
completed the inline-workspace text change, declared text-program compilation,
test, review, local package and evidence workflow through all six workers and
seven services.

R1 used a graph-union principal for the statically composed root. Its evidence
remains valid for that exact release but does not prove per-consumer isolation.

### R2 — Restore per-consumer least authority

**Status:** **complete for the retained R2 cohort**

Release `sha256:0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52`
meets every R2 exit gate:

- every one of 22 consumers has an independently recomputed principal;
- 34 content-derived aliases expose only each consumer's declared mechanisms;
- one pure principal receives no substrate authority;
- no canonical R2 host import or graph-union fallback exists;
- callable authority cannot be chosen by guest identity or request metadata;
- caller-to-target invocation edges are exact and signed;
- wakes, runs, activations and idempotency are graph/principal qualified;
- activation ownership moves atomically to the exact successor principal and
  back to the last-known-good graph on rollback;
- wrong graph, wrong seed, missing import and stale-source access fail closed;
- topology, raw/scoped/executable provenance and authority remain
  content-addressed;
- production and independent substrates pass cross-principal attacks; and
- C0–C7, the full lifecycle, public-key aggregate verification and post-signing
  negative controls pass with no blockers.

R2 deliberately does not broaden the useful capability slice. Inline workspace,
`wasm-biotic:text-program@1`, `local-fixture`, local content-addressed stores and
disabled HTTP remain the signed limits.

### R3 — Enable bounded external transport

**Priority:** completed current baseline

**Status:** **complete for the exact signed R3 cohort**

R3 created a signed substrate profile v3 in which byte-oriented HTTPS is
enabled for one exact `exchange-service` alias. This does not authorize a
native provider service. The native substrate performs only the generic
transport operation under an immutable alias-bound grant.

R3 retains the component-complete invariant:

- provider selection remains component policy;
- prompt/request construction remains component behaviour;
- response parsing and validation remain component behaviour;
- accounting, retry, fallback and cancellation remain component policy;
- credentials remain non-exportable native handles;
- no shell, native provider SDK or domain-aware host adapter becomes reachable;
- every new running tool or protocol adapter is an admitted component; and
- R1 compatibility cannot bypass R2 principal isolation.

Completed R3 evidence:

1. Exact destination, DNS/IP, TLS, method, header, body, timeout, redirect and
   credential-handle confinement.
2. Denial of private, loopback, link-local and undeclared destinations unless
   an exact reviewed profile explicitly permits them.
3. Crash, dispatch, completion, retry, cancellation and idempotency coverage for
   the now-enabled irreversible effect.
4. Proof that secret bytes never enter component memory, logs or receipts.
5. Component-owned provider choice, request formation, response meaning,
   accounting, retry and fallback.
6. Cross-principal attacks against production and independent substrates.
7. A real signed incumbent/successor lifecycle through the enabled profile.
8. Candidate shadowing, independent reproduction, public-key aggregate
   verification and post-signing negative controls.
9. An explicit statement that enabling transport does not by itself satisfy the
   external North Star.

All nine conditions are satisfied for the exact R3 closure. The transport gate
uses one explicitly reviewed loopback TLS peer with exact DNS and SPKI pins, so
the result proves the confinement mechanism without pretending to be a
qualified live-provider milestone. C0–C7 pass and the blocker set is empty. R4
retains this runtime closure unchanged and adds release reproduction,
governance, publication and recovery evidence around it.

Exact retained R3 reports:

| Evidence | Result | SHA-256 |
| --- | --- | --- |
| Signed semantic admission | Exact signed packages, public trust, final native attestation and negative controls pass | `1fe8505236908af56e20c10f7a2b4fde96fb7230580197ba6ab8b0d32048b750` |
| Component lifecycle | Incumbent, successor, graph-qualified handoff/handback, restart and replay pass | `5dff70d768861479ef967b54e4e7f0cf6dde464e209817f29eb43dd685b1d70d` |
| Transport confinement | Production and independent substrate evidence joins with no blockers | `769dd9cedaef040b166b07d48bba6540cf6f5d81e139bb0e8a14f3e082ebdb16` |
| Principal isolation | 26 production and independent ownership/authority cases pass | `e9dd426d9547265bdce371e9f37174b752ec167ac5cfe71c0f44ab5e99964333` |
| Behavioural equivalence | Bounded workflow and R3 adapter semantics pass | `dddccefcdacc4342570551554cbf867bc0c5c53762b063c2d6202d95a916680f` |
| Adversarial isolation | Production gate isolation and policy-neutrality cases pass | `242dca1a6558232ce10455e174ad707d71a522f978fbcbc5a9f72e4066029abd` |
| Durability fault matrix | Crash, replay, activation and transport durability cases pass | `09ed7cfa28140a2141551f4f493ff2822980523744ea55a75cb42559149e5ca2` |
| Candidate graph shadow | Incumbent/successor component behaviour matches without activation | `b29c9d1447ac3d702adeaaee23c58d385135d418fb55bedec9430ff000cd7d36` |
| Independent substrate reproduction | Exact package, component, principal, transport and replay evidence passes | `7e638f17f3b6f3fa92fb43ca193334bbb6cdf8f58e081fd692fb9d0d471a7ed2` |
| Native build attestation | Selected arm64 executable binds final source closure, inventory and gate | `968ccf4bbd3dbb28c16178009398f12f883f570d2db353f5e0b74a458a5b3993` |
| Post-signing negative matrix | 17/17 release mutations rejected; pristine release accepted before and after | `dfac56a36bcfa2c11e068857c5e472230a29bbabd8832b8db248c90848575be3` |

The definitive target-isolated R3 production gate passed **76/76** across 19
commands. The exact signed HTTP gate passed 1/1: one pinned TLS peer observed
one request, durable state retained one operation and replay emitted no second
transport request. The release negative matrix preserved a byte-identical
239-file closure.

The retained R3 native attestation did not claim byte-for-byte reproducibility across
different Cargo target-directory paths: those paths and the resulting Mach-O
UUID differed between otherwise equivalent clean builds. R4 closes that gap
for its frozen source: independent physical arm64 builds produce the same exact
kernel bytes.

### R4 — Reproducible multi-platform release and key governance

**Priority:** completed current release

**Status:** **complete for the exact signed R4 cohort**

R4 closes the reproducibility gap without changing the factory's workload
model. The completion evidence establishes:

1. A canonical source snapshot with 325 project files and 25,441 vendored
   files, plus exact source and vendor closure digests.
2. A deterministic 29,896-entry source archive emitted byte-identically under
   Python 3.9 and 3.14 and safely reopened in a fresh extraction.
3. An exact content-addressed component release archive containing the retained
   R3 incumbent and successor; both physical Mac witnesses independently
   reproduce the same 22-component set.
4. Exact native reports for `aarch64-apple-darwin` and
   `x86_64-unknown-linux-gnu`; the arm64 executable reproduces byte-identically
   on Jacob's MacBook Pro and Bobs Mini, while `navillus` supplies the closed
   Linux witness and exact runtime dependency inventory.
5. A generation-1 governance policy requiring any 2 of 3 authorized release
   signatures, a separately pinned package-certifier leaf key, public
   rotation/revocation evidence and negative signature controls.
6. Deterministic public install and source archives, an exact SPDX SBOM plus
   coverage report, and a signed content-addressed operator publication.
7. Public-input-only install, bootstrap, inactive successor admission,
   activation, rollback and restart under the exact operator-capacity digest.
8. Pre-publication and post-signing negative campaigns that reject path,
   archive, role, target, policy, signature, object and lifecycle substitution.
9. Fresh post-publication recovery on Bobs Mini, followed by a final external
   aggregate that joins the publication, matrix, negatives and recovery with
   R4-C0 through R4-C7 `pass` and no private-key dependency.
10. Durable content-addressed operator custody on Bobs Mini, separate from its
    preserved mutable development worktree.

Those results close the R4 engineering milestone, but their governance and
custody scope must be stated literally. The 2-of-3 policy was exercised as
signature mechanics; it does not establish that separate people or
organisations controlled the keys. Bobs Mini is a second physical host and a
durable release location under the same operator, not independent external
custody. The signed publication is portable and independently verifiable, but
it is not evidence of a remote registry or outside publication authority.

The exact R4 publication and aggregate identities are listed in section 3 and
the compact retained release record linked in section 12.

### R5 — Reassess the external North Star

**Status:** **Not yet — technical & cryptographic qualification stack verified; ready for external human `R5-C4`/`R5-C5` ceremony counter-signatures**

Normative specification:
[`contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md)
and
[`contracts/component-complete/decisions/CD-0003-r5-external-north-star-v1.md`](../contracts/component-complete/decisions/CD-0003-r5-external-north-star-v1.md).
Retained qualification artifacts and ready-to-sign external human ceremony
packets:
[`artifacts/component-complete/r5-qualification/`](../artifacts/component-complete/r5-qualification/README.md).

The R5 engineering, live-provider, MPC-TLS, registry-distribution and
in-component Wasm dossier verification stack is implemented and verified without
changing `wit/wasm-biotic/*.wit`, `kernel/` source or `kernel/native-tcb.json`:

1. **`R5-C0` — Fresh Source & Graph Precommit (`tools/r5-dossier.py precommit`):**
   Freezes the candidate repository tree digest, WIT package digest, native TCB
   inventory digest, signed 22-component R5 graph manifest digest, offline leaf
   certifier public key and signed HTTP transport constraint digest prior to live
   external calls.
2. **`R5-C1` — Live OpenRouter HTTPS Cycle in `#![no_std]` Wasm
   (`exchange-service` + `service-policy-core`):**
   `exchange-service` builds a deterministic OpenRouter Chat Completions JSON
   request in Wasm, commits a durable `TransportOutbox` record before calling
   `http-transport.start` against `https://openrouter.ai/api/v1/chat/completions`
   under a signed `wasm-biotic.http-transport-constraints.v1` ceiling, parses and
   validates the live completion in Wasm, signs
   `wasm-biotic.provider-proposal-envelope.v1` via `key-service`, proves
   zero-dispatch restart replay (`restart_replay_http_entries: 0`) and zero
   credential leakage across durable mechanism state, and completes the full
   6-worker, 12-operation factory job under `provider_mode:
   "openrouter-exchange-v1"`.
3. **`R5-C2` — Cross-Host 2PC `tlsn` (`v0.1.0-beta.1`) MPC-TLS Provenance Witness
   (`tools/r5-tlsn-witness/`):**
   Executes a real two-party DEAP MPC-TLS split-handshake session across separate
   physical hosts (`bobs-mac-mini` Prover and `navillus` Linux Notary) against
   `openrouter.ai:443`. The resulting `presentation.tlsn` redacts credential
   header bytes before leaving the Prover, verifies offline against Mozilla
   WebPKI roots and the Notary's secp256k1 verifying key, proves byte-for-byte
   SHA-256 prompt equality with the Wasm-constructed request body, and produces a
   domain-separated Ed25519 witness (`wasm-biotic.r5-tls-provenance-witness.v1`).
4. **`R5-C3` — Live External Registry & Release Resolution
   (`tools/r5-external-registry.py`):**
   Publishes the content-addressed R5 artifacts to GHCR OCI Distribution v2
   (`ghcr.io/jacobrsullivan/wasm-biotic:r5-qualification`) and GitHub Releases
   (`r5-qualification`), then freshly pulls and verifies byte-for-byte SHA-256
   equality across both HTTPS channels into an empty directory.
5. **`R5-C4` & `R5-C5` — Component-Owned `#![no_std]` RFC 8032 Ed25519 Dossier
   Evaluation & Ready-to-Sign External Human Ceremony Packet
   (`components/closure-evaluator` + `tools/r5-ceremony.py`):**
   `closure-evaluator` resolves all six evidence blobs directly from `blob-store`
   inside `wasm-biotic-kernel`, verifies cross-artifact digest lineage, enforces
   6-key pairwise disjointness across $\{K_{\text{leaf}}, K_{\text{notary}},
   K_{c1}, K_{c2}, K_{c3}, K_{\text{rev}}\}$, and verifies detached RFC 8032
   Ed25519 signatures in pure `#![no_std]` Rust inside WebAssembly. A 16-case
   Wasm negative-control matrix (`negative-controls.json`) verifies an isolated
   6-key positive control (`status: "closed"` with rehearsal keys immediately
   destroyed), five `not-yet` policy/rehearsal blockers, and ten fail-closed
   cryptographic and lineage tamper rejections.

In strict adherence to epistemic hygiene, the authoritative repository dossier
contains unsigned human ceremony packets (`external-custody-attestation.json` and
`independent-review-attestation.json`), so `closure-evaluator` returns
`status: "not-yet"` with explicit blockers
`["pending-external-custodian-quorum", "pending-independent-human-reviewer-signature"]`,
and `operational_decision` remains `"not_yet"` until genuinely separate external
human custodians (2-of-3) and an independent human reviewer counter-sign the
published ceremony bundle.

### R6 — Epoch-pinned Simplex sentinel principal for post-boot rollback assurance

**Status:** **Closed — Horizon A architectural self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Normative specification:
[`contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md`](../contracts/component-complete/R6_R10_SELF_HOSTING_NORTH_STAR.md)
and
[`contracts/component-complete/decisions/CD-0004-r6-r10-self-hosting-north-star-v1.md`](../contracts/component-complete/decisions/CD-0004-r6-r10-self-hosting-north-star-v1.md).
Retained evidence:
[`artifacts/component-complete/north-star-r6-r10/r6-simplex-sentinel.json`](../artifacts/component-complete/north-star-r6-r10/r6-simplex-sentinel.json)
(`sha256:cba303a29be70e74484665041a19aafcd2bc28914d27eae654e864d40dc9b683`).

R6 closes the post-boot Simplex runtime-assurance gap on the unmodified frozen
`wasm-biotic:factory@0.1.0` WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`)
and frozen native TCB (`sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`)
by adding the optional `#![no_std]` `components/simplex-sentinel` component
(`sha256:90c98f04cd6c080629b5924eeb1e03b2d2bec8ecd1a6a32b542b55985c544eee`,
`principal_seed` `sha256:dbdc0791702858ff3b78b6e2525733033748339bae0e9fe376d003f521da137d`):

1. **Isolated Epoch-Pinned Principal:** Targets `world factory-evolution-component`
   (`blob-store`, `component-runner`, `activation`; zero `http-transport`)
   outside the mutable supervisor, worker and capability-service subgraph.
2. **Dual-Layer Sentinel Tamper Rejection:** Autonomous upgrades attempting to
   alter `simplex-sentinel` (`G_tampered` `sha256:b7a5d13eb723dc723c8d06e775086af90b730713cea1daecbccde396b0e74c5e`)
   are rejected both by Sentinel's Wasm pre-check (`sentinel-epoch-pin-violation`)
   and by `wasm-biotic-kernel`'s single-owner `principal_seed` transfer check
   (`not-granted`).
3. **Post-Boot Probe & Forced LKG Rollback:** When `G_regressed`
   (`sha256:bb0ffe2ac9d2006bac36e1a4abba7de52e77a5cc9aa9bed725b1bbf1cd7184db`)
   boots cleanly without trapping (`200 OK`), fails post-boot live
   `component-runner` probes, and suppresses self-rollback, `factory-control` is
   denied handle hijack (`not-granted`) while `simplex-sentinel` executes
   `observe-and-enforce` and atomically rolls back to LKG `G0`
   (`sha256:d1c31921e9adec3fd7aa9c0377aade632a7ddfed4b1d3e4bfad2d02e5de88135`),
   verified across fresh disk restart.

### R7 — In-Wasm typed-DAG to `.wasm` synthesis (Evolution Engine `MVP-1`)

**Status:** **Closed — Horizon A architectural self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Retained evidence:
[`artifacts/component-complete/north-star-r6-r10/r7-in-wasm-synthesis.json`](../artifacts/component-complete/north-star-r6-r10/r7-in-wasm-synthesis.json)
(`sha256:21be2fee6cb1c231f6459422ba2eea4554a43945ddf1e0551a56f2caed1988c2`).

R7 embeds a deterministic `#![no_std]`, `#![forbid(unsafe_code)]` Typed-DAG →
WebAssembly Component Model binary emitter (`components/service-policy-core/src/wasm_codegen.rs`,
`\0asm\x0d\0\x01\0`) and 6-worker, 12-operation synthesis pipeline
(`components/service-policy-core/src/evolution.rs`) inside the capability
services without host `cargo`, `rustc` or shell access:

1. **Four Nontrivial WIT *Species* Verified End-to-End:** `saturating-affine-controller`
   (`sha256:acd80775...`, `197` B, `368` fuel), `piecewise-risk-scorer`
   (`sha256:672505c0...`, `188` B, `328` fuel), `bitmix-avalanche-mixer`
   (`sha256:cad4c8cf...`, `173` B, `256` fuel) and `deadband-quota-governor`
   (`sha256:7528f61f...`, `189` B, `336` fuel) all pass `wasm-tools validate --features component-model`,
   achieve `8/8` public and `8/8` holdout accuracy inside `wasm-biotic-kernel::GraphRuntime`,
   preserve exact mechanism-journal replay idempotence, and strictly Pareto-dominate
   both `BeamOnly` and `RandomMutation` baselines under identical seeds and budgets.
2. **Proposer / Holdout Capability Isolation:** Only `validation-service`
   receives a `blob-store` holdout resolver; proposer invocations (`build-service`)
   are denied with `holdout-capability-wall`, and reward-hacking lookup DAGs
   memorizing 100% of `public_examples` are rejected fail-closed with
   `holdout-suite-regression`.

### R8 — Macromolecule library learning and comparative niches (Evolution Engine `MVP-2`)

**Status:** **Closed — Horizon A architectural self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Retained evidence:
[`artifacts/component-complete/north-star-r6-r10/r8-macromolecule-epochs.json`](../artifacts/component-complete/north-star-r6-r10/r8-macromolecule-epochs.json)
(`sha256:ecd5e358f65dbfb5764630bbf4f677c8a53805b6d561796d541fdb2ef49b1c95`).

R8 adds the digest-admitted `#![no_std]` `components/library-compressor`
component (`sha256:515ced6cb7fac8cbb1110916bc8d5cbbec8730a507a3673fcc81bb3f75c6f8c9`,
`world admitted-tool-component`) and `ComparativeMgm` paired sibling
recombination across `POET` ecological niches (`balanced-pareto`, `min-fuel`,
`min-wasm-bytes`):

1. **Four-Epoch (`E0`..`E3`) In-Wasm Library Progression:** Executing live inside
   `wasm-biotic-kernel` under progressive quotas (`2 -> 4 -> 6`),
   `library-compressor` promotes `3` *Molecules* and `2` *Macromolecules* with
   `LILO` signatures, semantic fingerprint deduplication and peephole equivalence
   reduction (`zero_semantic_regressions: true`).
2. **Held-Out Compression & Physical Fuel Reduction:** Across held-out control
   species, average DAG nodes drop monotonically from `11.00` (`E0`) → `10.00`
   (`E1`) → `6.00` (`E2`, `E3`, `-45.5%`), compiled `.wasm` Component bytes drop
   `567 -> 555` B, and measured Wasmtime `GraphRuntime` fuel drops `756 -> 720`.

### R9 — Boundary-tax partition/fusion and mitochondria assimilation (Evolution Engine `MVP-3` & `MVP-4`)

**Status:** **Closed — Horizon A architectural self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Retained evidence:
[`artifacts/component-complete/north-star-r6-r10/r9-boundary-and-assimilation.json`](../artifacts/component-complete/north-star-r6-r10/r9-boundary-and-assimilation.json)
(`sha256:3fa6e4fe7e5f6bb6dbcbe797f41d1ac21e56c935691bff5d16606fcacb3654c2`).

1. **Pure-Cell Canonical ABI Fusion vs. Organelle Isolation (`MVP-3`):** On the
   5-cell `r9-triage-scoring-pipeline` assembly, `library-compressor` isolates
   both capability-bearing *organelles* (`http-transport`, `key-service`) while
   fusing the 3 adjacent pure cells into a single `.wasm` Component. Instantiating
   both the 3-component unfused WIT pipeline (`EdgeCall("upstream")`) and the
   1-component fused binary in `wasm-biotic-kernel::GraphRuntime` proves
   bit-for-bit identical outputs across the 8-point test grid while cutting
   cross-component `edge_calls` from `16 -> 0`, Canonical ABI copy bytes per call
   from `48 -> 24` (`-50%`), and measured Wasmtime fuel from `536 -> 376` (`-29.9%`).
2. **R5-Bound Mitochondria → Zero-Import Wasm Assimilation (`MVP-4`):** Using
   authenticated traces bound to the retained R5 proposal envelope
   (`e7a5f7ae6cb6f1a7f701cf95b0cf60fc9c5a64f310f33d5c82a26a12d315508d`) and R5
   `tlsn` witness statement
   (`d320b4db39e2d77300835b22361817c8242e369718cc37b59262ca6cefefcae5`),
   `library-compressor` synthesizes and certifies a zero-network `#![no_std]`
   `.wasm` Component (`sha256:392fb53b8f23a9398b7e7cb935f4f46402ade2d518c37d80512cfda6f63563bf`,
   `Imports: 5 -> 0`, `http_transport_dropped: true`) matching `9/9` replay
   traces and `8/8` unseen holdouts in `GraphRuntime`.

### R10 — First self-hosting generational closure ("Wasm-Biotic creating Wasm-Biotic")

**Status:** **Closed — Horizon A architectural self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Retained evidence:
[`artifacts/component-complete/north-star-r6-r10/r10-self-hosting-generations.json`](../artifacts/component-complete/north-star-r6-r10/r10-self-hosting-generations.json)
(`sha256:5821df94414183abd1fd7343135efaae5fbc65e90bd97c86dd3dccc01a8a69a9`),
[`architectural-north-star-dossier.json`](../artifacts/component-complete/north-star-r6-r10/architectural-north-star-dossier.json)
(`sha256:3cbec8c557445da6dfa5c4ffe49dd39d78e948c84fb654a6975ebdb9587366fd`),
[`architectural-north-star-decision.json`](../artifacts/component-complete/north-star-r6-r10/architectural-north-star-decision.json)
(`sha256:e463546e2166400eff823518fd41f8039d89f7c21eeb0bc3da8c4b85dcbdaa3a`), and
[`negative-controls.json`](../artifacts/component-complete/north-star-r6-r10/negative-controls.json)
(`sha256:a09cf21586329c5c1e6f017ec3c6d4ba27199ea0f0973c0d9fc63466610a744e`).

1. **Tier 1 — Pure Policy Scorer Optimization:** Generation `G0`
   (`sha256:d1c31921e9adec3fd7aa9c0377aade632a7ddfed4b1d3e4bfad2d02e5de88135`)
   synthesizes and holdout-verifies an evolved `planner-priority-scorer`
   (`.wasm` `sha256:069a453c...` vs. baseline `sha256:ac230e19...`), cutting
   measured `GraphRuntime` Wasmtime fuel from `256 -> 208` (`-18.8%`).
2. **Tier 2 — Zero-Alloc `supervisor-reducer` Evolution & Shadow Replay:**
   Eliminating per-turn `BTreeSet` and `format!` heap allocations inside
   `components/supervisor-reducer` (`fast-zero-alloc-validate`) shrinks
   `wasm_biotic_supervisor_reducer.wasm` from `265,512 -> 249,085` bytes
   (`-16,427` bytes, `sha256:986958ed...` → `sha256:e3883808...`) and cuts
   measured 7-event Wasmtime reduction fuel from `10,899,278 -> 10,597,275`
   (`-302,003` instructions) with bit-for-bit identical output state trajectories
   and `4/4` promoted `/v1/evolution/shadow` + `/v1/evolution/assess` replay runs.
3. **Tier 3 — Live $G_0 \to G_1 \to G_2$ Self-Hosting Generational Closure:**
   `G0` migrates durable state via `/v1/state/migrate` and commits successor
   factory generation `G1` (`sha256:ea205b56d7be9a1f8f9b86158f2ca391c1c5f36da2886fe2435a30eda42028b2`)
   through the epoch-pinned `simplex-sentinel` (`sha256:90c98f04...`), which
   verifies `G1` post-boot health (`healthy-retained`). Running live on `G1`, the
   evolved factory executes a full 6-worker, 12-operation synthesis job over the
   promoted R8 macromolecule library to synthesize `G2`'s policy isotope,
   migrates `G1 -> G2` durable state, and activates `G2`
   (`sha256:6c98c4ba89688d2e2a03995512bb0d4dad88d6fdafc29e92259323c6d843bc71`)
   under `simplex-sentinel` supervision. `G2` passes Sentinel post-boot health,
   completes a post-activation 6-worker job, reboots cleanly from persisted disk
   state, evaluates `wasm-biotic.architectural-north-star-dossier.v1` inside
   `#![no_std]` `closure-evaluator.wasm` to `status: "closed"`
   (`external_qualification_claimed: false`), and rejects `12/12` adversarial
   tamper cases fail-closed.

### R11–R15 — Horizon C: Wider in-Wasm synthesis & closed-loop live evolution

**Status:** **Closed — Horizon C live synthesis & self-hosting qualification (`wasm-biotic:factory@0.1.0`)**

Normative contracts:
[`contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md`](../contracts/component-complete/R11_R15_LIVE_SYNTHESIS_HORIZON_C.md)
and
[`contracts/component-complete/decisions/CD-0005-r11-r15-horizon-c-live-synthesis-v1.md`](../contracts/component-complete/decisions/CD-0005-r11-r15-horizon-c-live-synthesis-v1.md).
Retained evidence under
[`artifacts/component-complete/horizon-c-r11-r15/`](../artifacts/component-complete/horizon-c-r11-r15/README.md):

1. **`R11` — `#![no_std]` Canonical ABI Linear-Memory Synthesis (`GenomeIrV2`):**
   ([`r11-canonical-abi-synthesis.json`](../artifacts/component-complete/horizon-c-r11-r15/r11-canonical-abi-synthesis.json),
   `sha256:1ec7c2933d5ffbb22ac7d0393aecf49723d8a200c3917e67df847339159a1e37`)
   Executing inside `#![no_std]` `compiler-tool.wasm`
   (`sha256:b0e51a929f5e01533b81f60c59893fcd2dae59807e70b8df295414da05206683`,
   `0` `rustc` invocations), synthesizes complete W3C Component Model binaries
   with linear memory, `cabi_realloc`, `cabi_post_*` arena reset, strict RFC
   3629 UTF-8 checks, bounded slice/JSON folds, and `result<blob-ref, failure>`
   lifting/lowering across three WIT *Species*:
   `r11-utf8-json-schema-validator` (`4,766` B, `1` import,
   `sha256:73cb7db6...`), `r11-telemetry-triage-classifier` (`4,458` B, `1`
   import, `sha256:00d5195b...`), and zero-capability
   `r11-pure-zero-import-router` (`3,824` B, `0` imports, `sha256:7ffaffe2...`).
2. **`R12` — Zero-`rustc` Stateful WIT Control-Plane Synthesis (`StateMachineIrV1`):**
   ([`r12-stateful-wit-synthesis.json`](../artifacts/component-complete/horizon-c-r11-r15/r12-stateful-wit-synthesis.json),
   `sha256:a477f606fa0fb9a7270a442d56a624e7dc90813a058f7d63602a16d5eb622877`)
   Verifies totality, DAG acyclicity, and zero-import authority of
   `StateMachineIrV1` and synthesizes standalone `supervisor-reducer.wasm`
   (`sha256:6e7a5225d343824ed81149d45c3b18f2293a87ed1cd79fe151952a3d8150b541`,
   `0` imports, `248,116` B vs. `R10` `249,080` B `-964` B; 7-turn Wasmtime fuel
   `10,433,105` vs. `10,597,281` `-164,176` instructions; `4/4` shadow replay
   runs) and `state-migration.wasm`
   (`sha256:d447cce92e3b9ef2e2141206a153322effc9752375397f0ad5f1ee2c4d952899`,
   `102,289` B) inside `compiler-tool.wasm` with `0` `rustc` or `wasm-tools`
   invocations while proving unspecialized template shells fail closed.
3. **`R13` — `compiler-tool` Peephole Optimizer & `#![no_std]` 25-Node Graph Composer:**
   ([`r13-in-wasm-graph-composer.json`](../artifacts/component-complete/horizon-c-r11-r15/r13-in-wasm-graph-composer.json),
   `sha256:057f76ee3afc178b3c8ba900e3e7bbf1a1b9dcb611e0a8fbffee7ecc6889a6f9`)
   `compiler_v1` peephole constant-folding/slice-coalescing reduces IR nodes
   `14 -> 8` (`-42.9%`) and Wasmtime fuel `636 -> 596` (`-6.3%`). Inside
   `compiler-tool.wasm`, `graph_composer` rewrites all `39` per-consumer host
   aliases across `25` nodes (`0` unaliased imports remaining) and composes
   `factory-root.wasm` (`7,387,262` B, `sha256:e182bf11...`) plus all `6` worker
   authorities with `0` host `wasm-tools compose` calls.
4. **`R14` — Closed-Loop Live OpenRouter HTTPS CEGIS & 5-Stage Sieve:**
   ([`r14-live-cegis-loop.json`](../artifacts/component-complete/horizon-c-r11-r15/r14-live-cegis-loop.json),
   `sha256:dbbb9687d981c8a67b2490f0a39799cb83945151541fb4e8bad58c0745d2cec5`)
   Executes multi-turn live TLS 1.3 OpenRouter synthesis (`openai/gpt-4o-mini`,
   signed HTTP constraint `sha256:638bd9e4...`) inside `#![no_std]`
   `exchange-service.wasm` (`Turn 0` counterexample → `Turn 1` repair
   `r14-live-cegis-e0-turn-1`, signed envelope `sha256:13d8940b...`, zero-import
   `.wasm` `sha256:c11c5bd3...`), enforces outbound leak blocking + `S3` holdout
   redaction (`"holdout-suite-regression"`), replays after credential-free disk
   restart with `0` HTTP calls, and leaks `0` credential or holdout bytes.
5. **`R15` — 4-Epoch V2 Compression, Zero-Import Assimilation & $G_0 \to G_3$ Closure:**
   ([`r15-horizon-c-closure.json`](../artifacts/component-complete/horizon-c-r11-r15/r15-horizon-c-closure.json),
   `sha256:c707bfc95fcd2ed9643676c48805161d0baf322f23ed6a57b5e36c013a050730`;
   dossier `sha256:810533241eb56bb0374c5aa3806a4834f911a16904c1c2dff1d5361db8abf22b`;
   decision `sha256:2c3d8ddb1717a1b15184f1ff4829fadb92707d647b036bf0d79db84220a81fce`;
   16/16 negative controls
   `sha256:2e6f9bd8f0e46ea50c1a9f7236a7c79ea59a76c600d19ce3e590aedcd6f2f7bf`)
   Promotes 2 V2 *Molecules* + 2 V2 *Macromolecules* across `E0`..`E3`, feeds
   `LILO` summaries into live `E1` OpenRouter synthesis, lowers held-out IR
   nodes `31 -> 22` (`-29.0%`) and Wasmtime fuel `6,641 -> 6,632` while dropping
   `http-transport` calls `2 -> 1 -> 0 -> 0`, and completes live
   $G_0$ (`38e9c6e4...`) → $G_1$ (`281ce9b6...`) → $G_2$ (`ecc09b17...`) →
   ($G_{\text{fault}}$ `e27552c0...` rolled back to $G_2$ by pinned
   `simplex-sentinel` `90c98f04...`) → $G_3$ (`3dedd91c...`), evaluated inside
   `#![no_std]` `closure-evaluator.wasm` on booted $G_3$ to `status: "closed"`
   (`external_qualification_claimed: false`).

#### Horizon D (`R16`–`R19`): Multi-function dynamic-heap synthesis, rotation-resilient CA/CT egress & capability-attenuated delegated self-certification

Normative contract:
[`contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md`](../contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md),
ADR [`CD-0006-r16-r19-horizon-d-v1.md`](../contracts/component-complete/decisions/CD-0006-r16-r19-horizon-d-v1.md),
and retained canonical JSON artifacts under
[`artifacts/component-complete/horizon-d-r16-r19/`](../artifacts/component-complete/horizon-d-r16-r19/README.md)
on the frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`,
`0` diff lines) and 8-interface native TCB
(`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`):

1. **`R16` — Multi-Function Imperative & Dynamic-Heap Synthesis (`ProgramIrV3`):**
   ([`r16-program-ir-v3-synthesis.json`](../artifacts/component-complete/horizon-d-r16-r19/r16-program-ir-v3-synthesis.json),
   `sha256:ae88e71de9ec22cfc98517db8fd667451483839627ef1eee34eac7252bcabf12`)
   `structured_program_codegen` inside `compiler-tool.wasm`
   (`sha256:206ec975744b8c210ac133a92019e34dd7ca82f216b4cb98cc938387497b3b0b`,
   `0` `rustc` calls) compiles modular user functions (`FunctionDefV3`,
   `CallFn`), structured imperative control flow (`Let`, `SetLocal`, `IfElse`,
   `Break`, `Return`, and step-bounded `WhileBounded`), and `memory.grow`-backed
   dynamic heap containers (growable `Vec<i32>` with `2x` doubling +
   `VecSortAsc`, and open-addressed FNV-1a `HashMap<Slice, i32>` with `2x`
   bucket-table rehashing and `cabi_post_*` arena reset) across
   `r16-token-frequency-histogram` (`sha256:27b5a267...`, `5,507` B, `2` user
   fns, `52,004` fuel), `r16-sliding-window-iqr-detector` (`sha256:9eece878...`,
   `5,854` B, `2` user fns, `32,522` fuel), and zero-import
   `r16-pure-dag-toposort-validator` (`sha256:9af5902d...`, `5,031` B, `0`
   imports, `20,307` fuel).
2. **`R17` — Rotation-Resilient CA-Chain & RFC 6962 CT-SCT Egress (`http-transport` v2):**
   ([`r17-ca-chain-ct-sct-egress.json`](../artifacts/component-complete/horizon-d-r16-r19/r17-ca-chain-ct-sct-egress.json),
   `sha256:dd1d3c8eca8c31627beef4b2e21cd79e1153006f2b1e9436aeec64251c02776f`)
   Verifies `wasm-biotic.http-transport-constraints.v2` across both
   `wasm-biotic-kernel` and `wasm-biotic-independent-substrate`: zero-downtime
   TLS 1.3 leaf certificate rotation (`Leaf_A -> Leaf_B`) under one unchanged
   signed constraint (`leaf_spki_sha256: []`, Intermediate CA SPKI pin +
   `>= 2` distinct RFC 6962 X.509v3 embedded CT logs under
   `OID 1.3.6.1.4.1.11129.2.4.2`), fail-closed pre-credential rejection of
   rogue CAs and missing/duplicate/untrusted SCTs, and live TLS 1.3 OpenRouter
   (`openai/gpt-4o-mini`) 2-turn `ProgramIrV3` CEGIS synthesis under constraint
   `sha256:c4fe6af181941d06516c1ee5d8f232707918938096c8cd13fdd0cc05d822ee11`
   (`0` leaf pins, Intermediate CA SPKI `sha256:908769e8...`, `2` embedded CT
   logs, `0` replay HTTP dispatches).
3. **`R18` — Capability-Attenuated Delegated Self-Certification (`SignedReleaseCertificationV2`):**
   ([`r18-delegated-certification.json`](../artifacts/component-complete/horizon-d-r16-r19/r18-delegated-certification.json),
   `sha256:f3a7250efacc61c60799d15b7fa118fe45dcd04e4b729a2273c91c9b134adba0`)
   Offline root key `e26d94b8...` signs $G_0$ (`v1`) and one
   `DelegatedCertifierWarrantV1`
   (`sha256:93b08c82c0d7a3034857d364312334f25c1c9fbd87aace35ee0a9cb78a701d9f`)
   delegating bounded `v2` signing to non-exportable `key-service` key
   `b828137e...` inside `exchange-service.wasm` (`0` network calls, monotonic
   `"warrant-gen/{warrant_id}/{generation}"` lock), while both substrates reject
   5 adversarial escalation cases (mutating `simplex-sentinel`, widening
   `compiler-tool` with `http-transport`, swapping an unauthorized HTTP
   constraint, exceeding `max_delegated_generations`, and forging a warrant).
4. **`R19` — Autonomous Self-Certified $G_0 \to G_3$ Closure & 18-Case Negative Matrix:**
   ([`r19-horizon-d-closure.json`](../artifacts/component-complete/horizon-d-r16-r19/r19-horizon-d-closure.json),
   `sha256:90e30f3674e4e788cda6a84a2fef16315280080d1ac9fe1f5eb6be144738abee`;
   dossier `sha256:0e139a4ed28bcbf0a05f5b3dd58ad716fc451e871d52fa07711a7752fd3f0c65`;
   decision `sha256:d9fa78a66b1c5303e0ea4ff535a74905acfcf79c9da09de639505cab0f829c15`;
   18/18 negative controls
   `sha256:339bb25f33e022d0de3301ed9c8aad81a20a2aa91a7008471a1a5a0c88a2f5a2`)
   With the offline root private key retired after $G_0$ (`d1374382...`), the
   25-node factory autonomously synthesizes, composes in-Wasm, and self-certifies
   $G_1$ (`4da9b177...`, gen `1`) → $G_2$ (`406c3a4f...`, gen `2`) →
   ($G_{\text{fault}}$ `1636baee...`, gen `3`, rolled back to $G_2$ by
   warrant-pinned `simplex-sentinel` `90c98f04...`) → $G_3$ (`fc8cc6ef...`,
   gen `4`, dropping `http-transport` under monotonic warrant attenuation),
   verified across both `wasm-biotic-kernel` and
   `wasm-biotic-independent-substrate` and evaluated inside
   `closure-evaluator.wasm` (`0f7fd202...`) on booted $G_3$ to
   `status: "closed"` (`external_qualification_claimed: false`).

#### Non-negotiable guardrails across R6–R19

Every downstream phase toward the North Star remains bound by four hard
invariants:

1. **Frozen native mechanism boundary:** `kernel/` remains restricted to the
   eight generic substrate primitives; every new synthesis, compression,
   sentinel or assimilation capability enters solely as a digest-admitted
   `#![no_std]` Wasm component.
2. **Structured genotypes, never raw source-tree self-patching:** Evolution
   operates over typed DAGs, explicit WIT *Species* contracts and content-hashed
   *Isotopes*, never in-place mutation of arbitrary source directories.
3. **Unforgeable WIT capability wall between proposers and evaluators:**
   `planner-worker`, `builder-worker` and external LLM mitochondria may propose
   candidate genomes, but cannot read holdout test blobs or mutate
   `validation-service`, `review-service`, `closure-evaluator` or the R6
   Sentinel.
4. **Physical cost honesty:** Real kernel-measured Wasm fuel, linear-memory
   pages, Canonical ABI copy bytes and capability-import diffs govern selection
   so evolution favors smaller, faster, lower-authority components over time.

## 11. Canonical verification procedure

For the ordinary networked Git checkout, run the pinned, sharded verification
driver:

```bash
./scripts/verify.sh
```

That verifies the immutable Git import of the signed 325-file project closure,
the compact R4 record, all release-tool and native-inventory tests, the
component/kernel/tool/oracle Rust suites, and the component build. See
[`R4-SOURCE-BASELINE.md`](R4-SOURCE-BASELINE.md) for the deliberate separation
between normal registry-backed development and the exact vendored offline
source archive.

Full release verification is a separate custody operation. It requires
OpenSSL 3 with Ed25519 `pkeyutl -rawin` support; Apple LibreSSL is insufficient.
The Operations custody runbook pins the exact executable and records the
successful Bob verification environment.

Verify the R4 publication from independently obtained generation-1 policy and
raw package-certifier leaf-key bytes. Do not trust policy or key copies merely
because they are inside the publication:

```bash
python3 tools/r4-publication.py verify \
  --publication PATH_TO_SHA256_PUBLICATION_ROOT \
  --policy PATH_TO_INDEPENDENT_GENESIS_POLICY \
  --release-public-key PATH_TO_INDEPENDENT_RAW_LEAF_KEY
```

Then follow [`tools/R4-PUBLIC-RECOVERY.md`](../tools/R4-PUBLIC-RECOVERY.md) from
an absent install and mechanism-state root. The procedure safely verifies and
extracts the source, component-release and install archives, selects one of the
two closed native targets, and performs bootstrap, inactive successor
admission, upgrade, rollback and restart without private material.

The final aggregate is external to the publication and must reproduce from the
exact pre-publication matrix, publication-negative report and fresh
post-publication reports:

```bash
python3 tools/r4-aggregate.py verify \
  --matrix PATH_TO_MATRIX \
  --publication PATH_TO_SHA256_PUBLICATION_ROOT \
  --policy PATH_TO_INDEPENDENT_GENESIS_POLICY \
  --release-public-key PATH_TO_INDEPENDENT_RAW_LEAF_KEY \
  --publication-negatives PATH_TO_PUBLICATION_NEGATIVES \
  --postpublication-recovery PATH_TO_RECOVERY_REPORT \
  --postpublication-lifecycle PATH_TO_LIFECYCLE_REPORT \
  --aggregate PATH_TO_FINAL_AGGREGATE
```

Every `PATH_TO_*` value must resolve to the exact object named by the final R4
release record. A placeholder is not evidence. Verification must report the
same publication root and aggregate digest listed in section 3.

The retained R3 release remains independently verifiable by passing its
content-addressed directory to `tools/component-release-bundle.py verify` with
the independently obtained raw Ed25519 key:

```bash
python3 tools/component-release-bundle.py verify \
  artifacts/component-complete/releases/sha256-ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9 \
  --expected-public-key-hex \
  033212831d4f2022bce8bc70e8f4d7d970b41e1d32a35a207dd0d7731db9352a
```

The retained R2 release likewise remains independently verifiable as historical
evidence:

```bash
python3 tools/component-release-bundle.py verify \
  artifacts/component-complete/releases/sha256-0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52 \
  --expected-public-key-hex \
  70bb289c70ee950e7dd85db57a873cd4771fa618c54720a48ee22da749521223
```

Re-run the retained R2 post-signing negative matrix against temporary bundle
copies:

```bash
python3 tools/release-negative-matrix.py \
  --bundle artifacts/component-complete/releases/sha256-0cb0ba1aad8676e38f535bdf1dfac030e43d2891704a0e629844bdb0a2bd4a52 \
  --public-key-hex \
  70bb289c70ee950e7dd85db57a873cd4771fa618c54720a48ee22da749521223 \
  --campaign-label r2 \
  --out artifacts/component-complete/2026-08-03-r2-release-negative-matrix.v1.json
```

Verify the standalone production kernel:

```bash
RUSTUP_HOME=/private/tmp/wasmbiotic-rustup \
CARGO_HOME=/tmp/wasmbiotic-cargo \
CARGO_TARGET_DIR=/tmp/wasmbiotic-kernel-target \
cargo test --locked --offline --manifest-path kernel/Cargo.toml --all-targets
```

Build and execute a new signed package cohort with an external certifier key:

```bash
RUSTUP_HOME=/private/tmp/wasmbiotic-rustup \
CARGO_HOME=/tmp/wasmbiotic-cargo \
WASM_TOOLS=/tmp/wasmbiotic-cargo/bin/wasm-tools \
/tmp/wasmbiotic-cargo/bin/cargo run --locked \
  --manifest-path tools/component-graph-package/Cargo.toml -- \
  --certifier-pkcs8 PATH_TO_EXTERNAL_PKCS8_KEY \
  --certifier-identity REVIEWED_CERTIFIER_IDENTITY \
  --r3-http-constraints PATH_TO_REVIEWED_HTTP_CONSTRAINTS \
  --out PATH_TO_NEW_PACKAGE_COHORT
```

The production launcher exposes only generic lifecycle commands:

```text
wasm-biotic-kernel init  MECHANISM_STATE TRUSTED_INITIAL_MANIFEST CERTIFIER_PUBLIC_KEY_HEX [OPERATOR_CONFIG]
wasm-biotic-kernel admit GRAPH_PACKAGE MECHANISM_STATE
wasm-biotic-kernel serve ACTIVE_GRAPH_PACKAGE MECHANISM_STATE
```

Route meaning and response policy remain in `factory-control`.

Re-execute and verify the complete Horizon A `R6`–`R10` self-hosting
generational qualification cohort ($G_0 \to G_1 \to G_2$) and 12-case negative
control suite:

```bash
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  north-star-qualify --out-dir artifacts/component-complete/north-star-r6-r10
python3 -m unittest tools/test_r6_r10_north_star.py -v
```

Verify the retained Horizon C `R11`–`R15` live-synthesis & 4-generation
self-hosting qualification cohort ($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$)
and 16-case negative control suite offline, or re-execute the live OpenRouter
qualification driver:

```bash
python3 -m unittest tools/test_r11_r15_horizon_c.py -v

WASM_BIOTIC_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl \
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  horizon-c-qualify \
  --out-dir artifacts/component-complete/horizon-c-r11-r15 \
  --openrouter-secret-file PATH_TO_OPENROUTER_API_KEY \
  --openssl /opt/homebrew/opt/openssl@3/bin/openssl
```

Verify the retained Horizon D `R16`–`R19` multi-function dynamic-heap synthesis,
CA/CT v2 egress & autonomous delegated self-certification cohort
($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$) and 18-case
negative control suite offline, or re-execute the live OpenRouter qualification
driver:

```bash
python3 -m unittest tools/test_r16_r19_horizon_d.py -v

# Live regeneration (requires OPENROUTER_API_KEY set in the environment):
WASM_BIOTIC_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl \
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  horizon-d-qualify \
  --out artifacts/component-complete/horizon-d-r16-r19 \
  --openssl /opt/homebrew/opt/openssl@3/bin/openssl
```

Verify the retained `R20` general multi-interface WIT compilation record offline,
or re-run the Wasmtime v43.0.1 and 25-node `wasm-biotic-kernel` +
`wasm-biotic-independent-substrate` qualification driver:

```bash
python3 -m unittest tools/test_r20_multi_interface_wit.py -v

WASM_BIOTIC_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl \
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r20-multi-interface-qualify \
  --out-json artifacts/component-complete/r20-multi-interface-wit/r20-multi-interface-wit-qualification.json
```

Verify the retained `R21` (Biotic Genesis Act I) zero-toolchain multi-component
custom-`.wit` foundry record offline, or re-run the live TLS 1.3 CA/CT OpenRouter
multi-turn CEGIS qualification driver:

```bash
python3 -m unittest tools/test_r21_zero_toolchain_foundry.py -v

# Live regeneration (requires OpenRouter provider credential present in runtime environment):
WASM_BIOTIC_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl \
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r21-foundry-qualify \
  --out artifacts/component-complete/r21-zero-toolchain-foundry \
  --openssl /opt/homebrew/opt/openssl@3/bin/openssl
```

### 11.7 Act II (`R22`) — *"Ship of Theseus"* Warrant-Governed Multi-Organ Self-Replacement ($G_0 \to G_6$)

- **Status:** **Closed (`2026-12-23`)**
- **Retained Evidence:** [`../artifacts/component-complete/r22-ship-of-theseus/r22-ship-of-theseus-lineage.json`](../artifacts/component-complete/r22-ship-of-theseus/r22-ship-of-theseus-lineage.json) (`sha256:bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100`), [`../artifacts/component-complete/r22-ship-of-theseus/README.md`](../artifacts/component-complete/r22-ship-of-theseus/README.md)
- **Boundary Invariants:** Frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`, `0` diff lines), frozen 8-interface native TCB (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`, `0` diff lines), unmodified `R21` `compiler-tool.wasm` (`sha256:1ef23da52d41c3e15e2435bf23eb0855048890e3e62313a5604180eec99f2bc4`) and `exchange-service.wasm` (`sha256:951ced93354b609195d350a15096215f8b6de83e80807375ba866e8747c79f2c`), `0` `Cargo.toml` / `Cargo.lock` drift.
- **Generational Lineage & Crucible Results:**
  - **$G_0$ (`sha256:d12defbb3e3a6d8c4f0d2cf5d855c7417cab97890107d47fe8bb2cba7896a861`, `0/25` zero-`rustc`):** Root-certified `v1` 25-node baseline; issued one `DelegatedCertifierWarrantV1` (`sha256:daf937339cdd0c27f2d10bcd14537bbb1777aa31bb809f3431aeed7c5993759f`, `max_delegated_generations = 6`) and permanently destroyed the offline root Ed25519 private key before $G_1$.
  - **$G_1$ (`sha256:e53ac65d03b047aae033ecc4440d10d393bdce4feae782799934d7233b379054`, `3/25` = `12%`, gen `1`):** 4-turn live OpenRouter TLS 1.3 CA/CT CEGIS (`openai/gpt-4.1`, `0` leaf SPKI pins, Intermediate CA SPKI `sha256:908769e8...`, `2` CT logs) synthesized `admitted-tool-probe` (`sha256:f524ea83...`, `4,982` B), plus `#![no_std]` `MultiInterfaceProgramIrV3` synthesis of `planner-worker` (`sha256:406ba3db...`, `21,610` B) and `validator-worker` (`sha256:3c2638ac...`, `21,040` B, `2/2` bit-exact differential matches vs `rustc` $G_0$ + `4/4` `/v1/evolution/shadow` runs).
  - **$G_2$ (`sha256:408087f7690d8c1a1d7a24b80b9be2d1cde0b653f8fcb9f441ba283ed9ea69a9`, `7/25` = `28%`, gen `2`):** Synthesized `builder-worker`, `reviewer-worker`, `packager-worker`, and `continuity-worker` in `#![no_std]` `compiler-tool.wasm` — **100% of all 6 specialist workers zero-`rustc`**.
  - **$G_3$ (`sha256:7a446a29a9234a6819b72cc92fb0286bb2697923a0665b5e5bc2a9755c7412c3`, `11/25` = `44%`, gen `3`):** Proved live mid-run TLS 1.3 leaf-certificate rotation (`Leaf_A -> Leaf_B`, `0` leaf pins, `0` re-signing) and synthesized `scheduling-service`, `build-service`, `validation-service`, and `review-service` in `#![no_std]` `compiler-tool.wasm`.
  - **$G_{\text{fault}} \to G_3$ (`sha256:f0b7672b5966f368f6ae3e8f0c017dd640bbfbf5c546b03318465e8f7dac356b`, gen `4`):** Rejected Warrant Law 2 worker capability-escalation (`http-transport` & `key-service`) in both `exchange-service.wasm` and native kernel admission, and atomically rolled back Byzantine `scheduling-service` (dropping durable `wasm-biotic.schedule.v1` commits with `successor_self_rollback_suppressed: true`) to $G_3$ (`rolled-back-to-lkg`) via warrant-pinned `simplex-sentinel` with `0` lost jobs.
  - **$G_5$ (`sha256:805b21c0a73e38beaa218010887ebdcb6c5c3f69e3fe4265656bab5a3e70f3fe`, `13/25` = `52%` Majority, gen `5`) → $G_6$ (`sha256:a705f817ea4d54bd775902cefb5c66d4c8693a528238120b3c5e12141b57e05f`, `13/25` = `52%`, `0` Network, gen `6`):** Assimilated `supervisor-reducer` + `state-migration` + `2` V2 macromolecules, self-certified network-severed `SubstrateProfileV2`, migrated via zero-`rustc` `state-migration.wasm`, erased `http-materials`, cold-rebooted `OpaqueRootManager::boot`, proved outbound HTTP fails closed (`0` succeeded `http-transport` calls), preserved `6/6` healthy jobs, shrank the 13 replaced organs by **`-86.68%`** (`4,050,769` → `539,496` B) and the 25-node factory by **`-29.70%`** (`11,821,214` → `8,309,941` B), and passed `wasm-biotic-independent-substrate verify-lineage` across `[G0, G1, G2, G3, G5, G6]`.

```bash
# Offline verification (included in ./scripts/verify.sh python and rust-tools):
python3 -m unittest tools/test_r22_ship_of_theseus.py -v
cargo test --locked --manifest-path tools/component-graph-package/Cargo.toml biotic_genesis_r22

# Live regeneration (requires OpenRouter provider credential present in runtime environment):
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r22-ship-of-theseus-qualify \
  --out artifacts/component-complete/r22-ship-of-theseus \
  --model openai/gpt-4.1
```

### 11.8 Act III (`R23`) & 3-Act Finale — Cross-Host 2PC `tlsn` MPC-TLS Progenitor → Air-Gapped Linux `x86_64` Evolution & `24/24` Wasm Tamper Matrix Closure

- **Status:** **Closed (`2026-12-23`)**
- **Retained Evidence:**
  - [`../artifacts/component-complete/r23-cross-host-genesis/r23-cross-host-evidence.json`](../artifacts/component-complete/r23-cross-host-genesis/r23-cross-host-evidence.json) (`sha256:49cbe30e06fff1db3986c7355c339bd504d613a9d9cf617d625eb629ddd66ee6`)
  - [`../artifacts/component-complete/r23-cross-host-genesis/biotic-genesis-dossier.json`](../artifacts/component-complete/r23-cross-host-genesis/biotic-genesis-dossier.json) (pretty `sha256:0278109051047b76bd78044f70bea042a63091c8059c8fee21a110c0d1c6ab8c`, canonical `sha256:35c428a508e4cb2ce0ac2fdba7b9a3bacb6f0709d25b290d1b8fb6941518bffc`)
  - [`../artifacts/component-complete/r23-cross-host-genesis/biotic-genesis-decision.json`](../artifacts/component-complete/r23-cross-host-genesis/biotic-genesis-decision.json) (pretty `sha256:782a86eaedad5bdf7a34b26363a9067eddd43a58264721dad39fac7cd03de939`, canonical `sha256:953f1d6acdc405ec115ee8b9a72165b27002279d1ea2a496bded83a7156ae475`)
  - [`../artifacts/component-complete/r23-cross-host-genesis/negative-controls-24.json`](../artifacts/component-complete/r23-cross-host-genesis/negative-controls-24.json) (`sha256:94fcc1cb3454754d3b17553dc14fa4b74e4d6899aaac1773286459fe88c48bd7`)
  - [`../artifacts/component-complete/r23-cross-host-genesis/README.md`](../artifacts/component-complete/r23-cross-host-genesis/README.md)
- **Boundary Invariants:** Frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`, `0` diff lines), frozen 8-interface native TCB (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`, `0` diff lines), unmodified `compiler-tool.wasm` (`sha256:1ef23da52d41c3e15e2435bf23eb0855048890e3e62313a5604180eec99f2bc4`), `#![no_std]` `closure-evaluator.wasm` (`sha256:28550fbd20bf55de798f7b7d376deeb732ff24598edc20d7e073ad7536e1341f`), `0` `Cargo.toml` / `Cargo.lock` drift.
- **3-Host, 2-Architecture Execution & Unified 3-Act Closure Results:**
  - **2PC `tlsn` (`v0.1.0-beta.1`) MPC-TLS Notarized Zero-Toolchain Synthesis (`bobs-mac-mini` ↔ `jacobs-macbook-air`):** Prover on `bobs-mac-mini` (`aarch64-apple-darwin`) and Verifier/Notary on `jacobs-macbook-air` (`aarch64-apple-darwin`, Notary secp256k1 `vk=037f8052...`) executed a live MPC-TLS 1.3 OpenRouter synthesis session (`openai/gpt-4.1`, `HTTP 200`, `Authorization` redacted inside MPC, `0` secret bytes disclosed, `presentation.tlsn` `sha256:ac4e8455...`), extracting `MultiInterfaceProgramIrV3` (`sha256:52adfe11...`) for `package biotic:airgap-beacon@1.0.0` (`WIT sha256:97cd05c5...`), compiling `notarized-beacon.wasm` (`sha256:77763dd4138346a38977898c2152a8cda98f30067b00a8c6c47eb181e75c9616`, `5,879` B) inside `#![no_std]` `compiler-tool.wasm` (`0` `rustc`, `0` `wasm-tools`), and signing `wasm-biotic.r23-tlsn-synthesis-witness.v1` (`statement_digest_hex: f40a0b46...`, witness Ed25519 key `cfbc75b9...`, pairwise distinct from retired root `a18e9e53...` and delegated certifier `13f07022...`).
  - **Air-Gapped Linux `x86_64` Ingestion, Crash/Reopen Survival & Cross-Arch Parity (`navillus`):** Inside `docker run --rm --network=none` on `navillus` (`x86_64-unknown-linux-gnu`, `/sys/class/net` = `["lo"]`, `0` external NICs, `0` compiler toolchain, `http-transport` disabled from birth), `wasm-biotic-independent-substrate verify-lineage` verified all `6` healthy generations `[G0, G1, G2, G3, G5, G6]` (`G0` `sha256:5470ae2b...` → `G6` `sha256:c4be7eb2ee86bdb424742c2c44c8bef70e75c7a5759f5634380b9a2e113d26b6`, warrant `sha256:6ba3b137...`, `13/25` = `52.0%` zero-`rustc` organs shrinking `-86.68%` from `4,050,769` to `539,589` B); completed pre-crash `G0` job `job-sha256-e5906696...`, migrated durable state across `G0 -> G1 -> G2 -> G3 -> G5 -> G6`, survived an injected mid-handoff process crash & cold disk reopen with `0` lost `transaction-store` jobs, completed offline 6-worker `G6` job `job-sha256-9969f750...` (`output sha256:d2b0fef1...`), and proved bit-exact `arm64` == `x86_64` output parity on both Act I's `sentinel-grid-composed.wasm` (`sha256:4bcd4fd1...`, `128` calls, `0` B memory drift, Merkle head `7692361c...`) and `notarized-beacon.wasm` (`sha256:77763dd4...`, 8-vector digest `89d07cd9...`).
  - **In-Wasm `#![no_std]` Closure Evaluation & `24/24` Tamper Matrix:** Warrant-pinned `#![no_std]` `closure-evaluator.wasm` (`sha256:28550fbd...`) evaluated `biotic-genesis-dossier.json` inside booted air-gapped `G6` on `navillus` to `status: "closed"` (`scope: "biotic-genesis-3act-foundry-theseus-cross-host-r21-r23"`, `external_qualification_claimed: false`, `blockers: []`) and rejected **`24 / 24` fail-closed negative-control tamper probes** (`8` Act I + `8` Act II + `8` Act III), re-verified byte-identically on `aarch64-apple-darwin`.

```bash
# Offline verification (included in ./scripts/verify.sh python, components, and rust-tools):
python3 -m unittest tools/test_r21_r23_biotic_genesis.py -v
cargo test --locked --manifest-path components/closure-evaluator/Cargo.toml biotic_genesis

# Re-evaluate the retained R23 closure dossier and 24/24 tamper matrix in #![no_std] Wasm:
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r23-reverify-retained-dossier \
  --artifacts-dir artifacts/component-complete/r23-cross-host-genesis \
  --out /tmp/r23-reverify-check
```

### 11.9 Path B (`R24`) — Continuous `Kernel v2` Durability & 120-Hour Open-Ended `.wit` Autonomous Evolution Marathon

- **Status:** **Closed (`2026-12-24`)**
- **Retained Evidence:**
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-kernel-v2-durability.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-kernel-v2-durability.json) (`sha256:f1b9d437bc2354bda900619b4d9d87232abed45ce0ced0aef778c37bca7a8900`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-open-ended-evolution.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-open-ended-evolution.json) (`sha256:eb6417a8c7b47aaef5b366f5c429d648e1f7d87b5d86c3374ae80910e0b7a480`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-cross-arch-witness.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-cross-arch-witness.json) (`sha256:9e5a43174198fd8a39643445d71b1b8b8ac7a4d18350834cd4220cec78663fb3`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-niche-catalog.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-niche-catalog.json) (`sha256:f07f5f1ccd8dfbfe782294e6acd462c24f2b3866e15cf87f6d36efdd49069a04`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-continuous-marathon-dossier.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-continuous-marathon-dossier.json) (`sha256:6b096af4e36064f660447d04d114348727ec84114cb9a44b175ca72f93a8ed3b`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/r24-continuous-marathon-decision.json`](../artifacts/component-complete/r24-continuous-kernel-v2/r24-continuous-marathon-decision.json) (`sha256:9669f4f1a6684a2b50a7d2d5854e0e6d5cd7d4477890152ecec24d894d7dfd47`)
  - [`../artifacts/component-complete/r24-continuous-kernel-v2/README.md`](../artifacts/component-complete/r24-continuous-kernel-v2/README.md)
- **Boundary Invariants:** Frozen WIT package (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`, `0` diff lines), certified 8-interface `Kernel v2` native TCB (`sha256:a399f123b23ed141c68af373c7c65ba143b30bd0663291552fbbf83b3a62f51e`), `0` `Cargo.toml` / `Cargo.lock` drift.
- **Continuous Kernel v2 & Open-Ended Evolution Results:**
  - **`O(1)` Append-Only WAL, Transitive CAS Blob GC, `WarrantV2`, & Hourly Egress Ceilings:** Upgraded `LocalMechanisms` with `mechanisms.wal.jsonl` + `mechanisms.head` (`300` WAL frames exercised, torn-tail power-loss recovery, mid-log tamper fail-closed rejection), transitive 64-hex BFS CAS blob garbage collection reclaiming orphan candidate `.wasm` blobs while preserving all active/lineage/HTTP-window roots, `DelegatedCertifierWarrantV2` (`sha256:5a3908be...`, `120`-hour = `432,000,000 ms` window, `max_delegated_generations = 100,000`, contiguous non-skipping & slot `2,048 > 1,024` verified, expired warrant rejected fail-closed) + `SignedReleaseCertificationV3`, rolling 1-hour `max_requests_per_hour <= 10` operator ceiling preserved across GC, and policy-neutral `wasm-biotic-kernel serve --wake-loop` ticks.
  - **Open-Ended Parametric `.wit` Curriculum & `LibrarySnapshotV3` Compression (`G0 -> G1 -> G2 -> G3`):** Evolved `10` open-ended `.wit` niches across all `8` parametric unbounded-tier families (including `2` 2-component custom-`.wit` pipelines composed via `#![no_std]` `compose_wit_component_dag_v2` inside `compiler-tool.wasm`, `0` `rustc`, `0` `wasm-tools`), rejecting trivial constant reward-hack candidates (`trivial-reward-hack-rejected`), proving `128`-call `0`-byte linear memory arena stability under Wasmtime `StoreLimits`, promoting `2` `ProgramIrV3` `MiFunctionDefV3` procedures (`abs_diff_i32`, `sym_clamp_i32`) and `2` reusable zero-import `.wasm` subcomponents into `LibrarySnapshotV3` inside `library-compressor.wasm` (cutting higher-tier search turns and export AST node counts), and verifying `[G0..G3]` (`G3` `sha256:4731815d75c868f10557fa1e9b74b2f52dfbb213e44dfe4fee42ce5ee1767acb`) via `wasm-biotic-independent-substrate verify-lineage` with `0` lost durable jobs.
  - **Air-Gapped Linux `x86_64` Witness & `16/16` Wasm Tamper Matrix:** `navillus` (`x86_64-unknown-linux-gnu` inside `docker run --rm --network=none`, `lo`-only, `0` external NICs, `0` compiler toolchain) verified `[G0..G3]` V3 lineage and re-executed all `10` niche `.wasm` components (`128` calls each), matching `bobs-mac-mini` (`aarch64-apple-darwin`) corpus digest `b53e0328075a35c85b2840c301943797cbb0fab2d7fd119a6503996274de4b2a` byte-for-byte (`witness_signer_public_key_hex: e06e7397...`); `#![no_std]` `closure-evaluator.wasm` evaluated `r24-continuous-marathon-dossier.json` to `status: "closed"` (`external_qualification_claimed: false`) and rejected **`16 / 16` fail-closed Wasm tamper probes**.

```bash
# Offline verification (included in ./scripts/verify.sh python, components, kernel, and rust-tools):
python3 -m unittest tools/test_r24_continuous_marathon.py -v
cargo test --locked --manifest-path components/closure-evaluator/Cargo.toml r24_marathon
```

## 12. Evidence locations

The compact current R4 release record is
[`sha256:659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12`](../artifacts/component-complete/r4-releases/sha256-659cdf6b1de2196a7f33fbd3cb55ed4dd7e7a8b514ce6970e1e392e6aabb8b12/).
The signed publication and
external post-publication aggregate remain authoritative; this roadmap mirrors
their identities and is not part of either closure.

The retained R3 aggregate is
[`sha256:ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9`](../artifacts/component-complete/releases/sha256-ed9eedf3633533cb877a0e0636f9b75a1a0050f426af623fc1ab5e934849e8c9/).

Supporting locations:

- normative component-complete contract: `contracts/component-complete/`;
- current machine reports: `artifacts/component-complete/`;
- component sources: `components/`;
- canonical WIT package: `wit/wasm-biotic/`;
- standalone native substrate: `kernel/`; and
- build, verification and reproduction tools: `tools/`.

Historical R0, R1 and R2 aggregate roots remain beside R3 under
`artifacts/component-complete/releases/`. R4 records live separately under
`artifacts/component-complete/r4-releases/` because the R4 publication and
external aggregate have a different self-reference boundary. Historical M0–M7
native-oracle records remain under `artifacts/baseline/` and historical
documentation. They prove only their named bytes and scopes.

## 13. Maintaining this roadmap

Every material status update must:

1. name exact graph, principal-inventory, TCB and profile digests;
2. distinguish component architecture, formal release and external North Star;
3. link retained machine-readable evidence;
4. report failures and rerun conditions, not only eventual passes;
5. treat any enabled mechanism or expanded service as a new qualification;
6. keep transitional native implementations labelled and unreachable;
7. preserve per-consumer graph-qualified authority unless a stronger signed
   model replaces it;
8. never move a missing component capability into native code for convenience;
   and
9. keep prior releases as history rather than silently rewriting their claims.

If prose and machine evidence disagree, the narrower machine-supported claim
wins until both are reconciled.
