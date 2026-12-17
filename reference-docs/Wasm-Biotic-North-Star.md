# Wasm-Biotic North Star

This document codifies the **North-Star goal** of the Wasm-Biotic and AIAF (AI-Agent-Factory) project, unifying the long-range architectural destination with the concrete operational gate tracked by the release roadmap.

It sits in `reference-docs/` alongside [Wasm-Biotic Core Principles](./Wasm-Biotic-Core-Principles.md), [Wasm-Biotic Literature Review](./Wasm-Biotic-Literature-Review.md), [Wasm-Biotic North-Star Research](./Wasm-Biotic-North-Star-Research.md), [Wasm-Biotic Paradigm](./Wasm-Biotic%20Paradigm.md), [System View](./System-View-WASM-Biotic-Paradigm.md), [North Star Inspiration](./AIAF-NorthStar-Inspiration.md), [Self-Hosting Thesis](./AIAF-Self-Hosting-Thesis.md), and [Design Memo: Evolution Engine](./Design-Memo-Wasm-Biotic-EvolutionEngine.md), while [`../contracts/component-complete/`](../contracts/component-complete/README.md) and [`../notes/ROADMAP.md`](../notes/ROADMAP.md) remain the normative contract and release-status authorities.

---

## Canonical North-Star Statement

In four words, the ultimate goal of the project is:

> **Wasm-Biotic creating Wasm-Biotic.**

In formal architectural terms:

> **Wasm-Biotic aims to internalize the complete agentic harness required to synthesize, validate, shadow-compare, package, promote, and replace both target software and successor generations of Wasm-Biotic-native factories under explicit lineage, capability, and boundary control.**

To keep long-range ambition and current machine-verified evidence strictly separate (Principle 5 of [Wasm-Biotic Core Principles](./Wasm-Biotic-Core-Principles.md)), the project defines the North Star across **two explicit horizons**:

| Horizon | Scope | Current R4 Status | Governing Authority |
| :--- | :--- | :--- | :--- |
| **A. Ultimate Architectural North Star** | A self-hosting, governed Wasm-component ecosystem that accumulates reusable computational structure across tiers and produces better generations of its own supervisors, workers, and factory services. | **Downstream** (bounded 22-component self-upgrade loop proven locally on narrow fixtures) | [`AIAF-Self-Hosting-Thesis.md`](./AIAF-Self-Hosting-Thesis.md), [`Design-Memo-Wasm-Biotic-EvolutionEngine.md`](./Design-Memo-Wasm-Biotic-EvolutionEngine.md) |
| **B. Operational "External North Star" Gate (`R5`)** | Proving the bounded component-complete factory against genuinely external facts: a live provider, independent external custody/quorum, independent human review, component-evaluated closure dossier, and external publication authority. | **`Not yet` — technical stack (`R5-C0`..`R5-C3`, Wasm Ed25519 `closure-evaluator`, 16-case tamper matrix) verified; awaiting external human `R5-C4`/`R5-C5` ceremony counter-signatures** | [`../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md), [`../notes/ROADMAP.md`](../notes/ROADMAP.md), [`../README.md`](../README.md) |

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

However, R4's workload remains deliberately narrow (`wasm-biotic:text-program@1`, inline workspaces, `local-fixture`, and a reviewed loopback pinned-TLS peer), its 2-of-3 signing ceremony and second physical host (`bobs-mac-mini`) remained under single-operator control, and its signed publication is a portable directory rather than an external registry. Because component completeness cannot manufacture external real-world facts that have not occurred, `external_north_star_claim` remains **`false`** (`operational_decision: "not_yet"`).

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

### Concrete Post-R5 Stage Definitions & Exit Gates

| Stage | Architectural Focus & Academic Grounding | Concrete Exit Gate |
| :--- | :--- | :--- |
| **`R5` Human Ceremony** | External 2-of-3 human custody (`R5-C4`) + independent human review (`R5-C5`) over the public GHCR/GitHub Release bundle (`DECO`, `CHAINIAC`, `TUF`). | `closure-evaluator` evaluates the counter-signed R5 dossier to `status: "closed"` with 6 pairwise-disjoint Ed25519 keys. |
| **`R6` Simplex Sentinel** | Version `wasm-biotic:factory@0.2.0` adding an epoch-pinned `#![no_std]` Sentinel component outside the mutating supervisor/worker subgraph (Sha `Simplex`, `Neural Simplex`). | Fault-injected non-trapping successor regression that suppresses self-rollback is deterministically rolled back to $G_{\text{LKG}}$ by the Sentinel while `kernel/` stays policy-neutral. |
| **`R7` In-Wasm Synthesis (`MVP-1`)** | Retire `wasm-biotic:text-program@1` via `#![no_std]` Typed-DAG → `.wasm` emission (`wasm-encoder`), strict WIT capability separation of holdout blobs (`RSI-Audit`, `FalseLead`), and Wasm32 fuel Pareto scoring. | 6-worker factory synthesizes, validates, packages, and replay-verifies real zero-import `.wasm` isotopes across $\ge 3$ nontrivial WIT *Species*, beating beam/random baselines. |
| **`R8` Library Epochs (`MVP-2`)** | Epoch-bounded `library-compressor` component (`egg`, `Stitch`, `babble`, `LILO`) plus comparative pass/fail trajectory recombination (`MGM`) across `POET` niches. | Measurable drop in average DAG nodes-to-solution and synthesis Wasm fuel on held-out *Species* across $\ge 3$ consecutive epochs without archive bloat. |
| **`R9` Boundary & Assimilation (`MVP-3`/`MVP-4`)** | Fuse pure helper cells to cut Canonical ABI `cabi_realloc` copies while isolating capability *organelles* (`SOAAP`); apply `OGIS` + Verified Lifting (`VIPER`) to R5 `exchange-service` + `tlsn` replay traces. | Measured Canonical ABI vs. authority Pareto win on multi-component assemblies, plus $\ge 1$ recurring external `exchange-service` behavior assimilated into a zero-network Wasm component (dropping `http-transport`). |
| **`R10` Self-Hosting Closure** | Blast-radius-sequenced self-improvement: (1) pure scoring/migration components → (2) `supervisor-reducer` under `factory-evolution.shadow` → (3) signed multi-node $G_t \to G_{t+1} \to G_{t+2}$ handoff. | Factory synthesizes, shadow-proves, packages, and promotes a measurably superior successor generation of its own components that then synthesizes the next generation. |

### Four Non-Negotiable Guardrails Along the Course

1. **Freeze the Native TCB:** Keep `kernel/` restricted to the eight generic WIT mechanisms; every new synthesis, compression, sentinel, or assimilation capability enters solely as a digest-admitted `#![no_std]` WebAssembly component.
2. **Evolve Structured Genotypes, Never Raw Source Trees:** Mutate typed DAGs and WIT *Species/Isotope* assemblies rather than patching arbitrary source directories in place, preserving legibility and compositional reuse.
3. **Hard Capability Wall Between Proposers and Evaluators:** `planner-worker`, `builder-worker`, and external LLM mitochondria may propose candidate genomes, never read holdout test suites or mutate `validation-service`, `review-service`, `closure-evaluator`, or the `R6` Sentinel.
4. **Physical Cost Honesty:** Measure actual `wasm-biotic-kernel` Wasm fuel, linear-memory pages, Canonical ABI copy bytes, and capability-import diffs on every candidate so selection favors smaller, faster, lower-authority components across generations.
