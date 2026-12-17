# Wasm-Biotic Core Principles

This document codifies the **five foundational principles** of the Wasm-Biotic and AIAF (AI-Agent-Factory) architecture.

It sits in `reference-docs/` alongside the [Wasm-Biotic North Star](./Wasm-Biotic-North-Star.md), [Wasm-Biotic Literature Review](./Wasm-Biotic-Literature-Review.md), [Wasm-Biotic North-Star Research](./Wasm-Biotic-North-Star-Research.md), [Wasm-Biotic Paradigm](./Wasm-Biotic%20Paradigm.md), [System View](./System-View-WASM-Biotic-Paradigm.md), [North Star Inspiration](./AIAF-NorthStar-Inspiration.md), and [Self-Hosting Thesis](./AIAF-Self-Hosting-Thesis.md) as a stable architectural constitution across release phases, while [`../contracts/component-complete/`](../contracts/component-complete/README.md) and [`../notes/ROADMAP.md`](../notes/ROADMAP.md) remain the normative contract and release-status authorities.

---

## Summary Table

| # | Core Principle | Governing Law | Primary Architectural Anchors |
| :-: | :--- | :--- | :--- |
| **1** | **Growth by Synthesis and Immutable Replacement** | Synthesize, validate, shadow, and atomically replace immutable artifacts; never mutate live code or state in place. | Split *Species* (`package@version/world`) vs. *Isotope* (`SHA-256`) identity; componentized `state-migration`; atomic last-known-good rollback |
| **2** | **Strict Mechanism-vs.-Policy Separation ("Only Run Components")** | Every factory role, service, router, workflow, migration, tool, and policy decision executes as a digest-admitted Wasm component. | `#![no_std]` Wasm components (`components/`); policy-neutral 8-interface native TCB (`kernel/`, `wit/wasm-biotic/substrate.wit`); zero WASI/shell escape |
| **3** | **Membrane-Mediated Least Authority (Dual Chemistry & Zero Ambient Power)** | Separate pure intracellular composition from WIT-contracted intercellular boundaries; bind host power per consumer without ambient authority. | *Local* vs. *Boundary* chemistry; honest Canonical ABI boundary costs; 34 content-derived per-consumer host-import aliases; non-exportable key/secret handles |
| **4** | **Deterministic, Replayable Supervision Over Caged Intelligence** | Probabilistic models and external inputs propose candidate mutations; deterministic, pure, receipt-driven harnesses decide and execute. | Zero-import `supervisor-reducer`; `factory-control` transactional outbox; disposable Wasm linear memory; Ed25519-signed approvals; honest `OutcomeUnknown` transport |
| **5** | **Cryptographic Lineage and Epistemic Hygiene ("Skeptical Truth")** | Every memory update, promotion, and release claim must be bound to reproducible cryptographic evidence, with unproved claims explicitly bounded. | Receipt-gated skeptical memory; hermetic source/vendor archives; multi-host bit-identical witnesses; 2-of-3 quorum + negative tamper matrices; machine-checked `Not yet` boundaries |

---

## 1. Growth by Synthesis and Immutable Replacement (Not In-Place Mutation)

Software in Wasm-Biotic improves by **discovering, validating, packaging, and promoting new compatible artifacts**, never by casually editing running systems or mutating shared artifacts in place.

- **Split Compatibility vs. Content Identity:** Public structural compatibility (**Species**: `package@version/world`) is deliberately separated from exact implementation identity (**Isotope**: cryptographic SHA-256 closure over canonical graph/manifest JSON, emitted WIT, build fingerprint, and compiled Wasm bytes). Compatibility is never conflated with byte-for-byte sameness, and runtime bindings never resolve mutable tags.
- **Governed Epoch Replacement:** Candidate successors are evaluated in non-mutating shadow runs against the incumbent before adoption.
- **Componentized State Migration & Atomic Rollback:** Durable state upgrades are executed by an admitted pure `state-migration` Wasm component rather than compiled-in host schema logic. `activation` switches the verified `(active_graph, active_state)` pair and transfers its single-owner activation handle atomically, preserving a verified last-known-good graph for deterministic boot-failure or component-decided rollback.

---

## 2. Strict Mechanism-vs.-Policy Separation ("Only Run Components")

> A Wasm-Biotic factory is a versioned, content-addressed graph of WebAssembly components. Its native substrate may instantiate, meter, persist, communicate, and enforce declared capabilities, but may not implement factory roles, services, workflows, or policy.

- **Complete Component Ownership:** Supervisors, routers, specialist workers (`planner`, `builder`, `validator`, `reviewer`, `packager`, `continuity`), all seven capability-service families (27 operations), protocol handlers, state migrations, and closure evaluators execute inside `#![no_std]` WebAssembly Component Model binaries admitted by SHA-256 digest.
- **Minimal, Substitutable Native TCB:** The standalone production substrate (`kernel/`) links zero WASI ambient interfaces and zero transitional native domain modules (`aiaf-v1` is retained strictly as an unreachable, feature-gated differential test oracle). It exposes only eight generic WIT mechanisms: `blob-store`, `transaction-store`, `clock`, `component-runner`, `http-transport`, `key-service`, `activation`, and `audit-log`.
- **No Native Process or Shell Escape:** `command-execute` means instantiating a manifest-admitted tool component by exact digest under fuel, memory, output, and wall-time bounds—never spawning a host shell or native subprocess. Replacing the native substrate with an independent implementation (`tools/independent-substrate`) must yield identical factory decisions.

---

## 3. Membrane-Mediated Least Authority (Dual Chemistry & Zero Ambient Power)

Wasm-Biotic enforces **two distinct composition regimes** and eliminates ambient authority across both:

- **Dual-Chemistry Law:**
  - *Local (Intracellular) Chemistry* governs pure, stateless building blocks (*atoms*) composed into typed directed acyclic graphs (*molecules*) under a strict internal type algebra and mandatory semantic validation prior to packaging.
  - *Boundary (Intercellular) Chemistry* governs packaged Wasm components (*cells*) interacting exclusively across WIT worlds, interfaces, and explicit stateful resources (*organelles* and membrane-encapsulated external *mitochondria*). Cross-component Canonical ABI lifting, lowering, allocation, and marshalling costs are modeled honestly rather than treated as free.
- **Per-Consumer Least Authority Across Static Composition:** Composing components into a deployable root must never collapse their permissions into a graph-union principal or rely on spoofable guest-supplied caller fields. Every consumer node receives an independently derived principal seed and has its direct host imports rewritten into unique, content-derived import aliases (`wasm-biotic:factory/host-<sha256>@0.1.0`) bound by the host linker to immutable `ActivePrincipal` contexts. Pure components (`supervisor-reducer`) receive zero host aliases and zero substrate authority.
- **Intersection-Bounded Egress & Non-Exportable Secrets:** External transport authority is the strict runtime intersection of signed per-principal graph constraints and smaller immutable operator capacity (enforcing exact HTTPS origins, DNS/CIDR filters, TLS 1.3 SPKI pins, and redirect denial). Private keys and bearer credentials remain inside native custody behind opaque handles; secrets are injected only after destination and TLS authorization and never enter Wasm linear memory, blobs, logs, or receipts.

---

## 4. Deterministic, Replayable Supervision Over Caged Intelligence

Probabilistic language models and untrusted external inputs are never granted direct execution authority or treated as self-authorizing truth.

- **Cage the Model, Harden the Harness:** LLMs act strictly as bounded planner/mutator operators proposing candidate structured genomes, patches, or tests inside a deterministic execution harness. Acceptance always requires hard semantic, property, policy, and differential gates.
- **Pure Functional Reduction & Transactional Outbox:** Supervision is split between a pure, zero-import state machine (`supervisor-reducer`: `durable state + one durable event -> next state + declarative commands`) and a component-owned durable driver (`factory-control`) that commits outbox intents via optimistic compare-and-swap (`transaction-store`) *before* effect dispatch and commits receipts *before* the next reduction.
- **Disposable Linear Memory & Honest Ambiguity:** Wasm linear memory is completely disposable across restarts (`start -> operation-id -> poll/cancel`). High-risk capability routes require non-replayable Ed25519 approval signatures over exact decision digests. For external network effects, one native `start` performs at most one dispatch attempt; a crash after possible byte escape without a committed response transitions to a durable, non-retryable indeterminate fact (`OutcomeUnknown`) rather than silently retrying in native code.

---

## 5. Cryptographic Lineage and Epistemic Hygiene ("Skeptical Truth")

Every state continuity record, artifact promotion, and public project claim must be backed by auditable, content-addressed evidence—and claims must stop strictly where machine-verified evidence stops.

- **Skeptical, Receipt-Gated Memory:** Long-horizon agent memory is maintained as a lean pointer index backed by topic bundles and raw transcripts rather than an unverified "store-everything" chat log. Memory consolidation happens only after verified external effect receipts, preventing context entropy and memory self-poisoning.
- **Hermetic Supply-Chain & Threshold Custody:** Releases bind exact project source closures and vendored dependency closures into deterministic archives, require bit-for-bit multi-host Wasm and native witnesses, enforce 100%-coverage deterministic SPDX SBOMs, separate kernel leaf verification from domain-separated 2-of-3 Ed25519 operator quorum governance (with monotonic generations and permanent revocation tombstones), and test the verifiers themselves against automated negative-control tamper matrices.
- **Machine-Enforced Claim Boundaries:** Architectural conformance (`"only run components"`), bounded cohort release closure (`component_complete_claim`), and broader real-world autonomy (`external_north_star_claim`) are kept explicitly separate in both prose and machine-checked JSON records. Interrupted runs, residual limitations, and out-of-band trust re-roots are preserved honestly rather than smoothed over; whenever prose and machine evidence diverge, the narrower machine-supported claim wins.
