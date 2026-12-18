# Foundations of Governed, Self-Evolving Component Systems: A Literature Review and Comparative Analysis of Wasm-Biotic

## Abstract & Unifying Thesis

Contemporary autonomous coding agents and AI-assisted software systems suffer from a deep structural contradiction: they attempt to achieve **high-autonomy software evolution** atop **ambient-authority operating environments, probabilistic LLM control loops, mutable in-place source trees, and unverified memory**. Across fifty years of computer science, each of these fragilities has been studied in isolation by distinct research communities—operating systems, object-capability security, compiler sandboxing, purely functional deployment, distributed transaction theory, software supply-chain assurance, neurosymbolic program synthesis, and adversarial machine learning.

**Wasm-Biotic** (and its supervisory harness, **AIAF**) represents an ambitious architectural synthesis of these eight traditions. Its central thesis—that software and agentic harnesses should evolve by **synthesizing, semantically validating, cryptographically sealing, and atomically activating immutable graphs of `#![no_std]` WebAssembly Component Model artifacts over a policy-neutral microkernel**—can only be properly evaluated when situated within the scholarly lineages it draws upon, recombines, and occasionally challenges.

This monograph reviews **57 foundational and contemporary works (1966–2026)** across eight intersecting research pillars, traces how their formal concepts map onto concrete mechanisms in the Wasm-Biotic R4 codebase, and identifies both Wasm-Biotic's novel contributions to the research literature and the theoretical/engineering tensions that remain unresolved.

---

## Intellectual Genealogy of Wasm-Biotic

```mermaid
flowchart LR
    subgraph Foundations["Classical Systems & Security Foundations (1966-2009)"]
        OCap["Capabilities & Confused Deputy (Dennis & Van Horn 1966; Hardy 1988; Miller 2006)"]
        Micro["Policy-Free Microkernels (Hydra 1975; Liedtke L4 1995; seL4 2009)"]
        SFI["Software Fault Isolation (Wahbe 1993; NaCl 2009)"]
        SMR["Transactions & Two Generals (Gray 1978; Schneider 1990; Helland 2007)"]
        Trust["Trusting Trust & PCC (Thompson 1984; Necula 1997)"]
    end

    subgraph Modern["Modern PL, Supply-Chain & Synthesis Pillars (2004-2024)"]
        NixDSU["Content-Addressed Code & DSU (Nix 2004; Ginseng 2006; Kitsune 2012; Unison)"]
        Wasm["WebAssembly & Component Model (Haas 2017; VeriWasm 2021; WaVe 2023; RichWasm 2024)"]
        Durable["Stateful Serverless & Outbox (Elm 2012; Burckhardt Durable Functions 2021; Golem)"]
        Supply["Supply Chain & Assurance Cases (GSN 2004; TUF 2010; Rushby 2015; in-toto 2019)"]
        Synth["Library Learning & Quality-Diversity (Sketch 2006; MAP-Elites 2015; DreamCoder 2021; Stitch/babble 2023)"]
    end

    subgraph Frontier["Agentic AI & Evolutionary Frontier (2023-2026)"]
        EvoLLM["LLM Evolutionary Discovery (FunSearch 2024; AlphaEvolve 2025)"]
        AgentSec["Agent Confinement & Memory Integrity (AgentPoison 2024; IsolateGPT 2025; CaMeL 2025)"]
    end

    OCap --> WasmBiotic["Wasm-Biotic / AIAF Architecture"]
    Micro --> WasmBiotic
    SFI --> Wasm --> WasmBiotic
    NixDSU --> WasmBiotic
    SMR --> Durable --> WasmBiotic
    Trust --> Supply --> WasmBiotic
    Synth --> EvoLLM --> WasmBiotic
    AgentSec --> WasmBiotic
```

---

## I. Microkernel Architecture, TCB Minimality, and Policy–Mechanism Separation

### 1.1 Foundational Literature
The conceptual bedrock of Wasm-Biotic's native boundary rule ([NATIVE_TCB.md](../contracts/component-complete/NATIVE_TCB.md)) originates in **HYDRA** (Wulf et al., *CACM* 1974; Levin et al., *SOSP* 1975), which formulated the canonical operating-system maxim: **separate mechanism from policy**. In HYDRA, kernel primitives enforce protection and resource allocation over typed object references while user-level subsystems define scheduling, paging, and application semantics. Concurrently, **Saltzer and Schroeder** (*Proc. IEEE* 1975) established the eight design principles of secure systems, three of which dominate Wasm-Biotic: *Economy of Mechanism* (keep the TCB small and inspectable), *Complete Mediation* (check every access against authority), and *Fail-Safe Defaults* (deny unless explicitly granted).

Early first-generation microkernels (such as Mach) suffered from severe IPC overhead and "policy creep" back into kernel space. **Jochen Liedtke** (*SOSP* 1995, *"On µ-Kernel Construction"*) rescued the paradigm by stating the **L4 Minimality Principle**: a concept is permitted inside the microkernel *if and only if* moving it outside the kernel would prevent the implementation of the system's required functionality. In the same SOSP 1995 proceedings, **Engler, Kaashoek, and O'Toole** introduced the **Exokernel**, arguing that kernels should securely multiplex raw hardware/storage resources without imposing high-level OS abstractions (such as POSIX filesystems or process hierarchies) on applications.

Two later milestones completed the classical OS lineage:
* **Rushby's Separation Kernel** (*SOSP* 1981) and **seL4** (Klein et al., *SOSP* 2009), which demonstrated that a sufficiently small, policy-free C microkernel (~8,700 LOC) could be machine-verified end-to-end in Isabelle/HOL for functional correctness, spatial isolation, and non-interference.
* **Barrelfish / The Multikernel** (Baumann et al., *SOSP* 2009), which replaced shared mutable kernel structures with explicit, typed message passing across isolated cores and explicit state replication.

### 1.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic translates Liedtke's minimality test and Engler's exokernel philosophy from hardware privilege rings (`Ring 0` vs. `Ring 3`) to the **native-host vs. WebAssembly Component boundary**:
* **Elimination of POSIX/WASI Abstractions:** Whereas standard cloud Wasm runtimes (such as **Fermyon Spin** and **wasmCloud**) embed high-level host capability providers (SQL drivers, Redis clients, HTTP retry routers, WASI filesystems), [wasm-biotic-kernel](../kernel/Cargo.toml) excludes `wasmtime-wasi` altogether. Its entire syscall surface ([substrate.wit](../wit/wasm-biotic/substrate.wit)) consists of eight exokernel-like primitives: `blob-store` (content-addressed immutable blocks), `transaction-store` (opaque namespaced compare-and-swap pointers), `clock` (wall time and durable wakes), `component-runner` (digest-selected instantiation and metering), `http-transport` (bounded byte framing), `key-service` (non-exportable signing/entropy), `activation` (atomic manifest pointer switching), and `audit-log` (opaque SHA-256 hash chaining).
* **Parametric Opacity & Substitutability:** Wasm-Biotic operationalizes Liedtke's test via two empirical conformance gates in [CONFORMANCE.md](../contracts/component-complete/CONFORMANCE.md): (1) **payload opacity** ([adversarial_isolation.rs](../kernel/tests/adversarial_isolation.rs#L190-L291)), proving that substituting arbitrary random or malformed domain payloads triggers identical native execution paths; and (2) **substrate substitutability**, executing the unchanged 22-component binary closure on a separately implemented in-memory substrate ([independent-substrate](../tools/independent-substrate/src/substrate.rs)).
* **Critical Gap Relative to seL4:** While `wasm-biotic-kernel` is small (13,485 reachable LOC of `#![deny(unsafe_code)]` Rust), its *effective* TCB includes `wasmtime 43.0.1`, Cranelift's JIT compiler, `rustls`, `ring`, and the host OS kernel. Unlike seL4, Wasm-Biotic enforces policy neutrality and memory safety at the Rust/WIT layer, not machine-checked functional verification of its underlying JIT compiler.

---

## II. Object-Capability (OCap) Security and Static-Composition Confinement

### 2.1 Foundational Literature
**Dennis and Van Horn** (*CACM* 1966) introduced **capabilities** as protected, unforgeable tokens that simultaneously designate an object and authorize specific operations upon it, standing in sharp contrast to ambient Access Control Lists (ACLs) keyed by subject identity. **Norm Hardy** (*ACM SIGOPS OSR* 1988) crystallized why ambient authority fails in compositional systems via **The Confused Deputy**: when a compiler (the deputy) is invoked by a user with a billing-log path as output, ambient UNIX authority causes the compiler to overwrite the billing file because the OS cannot distinguish *which authority* authorized *which file access*.

Capability operating systems (**KeyKOS**, **EROS** by Shapiro, Smith, & Farber, *SOSP* 1999) and capability programming languages—most notably **Mark S. Miller's** dissertation on **E** (*"Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control"*, Johns Hopkins 2006; see also Miller, Yee, & Shapiro 2003, *"Capability Myths Demolished"*)—formalized the **Principle of Least Authority (POLA)** and object-capability patterns:
* **No Ambient Authority:** Computation begins with zero external effects; connectivity comes solely from initial endowments or passed references.
* **Designation = Authority:** Eliminates Confused Deputies because passing a capability explicitly selects the authority used.
* **Membranes & Caretakers:** Interposing revocable or attenuating wrappers around capabilities across trust boundaries.

Subsequent PL and architecture research extended capabilities along two axes: **hardware memory capabilities** (**CHERI**, Woodruff et al., *ISCA* 2014; Watson et al., *IEEE S&P* 2015) and **static/declarative capability control** (Dimoulas, Moore, Askarov, & Chong, *POPL* 2014, formalizing architectural invariants over who may invoke or attenuate capabilities without inspecting every module's internal code).

### 2.2 Synthesis & Evaluation in Wasm-Biotic
The WebAssembly Component Model adopts capability-based design at its outer boundary—a component can call only the WIT interfaces wired to its imports. However, Wasm-Biotic encountered and solved a subtle **composition-time Confused Deputy / authority-coalescing problem** that has received little formal attention in existing Component Model literature:

> [!IMPORTANT]
> **The Static-Composition Import-Coalescing Hazard:** When $N$ distinct components (e.g., `planner-worker`, `exchange-service`, `factory-control`) each import a standard host interface such as `wasm-biotic:factory/blob-store@0.1.0`, static component composition (`wasm-tools compose` / `wac`) wires inter-component edges and *coalesces identical unresolved host imports* into a single root import on `factory-root`. At runtime, the host sees one monolithic `factory-root` calling `blob-store`—collapsing $N$ least-authority principals into a **graph-union principal** (the exact limitation documented in Wasm-Biotic's historical R1 release). Attempting to recover caller identity by passing a guest-authored `caller: principal` struct field reintroduces ACL spoofing inside the composed graph.

Wasm-Biotic's R2–R4 architecture ([root_runtime.rs](../kernel/src/root_runtime.rs#L42-L145)) solves this via **Cryptographic Binary Import Aliasing**:
1. Offline derivation computes a unique principal seed $s_i = H(\text{node\_id}_i \parallel \text{raw\_wasm\_digest}_i)$ for each of the 22 nodes, and rewrites every direct host import $k$ inside node $i$'s Wasm binary to a unique, content-derived interface name `wasm-biotic:factory/host-<hex>@0.1.0`.
2. Because all 34 host imports across the 22 nodes now bear distinct interface names, static composition preserves all 34 imports separately at the `factory-root` boundary (while `supervisor-reducer`, having 0 host imports, receives an empty capability set).
3. At admission, the kernel independently re-derives every seed and alias from the raw Wasm bytes, verifies the signed certificate, and binds each of the 34 `wasmtime::component::Linker` slots to an immutable Rust closure (`invoke_as_principal`) parameterized by the graph-qualified runtime principal:
   $$P_{i,G} = \text{SHA256}\bigl(\text{Digest}(G) \parallel s_i\bigr)$$

Compared to **WASI-Virt** or **Miller's dynamic membranes**, Wasm-Biotic trades dynamic runtime capability delegation for **zero-adapter static verifiability**: Dimoulas-style capability confinement becomes decidable directly from the signed graph manifest and static Wasm import section before a single instruction executes. Furthermore, Wasm-Biotic's `key-service` and late-bound `http-transport` `credential_handle` ([CD-0002](../contracts/component-complete/decisions/CD-0002-bounded-http-transport-v1.md#L174-L207)) implement classic KeyKOS/HSM **non-exportable capability handles**: components designate *which* key or bearer token to apply, while raw secret bytes never cross into Wasm linear memory.

---

## III. Software Fault Isolation (SFI), WebAssembly Verification, and the Component Model

### 3.1 Foundational & Contemporary Literature
**Wahbe, Lucco, Anderson, and Graham** (*SOSP* 1993) inaugurated **Software-Based Fault Isolation (SFI)**, demonstrating that sandboxing untrusted modules inside a shared address space via compiler-inserted bitmask bounds checks could bypass expensive hardware page-table/IPC context switches. **Native Client (NaCl)** (Yee et al., *IEEE S&P* 2009) hardened SFI with an independent machine-code validator, separating compilation from verification.

**Haas et al.** (*PLDI* 2017, *"Bringing the Web up to Speed with WebAssembly"*) standardized portable, structured-control-flow, type-checked SFI bytecode, quickly formalized by **Watt** (*CPP* 2018, `WasmCert` in Isabelle/HOL) and **Rossberg, Watt, et al.** Subsequent systems security research probed the gap between WebAssembly's clean paper semantics and real-world native execution:
* **Intra-Sandbox Memory Corruption:** **Lehmann, Kinder, and Pradel** (*USENIX Security* 2020, *"Everything Old is New Again: Binary Security of WebAssembly"*) proved that linear memory lacks ASLR, stack canaries, and guard pages inside a single Wasm module, allowing C/C++ buffer overflows to overwrite adjacent heap/constant data within the module.
* **Fine-Grained Library Sandboxing:** **RLBox** (Narayan et al., *USENIX Security* 2020) showed that sandboxing third-party libraries in Wasm requires strict **tainted-type validation** at the host/sandbox ABI boundary so compromised guests cannot attack the host via malformed return values.
* **Compiler & Runtime TCB Bugs:** Because Wasmtime/Cranelift and Lucet contain hundreds of thousands of lines of complex optimizing compiler and runtime Rust/C++ code, **VeriWasm** (Johnson et al., *NDSS* 2021) built an offline x86-64 binary SFI verifier that caught real Cranelift sandboxing bugs; **rWasm / vWasm** (Bosamiya, Lim, & Parno, *USENIX Security* 2022) used formal verification (F*) and safe-Rust code generation to eliminate the JIT compiler from the TCB; and **WaVe** (Johnson et al., *IEEE S&P* 2023) formally verified the host runtime/WASI syscall layer itself to prevent path-traversal and fd-leak escapes.
* **Shared-Nothing vs. Shared-Memory Interoperability:** In cloud serverless computing, **Faasm** (Shillaker & Pietzuch, *USENIX ATC* 2020) argued *against* strict shared-nothing copying, introducing shared memory regions across Wasm *Faaslets* to avoid serialization overhead. Conversely, the **Bytecode Alliance WebAssembly Component Model** (Wagner et al., 2022–2026) adopted strict **shared-nothing multi-memory isolation** with WIT contracts and Canonical ABI copy/lift/lower semantics. Addressing the resulting marshalling cost, **RichWasm** (Fitzgibbons et al., *PLDI* 2024) and **Iris-MSWasm** (Legoupil et al., *OOPSLA* 2024) explore substructural/capability type systems for safe fine-grained memory sharing in Wasm, while **Raad, Kokologiannakis, Vafeiadis, and Watt** (*OOPSLA* 2026) formalize Wasm 3.0's concurrency model.

### 3.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic's design directly reflects—and in several places anticipates—the lessons of this 2020–2026 Wasm security corpus:
1. **Defeating Lehmann et al. Intra-Module Exploitation:** Rather than compiling C/C++ or linking multiple roles into one linear memory, all 22 Wasm-Biotic components are `#![no_std]` safe Rust (`#![deny(unsafe_op_in_unsafe_fn)]`, with `unsafe` isolated to the 40-line `cabi_realloc` and `memcmp` shims in [factory-control/src/lib.rs](../components/factory-control/src/lib.rs#L24-L78)), and Component Model multi-memory isolation gives each of the 22 nodes a separate linear memory and function table.
2. **RLBox-Style Tainted Boundary Hygiene:** Across both the component-to-component WIT boundary and the component-to-kernel boundary, every JSON/binary document is validated with `#[serde(deny_unknown_fields)]`, RFC 8785 canonical byte comparison, strict SHA-256 digest verification against `blob-store`, and hard byte/fuel/memory/epoch-wall-time ceilings ([root_runtime.rs](../kernel/src/root_runtime.rs#L2868-L2931)).
3. **"Honest Boundary Cost" vs. Faasm/RichWasm:** Rather than compromising shared-nothing isolation with Faasm-style shared memory or waiting for `RichWasm` research extensions, Wasm-Biotic embraces shared-nothing Canonical ABI copying and elevates **boundary tax** (marshalling, `cabi_realloc` allocations, lift/lower latency) into an explicit first-class penalty term in its evolutionary fitness model ([Wasm-Biotic Paradigm.md](./Wasm-Biotic%20Paradigm.md#L210-L221), [Design-Memo-Wasm-Biotic-EvolutionEngine.md](./Design-Memo-Wasm-Biotic-EvolutionEngine.md#L305-L360)), alongside `MVP-3` fusion/repartitioning operators that co-locate chattily coupled pure DAGs inside a single cell (*Local Chemistry*) while reserving WIT boundaries (*Boundary Chemistry*) for trust and resource membranes.
4. **Unclosed TCB Frontier (`VeriWasm` / `WaVe`):** Wasm-Biotic's `WaVe`-equivalent host mechanism layer (`wasm-biotic-kernel`) is small, `#![deny(unsafe_code)]`, and cross-checked against `independent-substrate`, but **Cranelift (`wasmtime 43.0.1`) remains unverified** in both substrates. Applying `VeriWasm`-style post-compilation SFI verification or `vWasm` AOT translation to the 22 admitted components represents a natural high-assurance extension.

---

## IV. Content-Addressed Software, Purely Functional Deployment, and Dynamic Software Updating (DSU)

### 4.1 Foundational Literature
Conventional software ecosystems suffer from mutable state, unpinned dynamic linking, and in-place upgrades. Three distinct research threads attacked these problems:
* **Purely Functional Software Deployment:** **Eelco Dolstra, Merijn de Jonge, and Eelco Visser** (*LISA* 2004; Dolstra PhD Thesis 2006, **Nix**) and **Ludovic Courtès** (2013, **GNU Guix**) modeled software builds as pure functions over cryptographic input hashes stored in immutable paths (`/nix/store/<hash>-name`), guaranteeing atomic upgrades, side-by-side coexistence of versions, and trivial rollbacks via pointer flips.
* **Content-Addressed Programming Languages:** **Paul Chiusano and Rúnar Bjarnason** (**Unison**, 2015–present) carried Nix's insight down to the AST level: every function and type is canonically identified by the cryptographic hash of its normalized syntax tree, decoupling human-readable names/interfaces from immutable implementation hashes and eliminating dependency conflicts and serialization version drift.
* **Dynamic Software Updating (DSU) & Actor Hot-Swapping:** **Joe Armstrong** (PhD Thesis 2003, **Erlang/OTP**) pioneered fault-tolerant supervisor hierarchies and two-version hot module replacement (`code_change(OldVsn, State, Extra)`). In PL theory, **Hicks and Nettles** (*ACM TOPLAS* 2005), **Neamtiu, Hicks, Stoyle, and Oriol** (*PLDI* 2006, **Ginseng**), and **Hayden, Smith, Denchev, Hicks, and Foster** (*OOPSLA* 2012, **Kitsune**) formalized **quiescent update points** and **state-transformer functions** that safely migrate live program state from version $V$ to $V'$ without corrupting in-flight transactions or violating type safety.

### 4.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic unifies **Nix/Unison content addressing** with **Kitsune/Erlang state-transformer DSU**:
* **Species vs. Isotope Split Identity:** Wasm-Biotic's *Species* (`package@version/world`) vs. *Isotope* (`species + content_hash`) distinction ([System-View-WASM-Biotic-Paradigm.md](./System-View-WASM-Biotic-Paradigm.md#L139-L151)) is a Component-Model generalization of Dolstra's *intensional store model* and Unison's *name-vs-hash separation*. A component graph never binds to a mutable tag (`v1-latest`); every edge and service request carries the exact SHA-256 digest of the target Wasm binary, echoed and kernel-checked at instantiation ([services.wit](../wit/wasm-biotic/services.wit#L61-L78)).
* **Quiescent Blob-State DSU with Componentized Transformers:** Ginseng and Kitsune struggled with migrating raw C pointers, stack frames, and heap graphs. Wasm-Biotic sidesteps pointer-migration complexity entirely by enforcing **quiescent, stackless reducer steps** where all durable state resides in schema-labeled immutable blobs (`foundation.document`). During activation ([control-plane.wit](../wit/wasm-biotic/control-plane.wit#L64-L79)), state transformation is executed by an admitted pure Wasm component ([state-migration](../components/state-migration/src/lib.rs)) that receives `(previous_state, target_graph_digest, target_manifest)` and emits `migrated_state`, leaving the host kernel completely ignorant of application schemas.
* **Single-Owner Atomic Handle Transfer:** Going beyond Nix symlink flips and Erlang's two-version module table, Wasm-Biotic solves an authority-lifecycle hazard in self-upgrading systems: when incumbent graph $G_1$ activates successor graph $G_2$, who holds the authority to observe post-activation health and trigger rollback? Wasm-Biotic's `activation.commit` atomically swaps `(active_graph, active_state)` *and* re-keys the single activation handle from $P_{\text{seed}, G_1}$ to $P_{\text{seed}, G_2}$ in one fsynced transaction—ensuring $G_1$ immediately loses authority (preventing split-brain stale rollbacks) while $G_2$ inherits rollback authority back to last-known-good $G_1$ ([IMPLEMENTATION-STATUS.md](../contracts/component-complete/IMPLEMENTATION-STATUS.md#L178-L199)).

---

## V. State-Machine Replication, Durable Execution, and Distributed Effect Ambiguity

### 5.1 Foundational & Contemporary Literature
Reliable execution across process crashes and network failures rests on forty-five years of distributed systems and programming-language research:
* **The Two Generals' Problem & Crash Ambiguity:** **Jim Gray** (*Notes on Data Base Operating Systems*, 1978) and **Gray & Reuter** (*Transaction Processing*, 1993) established that across an uncoordinated external communication channel, a crash between sending a message and logging its acknowledgment yields an irreducible **indeterminate window** where no local recovery protocol can know whether the remote effect occurred without cooperative idempotency.
* **Deterministic State-Machine Approach:** **Lamport** (*CACM* 1978) and **Fred B. Schneider** (*ACM Computing Surveys* 1990) formalized modeling fault-tolerant services as deterministic state machines consuming totally ordered inputs. In functional UI/application architecture, **Evan Czaplicki** (2012, **The Elm Architecture**) popularized separating pure state transitions `update : (Msg, Model) -> (Model, Cmd Msg)` from an external effect runtime.
* **Idempotency & Transactional Outboxes:** **Pat Helland** (*CIDR* 2007, *"Life Beyond Distributed Transactions: An Apostate's Opinion"*; *ACM Queue* 2012, *"Idempotence Is Not a Medical Condition"*) demonstrated that scalable systems across trust boundaries must replace distributed 2PC locks with **durable outbox intents**, explicit **idempotency keys**, and state machines that model uncertainty explicitly.
* **Formal Durable Execution Semantics:** **Burckhardt, Gillum, Justo, Kallas, McMahon, and Meiklejohn** (*PACMPL / OOPSLA* 2021, *"Durable Functions: Semantics for Stateful Serverless"*) provided the first rigorous operational semantics for modern durable-execution engines (**Azure Durable Functions**, **Temporal**, **Restate**), proving that deterministic workflow replay over persisted side-effect histories achieves *exactly-once* virtual execution *provided* workflows are deterministic and external activities are idempotent. Within the Wasm ecosystem, **Golem Cloud** (2023–2026) pursues an alternative path—**transparent orthogonal persistence**—continuously snapshotting Wasm linear memory, instruction pointers, and WASI oplogs so ordinary imperative code survives crashes mid-call.

### 5.2 Synthesis & Evaluation in Wasm-Biotic
Comparing Wasm-Biotic against **Burckhardt et al. (Replay Logs)** and **Golem (Orthogonal Wasm Heap Persistence)** illuminates one of the project's sharpest architectural choices:

| Property | Orthogonal Wasm Persistence (*Golem*) | Replay-Log Workflows (*Temporal / Durable Functions*) | Pure Reducer + Outbox (*Wasm-Biotic*) |
| :--- | :--- | :--- | :--- |
| **Wasm Linear Memory Lifecycle** | Persisted / reconstructed across crashes | Re-executed from entry via cached activity log | **Completely disposable** after every WIT call |
| **Live Upgrade Compatibility** | Brittle: binary code changes break saved stack/heap layouts | Fragile: requires explicit workflow versioning guards (`getVersion`) | **Clean:** [state-migration](../components/state-migration/src/lib.rs) transforms explicit JSON/blob state at quiescence |
| **Side-Effect Isolation Proof** | Runtime traps unlogged host syscalls | Developer discipline / sandbox checks | **Compile-time WIT proof:** [supervisor-reducer](../wit/wasm-biotic/worlds.wit#L3-L6) has **zero** imports |
| **Crash During External HTTP Dispatch** | Retries or replays oplog | Activity retry policy by default | **Zero native retries; durable `OutcomeUnknown`** ([exchange-service](../components/exchange-service/src/lib.rs#L50-L59)) |

By splitting supervision into a **zero-import pure reducer** (`supervisor-reducer`: `ReductionRequest -> Reduction`) and a **component-owned transactional outbox driver** (`factory-control`), Wasm-Biotic structurally guarantees Burckhardt et al.'s determinism condition without replay-history nondeterminism bugs or Golem's binary heap lock-in.

Equally significant is Wasm-Biotic's fidelity to Gray's Two Generals' impossibility result in R3/R4 `http-transport`. Most agent frameworks and HTTP SDKs silently retry socket timeouts or crash recoveries—a catastrophic flaw when an agent invokes non-idempotent external APIs or financial/deployment endpoints. Wasm-Biotic's kernel persists a pre-dispatch intent, performs **at most one TCP/TLS send per `start`**, and if fault injection ([durability_fault_matrix.rs](../kernel/tests/durability_fault_matrix.rs)) kills the host after bytes may have escaped the socket but before response commit, durably transitions the operation to a non-retryable indeterminate fact (`OutcomeUnknown`), forcing recovery policy into explicit component governance.

---

## VI. Software Supply-Chain Integrity, Reproducible Builds, and Formal Assurance Cases

### 6.1 Foundational & Contemporary Literature
How can an external verifier trust that a binary release actually corresponds to audited source code and passed its claimed safety gates?
* **Compiler Trust & Reproducibility:** **Ken Thompson** (*CACM* 1984, *"Reflections on Trusting Trust"*) showed that a trojaned self-hosting compiler can inject backdoors into clean source builds invisibly. **David A. Wheeler** (*ACSAC* 2005; PhD 2009) proposed **Diverse Double-Compiling (DDC)** to detect compiler backdoors, while **Chris Lamb and Stefano Zacchiroli** (*IEEE Software* 2022, *"Reproducible Builds: Increasing the Integrity of Software Supply Chains"*) systematized bit-for-bit deterministic builds across Debian, Tor, and Guix—eliminating timestamps, build-path leaks, locale ordering, and archive metadata nondeterminism.
* **Compromise-Resilient Update & Supply-Chain Attestation:** **Samuel, Mathewson, Cappos, and Dingledine** (*ACM CCS* 2010, **TUF — The Update Framework**) designed threshold-signed, role-separated metadata with monotonic versions and explicit key revocation to survive key compromise. **Torres-Arias, Afzali, Kuppusamy, Curtmola, and Cappos** (*USENIX Security* 2019, **in-toto**) generalized TUF to multi-step supply-chain layouts, binding source checkouts, builds, and tests via signed link metadata—concepts now codified industrially in **SLSA (Supply-chain Levels for Software Artifacts)** and **Sigstore** (Newman et al., *ACM Queue / CCS* 2022). Earlier, **George Necula** (*POPL* 1997, **Proof-Carrying Code — PCC**) established the principle that untrusted binaries should carry machine-checkable safety evidence verified by a minimal consumer TCB.
* **Formal Assurance Cases & Epistemology:** In high-consequence engineering, **Tim Kelly and Rob Weaver** (2004, **Goal Structuring Notation — GSN**) and **John Rushby** (*SRI Technical Report / SafeComp* 2015, *"The Interpretation and Evaluation of Assurance Cases"*) formalized how top-level system claims must be decomposed through explicit argument strategies into scoped sub-claims, context assumptions, and auditable evidence—crucially warning against **confirmation bias, circular evidence, and unstated scope inflation**.

### 6.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic's R4 release architecture ([R4_RELEASE.md](../contracts/component-complete/R4_RELEASE.md)) is an unusually complete integration of **PCC**, **TUF**, **Reproducible Builds**, and **Rushby-style Assurance Cases**:
1. **PCC at Kernel Admission:** `wasm-biotic-kernel` enforces a cryptographic cousin of Proof-Carrying Code ([certification.rs](../kernel/src/certification.rs)): offline strict validators verify semantic role completeness, pure-component zero-import laws, and WIT world conformance, emitting a signed `ReleaseCertificationStatement` binding raw/scoped/derived Wasm digests and the compiled `native-tcb.json` digest. The kernel verifies the complete byte closure and Ed25519 signature *without parsing the semantic report*, keeping complex validation logic out of the runtime TCB.
2. **TUF-Style Threshold Governance Above a Minimal Leaf:** [r4-certifier-governance.py](../tools/r4-certifier-governance.py) implements a 2-of-3 Ed25519 quorum with four cryptographic domain separators (`release`, `publication`, `transition-old`, `transition-successor`), monotonic generation counters, dual-quorum key rotations with new-key proof-of-possession, and permanent revocation tombstones—while preserving a single-key Ed25519 leaf verifier inside the kernel TCB.
3. **Bit-for-Bit Multi-Host Reproducibility & Attested Path Projection:** R4 seals 325 project files + 25,441 vendored crates into deterministic USTAR archives (29,896 entries, identical across Python 3.9 and 3.14) and achieves bit-identical Mach-O arm64 kernel binaries across unequal build paths. Where LLVM LTO function ordering in retained R3 Wasm binaries proved sensitive to the historical the historical canonical build root path, R4 avoided opaque binary shims by compiling an audited, sandboxed read-only `DYLD` path-projection launcher ([r4-path-alias.c](../tools/r4-path-alias.c)) whose C source, compiler hash, and `sandbox-exec` deny-fallback profile are attested directly in the witness report.
4. **Mutation-Tested Verifiers & Rushby Epistemic Discipline:** Rushby (2015) emphasizes *defeaters* and *counter-evidence* in assurance cases. Wasm-Biotic operationalizes defeater testing via automated **negative-control mutation matrices** ([r4-prepublication-negatives.py](../tools/r4-prepublication-negatives.py), [r4-publication-negatives.py](../tools/r4-publication-negatives.py), [release-negative-matrix.py](../tools/release-negative-matrix.py)) that systematically tamper with every archive member, digest, signature, principal alias, and policy generation to prove the verifier fails closed—while embedding machine-checked `"external_north_star_claim": false` guards to prevent human readers from mistaking single-operator 2-of-3 mechanics for multi-organization custody. Only **Thompson/Wheeler compiler diversity** (DDC across independent Rust/Wasm compilers) remains outside R4's supply-chain envelope.

---

## VII. Neurosymbolic Program Synthesis, Library Learning, and Quality-Diversity Evolution

### 7.1 Foundational & Contemporary Literature
Wasm-Biotic's paradigm documents ([Wasm-Biotic Paradigm.md](./Wasm-Biotic%20Paradigm.md), [System-View-WASM-Biotic-Paradigm.md](./System-View-WASM-Biotic-Paradigm.md), [Design-Memo-Wasm-Biotic-EvolutionEngine.md](./Design-Memo-Wasm-Biotic-EvolutionEngine.md)) draw heavily on modern program synthesis and evolutionary computation:
* **Inductive & Type-Directed Synthesis:** **Armando Solar-Lezama et al.** (*ASPLOS* 2006, **Sketch**) introduced Counterexample-Guided Inductive Synthesis (**CEGIS**), pairing a candidate generator with a verification oracle. **Alur et al.** (*FMCAD* 2013, **SyGuS**) standardized syntax-guided synthesis over bounded grammars, while **Osera and Zdancewic** (*PLDI* 2015, **Myth**) and **Polikarpova, Kuraj, and Solar-Lezama** (*PLDI* 2016, **Synquid**) demonstrated how algebraic and refinement types prune exponential enumerative search spaces early (surveyed comprehensively by **Gulwani, Polozov, & Singh**, *FnTPL* 2017).
* **Hierarchical Library Learning:** Enumerative search hits a combinatoric wall unless discovered solutions compress into higher-level primitives. **Kevin Ellis et al.** (*PLDI* 2021, **DreamCoder**) introduced wake-sleep Bayesian library learning: solving tasks via enumerative/neural beam search during the *wake* phase and abstracting common sub-trees into reusable library primitives during the *sleep* phase. **Matthew Bowers et al.** (*POPL* 2023, **Stitch**) achieved 3–4 orders-of-magnitude faster library learning via corpus-guided top-down synthesis, and **David Cao et al.** (*POPL* 2023, **babble**) introduced *Library Learning Modulo Theory* using e-graphs and anti-unification to abstract common motifs across syntactically distinct but semantically equivalent programs.
* **Quality-Diversity & LLM-Driven Evolutionary Search:** In evolutionary computation, **Jean-Baptiste Mouret and Jeff Clune** (2015, **MAP-Elites**) showed that maintaining niche-indexed archives across behavioral/structural descriptors outperforms single-objective optimization by preserving stepping-stone diversity. Recently, **Romera-Paredes et al.** (*Nature* 2024, **FunSearch**) and **Novikov et al.** (Google DeepMind 2025, **AlphaEvolve**) paired frozen/ensemble LLMs as code-mutation operators with island-based evolutionary archives and strict automated programmatic evaluators to discover novel mathematical constructions and production data-center/hardware algorithms.

### 7.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic's *Dual-Chemistry* and *Evolution Engine* architecture maps onto this synthesis literature with remarkable precision—and adds a systems dimension largely absent from PL synthesis papers:

| Synthesis / Evolution Concept | Academic Formulation | Wasm-Biotic / Evolution Engine Realization |
| :--- | :--- | :--- |
| **Bounded Grammar & Type Pruning** | SyGuS (Alur 2013); Myth/Synquid type-directed search | *Local Chemistry*: finite approved library of pure *atoms* composed into typed DAG IR (*molecules*) via unification + beam search |
| **Wake–Sleep Library Compression** | DreamCoder (Ellis 2021); Stitch (Bowers 2023); babble (Cao 2023) | Promotion of accepted *molecules* into reusable composite library entries, *macromolecules*, and *assemblies* across discrete *ecosystem epochs* |
| **Quality-Diversity Archiving** | MAP-Elites (Mouret & Clune 2015) | Multi-class lineage archive (`elite`, `novelty`, `production`, `composite-candidate`, `retired`) with Pareto + niche selection |
| **Neurosymbolic LLM Caging** | FunSearch (2024); AlphaEvolve (2025); Autoresearch | LLM restricted to proposing structured *genome* mutations, tests, or ranking policies; deterministic semantic/differential harness owns acceptance |
| **Systems & Boundary Awareness** *(Novel Extension)* | Typically absent (synthesis targets pure ASTs or single Python kernels) | **Boundary Chemistry:** integrates Wasm Canonical ABI marshalling cost, memory/allocation footprint, and **WIT capability-envelope diffs** directly into evolutionary gates |

> [!NOTE]
> **Empirical Realization Across `R6`–`R15` & Remaining Frontier:** Following the R4 baseline, Horizon A (`R6`–`R10`, [`../artifacts/component-complete/north-star-r6-r10/`](../artifacts/component-complete/north-star-r6-r10/README.md)) and Horizon C (`R11`–`R15`, [`../artifacts/component-complete/horizon-c-r11-r15/`](../artifacts/component-complete/horizon-c-r11-r15/README.md)) internalized `#![no_std]` Typed-DAG and Canonical ABI linear-memory Component Model codegen (`GenomeIrV2` inside `compiler-tool.wasm`, `0` `rustc` calls), total state-machine specialization (`StateMachineIrV1` emitting standalone `supervisor-reducer.wasm` and `state-migration.wasm`), `#![no_std]` 25-node / 39-alias multi-component composition (`0` host `wasm-tools compose` calls), multi-turn live OpenRouter TLS 1.3 CEGIS with capability-walled holdout redaction, and 4-epoch V2 macromolecule compression ($G_0 \to G_1 \to G_2 \to (G_{\text{fault}} \to G_2) \to G_3$). Scaling beyond bounded total IRs (`GenomeIrV2` / `StateMachineIrV1`) to arbitrary multi-thousand-LOC general-purpose software synthesis remains an open research frontier.

---

## VIII. Agentic AI Security, Prompt-Injection Confinement, Skeptical Memory, and Governed Self-Improvement

### 8.1 Contemporary Literature
As LLMs transitioned from passive text generators to tool-invoking agents, security research exposed three existential vulnerabilities:
1. **Indirect Prompt Injection & Control/Data Conflation:** **Kai Greshake et al.** (*AISec* 2023, *"Not What You've Signed Up For"*) demonstrated that untrusted external data ingested by an LLM (code comments, issues, web responses) hijacks the agent's control flow, turning the agent into a Confused Deputy that exfiltrates secrets or executes arbitrary shell commands. **Simon Willison** (2023) proposed the **Dual-LLM Pattern** (separating privileged planners from quarantined readers). Two landmark 2025 systems formalized architectural defenses:
   * **IsolateGPT** (Wu, Roesner, Kohno, Zhang, & Iqbal, *NDSS* 2025), isolating multi-app LLM agent execution hubs and mediating cross-domain data/permission flows.
   * **CaMeL — Capabilities for Machine Learning** (Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, & Tramèr, Google DeepMind / ETH Zurich 2025, *"Defeating Prompt Injections by Design"*), extracting explicit control-flow programs from trusted prompts while attaching fine-grained **capabilities and data-provenance policies** to every value so untrusted data can never redirect tool selection or violate egress rules, even under worst-case model compromise.
2. **Long-Horizon Memory Poisoning & Context Drift:** Systems like **MemGPT** (Packer et al., 2023) gave agents self-managed hierarchical memory (`core` vs. `archival` storage). Shortly thereafter, **AgentPoison** (Chen, Xiang, Xiao, Song, & Li, *NeurIPS* 2024) proved that unverified writes into an agent's long-term RAG/memory store allow tiny backdoor triggers or hallucinated intermediate conclusions to permanently hijack future autonomous sessions.
3. **Recursive Self-Improvement:** **Jürgen Schmidhuber** (*AGI / Machine Learning* 2007, **Gödel Machines**) proposed a theoretical self-referential agent that rewrites any part of its own code *only after* proving in a formal axiomatic system that the rewrite increases expected utility. Because formal utility proofs over real-world environments are intractable, modern LLM self-editing agents frequently devolve into unverified, irreversible source-tree self-modification.

### 8.2 Synthesis & Evaluation in Wasm-Biotic
Wasm-Biotic and AIAF ([AIAF-NorthStar-Inspiration.md](./AIAF-NorthStar-Inspiration.md), [AIAF-Self-Hosting-Thesis.md](./AIAF-Self-Hosting-Thesis.md)) provide a concrete systems substrate for all three problems:
* **Binary-Level CaMeL & IsolateGPT Enforcement:** Whereas CaMeL enforces capability policies in a Python interpreter wrapper around LLM tool calls, Wasm-Biotic compiles the control plane (`supervisor-reducer`), capability mediation (`capability-router`), and each specialist worker (`planner`, `builder`, `validator`, `reviewer`, `packager`, `continuity`) into isolated `#![no_std]` Wasm components with **no shell, no filesystem, and per-consumer host aliases**. High-consequence operations in [capability-router/src/lib.rs](../components/capability-router/src/lib.rs#L101-L149) require an explicit four-tier authority check (`Observe < LocalMutate < AutomationControl < PromotionControl`) plus a non-replayable **Ed25519 cryptographic signature** (`approval-proof`) over the exact length-delimited decision digest—meaning a prompt-injected worker component mathematically cannot escalate its authority or leak host credentials (`http-transport` injects secrets post-TLS outside Wasm memory).
* **Defeating `AgentPoison` via Skeptical Receipt-Gated Memory:** Directly countering MemGPT-style unverified self-writes, AIAF enforces **Skeptical Memory**: the always-loaded index holds lightweight pointers rather than asserted truths, memory consolidation requires **verified external effect receipts** (`foundation.effect-receipt` bound to SHA-256 blob outputs and hash-chained `audit-log` sequences), and contradictions are recorded explicitly rather than overwritten.
* **Pragmatic Gödel Machines ("Wasm-Biotic Creating Wasm-Biotic"):** Wasm-Biotic replaces Schmidhuber's intractable universal utility theorem-prover with an **empirical, bounded, reversible assurance pipeline** modeled on compiler self-hosting and Necula's Proof-Carrying Code: a candidate successor factory graph $G'$ must pass offline strict structural/WIT validation, execute non-mutating shadow comparison (`factory-evolution.shadow`) against the incumbent $G$, obtain signed operator/certifier quorum approval, migrate state cleanly via an admitted pure component, and survive post-activation health observation under a single-owner rollback handle to last-known-good $G$.

---

## IX. Cross-Domain Synthesis: Novel Contributions & Open Research Problems

### 9.1 Three Publishable Contributions to the Literature
When evaluated across the eight communities reviewed above, Wasm-Biotic does not merely assemble known best practices; it introduces three technical mechanisms that advance current academic and engineering state-of-the-art:

1. **Non-Coalescing Per-Consumer POLA Across Static Wasm Composition (Contributions to PL / Systems Security):**
   Demonstrates how deterministic binary import-alias rewriting (`host-<sha256>`) paired with closure-bound host linking (`invoke_as_principal`) preserves fine-grained object-capability isolation and unforgeable caller provenance across statically composed WebAssembly Component Model graphs without Wasm adapter overhead or guest-spoofable caller metadata.
2. **Quiescent Stackless Wasm DSU with Single-Owner Handle Handoff and `OutcomeUnknown` Egress (Contributions to Distributed Systems & DSU):**
   Combines a zero-import functional reducer, component-owned transactional outbox, disposable linear memory, pure componentized state migration, atomic cross-graph handle ownership transfer, and Gray-compliant non-retrying `OutcomeUnknown` external HTTP durability into a unified crash-safe upgrade calculus.
3. **Acyclic, Mutation-Tested Supply-Chain Assurance Cases with Machine-Checked Epistemic Bounds (Contributions to Supply-Chain & Safety Engineering):**
   Joins TUF-style domain-separated threshold governance, multi-host Mach-O/ELF/Wasm reproducibility (including sandboxed `DYLD` path-projection witnesses), non-circular TCB self-hashing, and automated negative-control tamper matrices with machine-enforced non-claim boundaries.

### 9.2 Four Open Theoretical & Engineering Research Problems
1. **Verified Compilation Below the Host Seam:** Eliminating the shared Cranelift/Wasmtime JIT TCB between `wasm-biotic-kernel` and `independent-substrate` via `VeriWasm`-style binary SFI verification, `vWasm` formally verified lowering, or multi-engine diversity (e.g., WAMR / Wazero / formal Wasm interpreters for critical control components like `supervisor-reducer` and `capability-router`).
2. **Dynamic Capability Attenuation vs. Static Manifest Sealing:** Extending the static 34-alias authority model to support bounded dynamic sub-task attenuation (e.g., a coordinator component minting a narrowed, single-use blob/workspace capability for an ephemeral worker) without sacrificing offline decidability of the graph's maximum authority ceiling.
3. **Cryptographic Egress Confinement Over Dynamic Anycast Infrastructure:** Designing a formal `http-transport` constraint model (`v2`) that preserves R3's anti-rebinding, anti-exfiltration, and late-bound secret-injection guarantees when talking to CDN-fronted LLM providers whose leaf SPKI keys and IP addresses rotate continuously (e.g., combining pinned root/intermediate CAs, TLS 1.3 ALPN/SNI invariants, Certificate Transparency inclusion proofs, and DNSSEC/DoH).
4. **Scaling Intracellular Neurosymbolic Synthesis Beyond Bounded Total IRs:** With `R7`–`R15` having closed `#![no_std]` Canonical ABI linear-memory synthesis (`GenomeIrV2`), total state-machine control-plane synthesis (`StateMachineIrV1`), `#![no_std]` 25-node graph composition (`compiler-tool`), and multi-turn live OpenRouter CEGIS + V2 macromolecule compression within the 64 MiB guest memory ceiling, the next open frontier is scaling total typed-IR synthesis to rich recursive data structures, multi-module type systems, and mechanized equivalence proofs without reintroducing Turing-undecidable non-termination into the verification sieve.

---

## X. Unified Bibliography (Verified Works, 1966–2026)

### A. Operating Systems, Microkernels, and TCB Minimality
1. **Wulf, W., Cohen, E., Corwin, W., Jones, A., Levin, R., Pierson, C., & Pollack, F.** (1974). *HYDRA: The Kernel of a Multiprocessor Operating System*. Communications of the ACM, 17(6), 337–345.
2. **Levin, R., Cohen, E., Corwin, W., Pollack, F., & Wulf, W.** (1975). *Policy/Mechanism Separation in Hydra*. Proceedings of the 5th ACM Symposium on Operating Systems Principles (SOSP '75), 132–140.
3. **Saltzer, J. H., & Schroeder, M. D.** (1975). *The Protection of Information in Computer Systems*. Proceedings of the IEEE, 63(9), 1278–1308.
4. **Rushby, J. M.** (1981). *Design and Verification of Secure Systems*. Proceedings of the 8th ACM Symposium on Operating Systems Principles (SOSP '81), 12–21.
5. **Liedtke, J.** (1995). *On µ-Kernel Construction*. Proceedings of the 15th ACM Symposium on Operating Systems Principles (SOSP '95), 237–250.
6. **Engler, D. R., Kaashoek, M. F., & O'Toole Jr., J.** (1995). *Exokernel: An Operating System Architecture for Application-Level Resource Management*. Proceedings of the 15th ACM Symposium on Operating Systems Principles (SOSP '95), 251–266.
7. **Klein, G., Elphinstone, K., Heiser, G., Andronick, J., Cock, D., Derrin, P., Elkaduwe, D., Engelhardt, K., Kolanski, R., Norrish, M., Sewell, T., Tuch, H., & Winwood, S.** (2009). *seL4: Formal Verification of an OS Kernel*. Proceedings of the 22nd ACM Symposium on Operating Systems Principles (SOSP '09), 207–220.
8. **Baumann, A., Barham, P., Dagand, P.-E., Harris, T., Isaacs, R., Peter, S., Roscoe, T., Schüpbach, A., & Singhania, A.** (2009). *The Multikernel: A New OS Architecture for Scalable Multicore Systems*. Proceedings of the 22nd ACM Symposium on Operating Systems Principles (SOSP '09), 29–44.

### B. Object-Capability Security & Authority Control
9. **Dennis, J. B., & Van Horn, E. C.** (1966). *Programming Semantics for Multiprogrammed Computations*. Communications of the ACM, 9(3), 143–155.
10. **Hardy, N.** (1988). *The Confused Deputy: (or why capabilities might have been invented)*. ACM SIGOPS Operating Systems Review, 22(4), 36–38.
11. **Shapiro, J. S., Smith, J. M., & Farber, D. J.** (1999). *EROS: A Fast Capability System*. Proceedings of the 17th ACM Symposium on Operating Systems Principles (SOSP '99), 170–185.
12. **Miller, M. S., Yee, K.-P., & Shapiro, J.** (2003). *Capability Myths Demolished*. Technical Report SRL2003-02, Systems Research Laboratory, Johns Hopkins University.
13. **Miller, M. S.** (2006). *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control*. PhD Dissertation, Johns Hopkins University.
14. **Dimoulas, C., Moore, S., Askarov, A., & Chong, S.** (2014). *Declarative Policies for Capability Control*. Proceedings of the IEEE 27th Computer Security Foundations Symposium (CSF '14) / POPL capability lineage.
15. **Watson, R. N. M., Woodruff, J., Neumann, P. G., Moore, S. W., Anderson, J., Chisnall, D., Dave, N., Davis, B., Gudka, K., Laurie, B., Murdoch, S. J., Norton, R., Roe, M., Son, S., & Vadera, M.** (2015). *CHERI: A Hybrid Capability-System Architecture for Scalable Software Compartmentalization*. IEEE Symposium on Security and Privacy (S&P '15), 20–37.

### C. Software Fault Isolation, WebAssembly, and Component Interoperability
16. **Wahbe, R., Lucco, S., Anderson, T. E., & Graham, S. L.** (1993). *Efficient Software-Based Fault Isolation*. Proceedings of the 14th ACM Symposium on Operating Systems Principles (SOSP '93), 203–216.
17. **Yee, B., Sehr, D., Dardyk, G., Chen, J. B., Muth, R., Ormandy, T., Okasaka, S., Narula, N., & Fullagar, N.** (2009). *Native Client: A Sandbox for Portable, Untrusted x86 Native Code*. IEEE Symposium on Security and Privacy (S&P '09), 79–93.
18. **Haas, A., Rossberg, A., Schuff, D. L., Titzer, B. L., Holman, M., Gohman, D., Wagner, L., Zakai, A., & Bastien, J. F.** (2017). *Bringing the Web up to Speed with WebAssembly*. Proceedings of the 38th ACM SIGPLAN Conference on Programming Language Design and Implementation (PLDI '17), 185–200.
19. **Watt, C.** (2018). *Mechanising and Verifying the WebAssembly Specification*. Proceedings of the 7th ACM SIGPLAN International Conference on Certified Programs and Proofs (CPP '18), 53–65.
20. **Lehmann, D., Kinder, J., & Pradel, M.** (2020). *Everything Old is New Again: Binary Security of WebAssembly*. 29th USENIX Security Symposium (USENIX Security '20), 217–234.
21. **Narayan, S., Disselkoen, C., Garfinkel, T., Froyd, N., Rahm, E., Lerner, S., Shacham, H., & Stefan, D.** (2020). *Retrofitting Fine Grain Isolation in the Firefox Renderer*. 29th USENIX Security Symposium (USENIX Security '20), 699–716.
22. **Shillaker, S., & Pietzuch, P.** (2020). *Faasm: Lightweight Isolation for Efficient Stateful Serverless Computing*. 2020 USENIX Annual Technical Conference (USENIX ATC '20), 419–433.
23. **Johnson, E., Thien, D., Narayan, S., Brown, F., Lerner, S., McMullen, T., Savage, S., & Stefan, D.** (2021). *Trust but Verify: SFI Safety for Native-Compiled Wasm (VeriWasm)*. Network and Distributed System Security Symposium (NDSS '21).
24. **Bosamiya, J., Lim, W. S., & Parno, B.** (2022). *Provably-Safe Multilingual Software Sandboxing using WebAssembly*. 31st USENIX Security Symposium (USENIX Security '22), 1975–1992.
25. **Johnson, E., Laufer, E., Zhao, Z., Gohman, D., Narayan, S., Savage, S., Stefan, D., & Brown, F.** (2023). *WaVe: A Verifiably Secure WebAssembly Sandboxing Runtime*. IEEE Symposium on Security and Privacy (S&P '23), 2940–2955.
26. **Fitzgibbons, G., Paraskevopoulou, Z., Noble, N., Agarwal, S., & Amal, A.** (2024). *RichWasm: Bringing Safe, Fine-Grained, Shared-Memory Interoperability Down to WebAssembly*. Proceedings of the ACM on Programming Languages, 8(PLDI '24).
27. **Legoupil, E., Mellies, P.-A., Pichon-Pharabod, J., & Birkedal, L.** (2024). *Iris-MSWasm: Elucidating and Mechanising the Security Invariants of Memory-Safe WebAssembly*. Proceedings of the ACM on Programming Languages, 8(OOPSLA '24).
28. **Raad, A., Kokologiannakis, M., Vafeiadis, V., & Watt, C.** (2026). *A Formal Account of the Wasm 3.0 Concurrency Model*. Proceedings of the ACM on Programming Languages, 10(OOPSLA '26).
29. **Wagner, L., & Bytecode Alliance Contributors.** (2022–2026). *The WebAssembly Component Model: Design, WIT, and Canonical ABI Specifications*. W3C WebAssembly Community Group / Bytecode Alliance.

### D. Content-Addressed Software & Dynamic Software Updating (DSU)
30. **Armstrong, J.** (2003). *Making Reliable Distributed Systems in the Presence of Software Errors*. PhD Dissertation, Royal Institute of Technology (KTH), Stockholm.
31. **Dolstra, E., de Jonge, M., & Visser, E.** (2004). *Nix: A Safe and Policy-Free System for Software Deployment*. Proceedings of the 18th Large Installation System Administration Conference (LISA '04), 79–92. (Expanded in Dolstra, E., PhD Thesis, Utrecht University, 2006.)
32. **Hicks, M., & Nettles, S.** (2005). *Dynamic Software Updating*. ACM Transactions on Programming Languages and Systems (TOPLAS), 27(6), 1049–1096.
33. **Neamtiu, I., Hicks, M., Stoyle, G., & Oriol, M.** (2006). *Practical Dynamic Software Updating for C (Ginseng)*. Proceedings of the 27th ACM SIGPLAN Conference on Programming Language Design and Implementation (PLDI '06), 72–83.
34. **Hayden, C. M., Smith, E. K., Denchev, M., Hicks, M., & Foster, J. S.** (2012). *Kitsune: Efficient, General-Purpose Dynamic Software Updating for C*. Proceedings of the ACM International Conference on Object Oriented Programming Systems Languages and Applications (OOPSLA '12), 249–264.
35. **Courtès, L.** (2013). *Functional Package Management with Guix*. European Lisp Symposium (ELS '13).

### E. State-Machine Replication, Transactions, and Durable Execution
36. **Gray, J.** (1978). *Notes on Data Base Operating Systems*. Operating Systems: An Advanced Course, Lecture Notes in Computer Science (LNCS), Vol. 60, 393–481.
37. **Schneider, F. B.** (1990). *Implementing Fault-Tolerant Services Using the State Machine Approach: A Tutorial*. ACM Computing Surveys, 22(4), 299–319.
38. **Helland, P.** (2007). *Life Beyond Distributed Transactions: An Apostate's Opinion*. 3rd Biennial Conference on Innovative Data Systems Research (CIDR '07), 132–141.
39. **Burckhardt, S., Gillum, C., Justo, D., Kallas, K., McMahon, C., & Meiklejohn, C. S.** (2021). *Durable Functions: Semantics for Stateful Serverless*. Proceedings of the ACM on Programming Languages, 5(OOPSLA '21), Article 133.

### F. Software Supply-Chain Integrity, Reproducible Builds, and Assurance Cases
40. **Thompson, K.** (1984). *Reflections on Trusting Trust*. Communications of the ACM, 27(8), 761–763.
41. **Necula, G. C.** (1997). *Proof-Carrying Code*. Proceedings of the 24th ACM SIGPLAN-SIGACT Symposium on Principles of Programming Languages (POPL '97), 106–119.
42. **Kelly, T., & Weaver, R.** (2004). *The Goal Structuring Notation – A Safety Argument Notation*. Proceedings of the Dependable Systems and Networks Workshop on Assurance Cases (DSN '04).
43. **Wheeler, D. A.** (2005 / 2009). *Countering Trusting Trust through Diverse Double-Compiling*. 21st Annual Computer Security Applications Conference (ACSAC '05); PhD Dissertation, George Mason University (2009).
44. **Samuel, J., Mathewson, N., Cappos, J., & Dingledine, R.** (2010). *Survivable Key Compromise in Software Update Systems (TUF)*. Proceedings of the 17th ACM Conference on Computer and Communications Security (CCS '10), 61–72.
45. **Rushby, J.** (2015). *The Interpretation and Evaluation of Assurance Cases*. Technical Report SRI-CSL-15-01, Computer Science Laboratory, SRI International.
46. **Torres-Arias, S., Afzali, H., Kuppusamy, T. K., Curtmola, R., & Cappos, J.** (2019). *in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes*. 28th USENIX Security Symposium (USENIX Security '19), 1393–1410.
47. **Lamb, C., & Zacchiroli, S.** (2022). *Reproducible Builds: Increasing the Integrity of Software Supply Chains*. IEEE Software, 39(2), 62–70.

### G. Neurosymbolic Program Synthesis, Library Learning, and Evolutionary Discovery
48. **Solar-Lezama, A., Tancau, L., Bodik, R., Seshia, S., & Saraswat, V.** (2006). *Combinatorial Sketching for Finite Programs*. Proceedings of the 12th International Conference on Architectural Support for Programming Languages and Operating Systems (ASPLOS '06), 404–415.
49. **Mouret, J.-B., & Clune, J.** (2015). *Illuminating Search Spaces by Mapping Elites (MAP-Elites)*. arXiv:1504.04909.
50. **Ellis, K., Wong, C., Nye, M., Sablé-Meyer, M., Morales, L., Hewitt, L., Cary, L., Solar-Lezama, A., & Tenenbaum, J. B.** (2021). *DreamCoder: Bootstrapping Inductive Program Synthesis with Wake-Sleep Library Learning*. Proceedings of the 42nd ACM SIGPLAN International Conference on Programming Language Design and Implementation (PLDI '21), 835–850.
51. **Bowers, M., Olausson, T. X., Wong, C., Gabriel, G., Solar-Lezama, A., Tenenbaum, J. B., & Ellis, K.** (2023). *Top-Down Synthesis for Library Learning (Stitch)*. Proceedings of the ACM on Programming Languages, 7(POPL '23), Article 41; and **Cao, D., Kunkel, R., Nandi, C., Willsey, M., Tatlock, Z., & Polikarpova, N.** (2023). *babble: Learning Better Abstractions with E-Graphs and Anti-Unification*. PACMPL, 7(POPL '23), Article 14.
52. **Romera-Paredes, B., Barekatain, M., Novikov, A., Balog, M., Kumar, M. P., Dupont, E., Ruiz, F. J. R., Ellenberg, J. S., Wang, P., Fawzi, O., Kohli, P., & Fawzi, A.** (2024). *Mathematical Discoveries from Program Search with Large Language Models (FunSearch)*. Nature, 625, 468–475; extended in **Novikov, A., et al.** (2025). *AlphaEvolve: A Coding Agent for Scientific and Algorithmic Discovery*. Google DeepMind, arXiv:2506.13131.

### H. Agentic AI Security, Memory Poisoning, and Self-Referential Systems
53. **Schmidhuber, J.** (2007). *Gödel Machines: Fully Self-Referential Optimal Universal Self-Improvers*. Artificial General Intelligence, Cognitive Technologies, Springer, 199–226.
54. **Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M.** (2023). *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*. Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23), 79–90.
55. **Chen, Z., Xiang, Z., Xiao, C., Song, D., & Li, B.** (2024). *AgentPoison: Red-Teaming LLM Agents via Poisoning Memory or Knowledge Bases*. Advances in Neural Information Processing Systems 37 (NeurIPS '24).
56. **Wu, Y., Roesner, F., Kohno, T., Zhang, N., & Iqbal, U.** (2025). *IsolateGPT: An Execution Isolation Architecture for LLM-Based Agentic Systems*. Network and Distributed System Security Symposium (NDSS '25).
57. **Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C., Terzis, A., & Tramèr, F.** (2025). *Defeating Prompt Injections by Design (CaMeL)*. Google / Google DeepMind / ETH Zurich, arXiv:2503.18813.
