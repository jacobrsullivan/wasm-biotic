# R5 External Operational North-Star Qualification Contract

## 1. Scope and Epistemic Rule

This contract governs **R5**—the qualification gate required to move the
repository's operational External North-Star decision from `Not yet`
(`external_north_star_claim: false`) to `Closed`
(`external_north_star_claim: true`) for one exact, content-addressed cohort.

R5 retains the normative component-complete invariant and `wasm-biotic:factory@0.1.0`
WIT boundary established in [`README.md`](README.md),
[`NATIVE_TCB.md`](NATIVE_TCB.md) and [`R4_RELEASE.md`](R4_RELEASE.md):

> A Wasm-Biotic factory is a versioned, content-addressed graph of WebAssembly
> components. Its native substrate may instantiate, meter, persist, communicate
> and enforce declared capabilities, but may not implement factory roles,
> services, workflows or policy.

Component completeness alone never closes R5. R5 requires **six genuinely
external, cryptographically bound facts** evaluated exclusively by the admitted
`closure-evaluator` WebAssembly component—never by native host code and never by
prose assertion:

1. **R5-C0 — Fresh Source & Cohort Precommit:** exact source, vendor, WIT,
   component-graph and native-TCB identities frozen prior to external provider
   execution, witness notarization, custody signing and independent review.
2. **R5-C1 — Component-Owned Live External Provider Proposal:** live HTTPS
   interaction with a real external inference provider
   (`https://openrouter.ai:443/api/v1/chat/completions`) constructed, parsed,
   validated and signed inside `#![no_std]` Wasm components (`exchange-service`)
   and consumed by a complete six-worker, twelve-operation factory job cycle
   (`validation-service` / `review-service`) with post-TLS non-exportable
   credential custody and single-dispatch restart durability.
3. **R5-C2 — `DECO` / TLSNotary (`tlsn` MPC-TLS) Split-Handshake Provenance
   Witness:** two-party MPC-TLS attestation between the operator prover and a
   separate notary verifier host that never possesses the provider credential,
   producing a WebPKI-verified `tlsn` presentation with the authorization secret
   committed-and-redacted and bound to the exact precommit and prompt contract.
4. **R5-C3 — External Registry Publication & HTTPS Resolution:** real upload and
   fresh-directory HTTPS pull/digest verification through an external OCI
   registry (`ghcr.io`) and external release hosting (`GitHub Releases`),
   proving remote distribution and content-addressed resolution rather than
   local filesystem copying.
5. **R5-C4 — Multi-Party External Custody Quorum (2-of-3):** three distinct
   Ed25519 custodian public keys held by separate human or organisational
   custodians outside single-operator homelab control, disjoint from the
   package-certifier leaf key, TLS notary key and reviewer key, with at least
   two valid domain-separated release-closure signatures.
6. **R5-C5 — Independent Human Reviewer Signature & Component-Owned Evaluation:**
   a detached Ed25519 review attestation signed by an independent human reviewer
   (key-disjoint from the operator leaf certifier, TLS notary and all three
   custodians), evaluated inside the `#![no_std]` `closure-evaluator` component
   (`wasm-biotic.external-north-star-dossier.v1` ->
   `wasm-biotic.external-north-star-decision.v1`).

Until **both** R5-C4 (real external multi-party custodians) and R5-C5 (real
independent human reviewer) carry genuine counter-signatures from separate
people or organisations, the active operational decision in repository truth
surfaces MUST remain `Not yet` (`external_north_star_claim: false`), and
`closure-evaluator` MUST return `status: "not-yet"` enumerating the exact
pending human-ceremony blockers. Simulated multi-key rehearsals MAY be executed
in isolated test harnesses to prove positive and negative cryptographic paths,
but MUST carry `"rehearsal_only_not_release_authority": true` and MUST be
rejected by `closure-evaluator` as operational closure authority.

---

## 2. ABI Stability (`wasm-biotic:factory@0.1.0`)

R5 requires **no modification** to `wit/wasm-biotic/*.wit`
(`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`) or to
the eight-interface native TCB allowlist:

- `exchange-service-component` remains the sole component granted a
  content-derived `http-transport` host alias under
  `wasm-biotic.factory-substrate-profile.v3`.
- `exchange-service.create-envelope` accepts the versioned
  `wasm-biotic.provider-exchange-request.v1` document alongside
  `wasm-biotic.transfer-request.v1` (see
  [`decisions/CD-0003-r5-external-north-star-v1.md`](decisions/CD-0003-r5-external-north-star-v1.md)).
- `validation-service` and `review-service` accept the resulting signed
  `wasm-biotic.provider-proposal-envelope.v1` blob when a job explicitly selects
  `provider_mode: "openrouter-exchange-v1"`, while retaining `local-fixture`
  unchanged for deterministic local regression suites.
- `closure-evaluator.evaluate` accepts
  `wasm-biotic.external-north-star-dossier.v1` alongside
  `wasm-biotic.component-complete-dossier.v1`, resolving referenced evidence
  blobs directly from `blob-store` and verifying all detached Ed25519
  attestations in pure `#![no_std]` Rust inside WebAssembly.

---

## 3. Live External Provider & MPC-TLS Provenance Rules

### 3.1 Production Component Path
1. The signed `wasm-biotic.http-transport-constraints.v1` constraint binds exact
   origin `https://openrouter.ai:443` (canonical WhatWG request URL
   `https://openrouter.ai/api/v1/chat/completions`), path prefix
   `/api/v1/chat/completions`, `public-only` DNS policy intersected with
   explicit operator public CIDRs, TLS 1.3 WebPKI verification plus signed peer
   SPKI SHA-256 pins, `POST` only, `redirects: "deny"`, and opaque credential
   handle `openrouter-api` bound to `authorization` header prefix.
2. `exchange-service` constructs the OpenRouter Chat Completions JSON request
   in Wasm, commits a `TransportOutbox` record in `transaction-store` before
   calling `http-transport.start`, parses and validates the returned JSON
   completion in Wasm, signs a canonical
   `wasm-biotic.provider-proposal-envelope.v1` via `key-service`, and records
   terminal `Delivered` disposition.
3. Reopening mechanism state and replaying the same request ID / idempotency key
   MUST return the persisted proposal envelope with zero additional network
   dispatches.
4. No raw credential byte may appear in component linear memory, `blob-store`,
   `transaction-store`, `audit-log`, `mechanisms.json`, stdout/stderr or
   retained reports.

### 3.2 Two-Party MPC-TLS (`tlsn`) Provenance Witness
Because standard TLS 1.3 uses symmetric AEAD traffic keys shared with the
client, a local transcript alone cannot prove authentic remote-server origin to
an external reviewer without trusting the operator. R5 therefore pairs the
precommitted prompt contract with a real two-party **TLSNotary (`tlsn`
MPC-TLS)** split-handshake session:

1. A separate Notary verifier process/host participates in 2PC DEAP MPC-TLS
   with the Prover against `openrouter.ai:443` without ever receiving the
   `OPENROUTER_API_KEY` secret.
2. The Prover generates a `tlsn` `Presentation` that reveals the WebPKI-verified
   `openrouter.ai` server identity, handshake timestamp, exact `POST
   /api/v1/chat/completions` target, non-secret headers, full canonical request
   JSON body and full HTTP `200 OK` response JSON body, while redacting the
   `Authorization` header value bytes.
3. Offline verification validates the `tlsn` presentation against Mozilla WebPKI
   roots and the Notary's verifying key, confirms zero secret bytes in disclosed
   ranges, and emits a canonical Ed25519-signed
   `wasm-biotic.r5-tls-provenance-witness.v1` record bound by `closure-evaluator`.

---

## 4. External Registry, Multi-Party Custody and Independent Review

### 4.1 External Registry Publication & Resolution (`R5-C3`)
The R5 precommit and qualification artifacts MUST be published to and freshly
resolved over HTTPS from:
- an OCI Distribution v2 registry repository
  (`ghcr.io/jacobrsullivan/wasm-biotic`), and
- an external public release archive (`GitHub Releases` on
  `jacobrsullivan/wasm-biotic`).

The resolution report (`wasm-biotic.r5-external-registry-resolution.v1`) records
exact OCI manifest/blob digests, HTTPS release asset URLs, pull timestamps and
byte-for-byte SHA-256 equality from an initially empty verification directory.

### 4.2 Cryptographic Key Separation & Independence (`R5-C4` & `R5-C5`)
`closure-evaluator` enforces strict key-disjointness across all four external
roles inside `#![no_std]` Wasm:

- **Package-certifier leaf key** ($K_{\text{leaf}}$): 1 Ed25519 public key.
- **MPC-TLS witness signer key** ($K_{\text{notary}}$): 1 Ed25519 public key.
- **External custody policy keys** ($\{K_{c1}, K_{c2}, K_{c3}\}$): 3 sorted,
  distinct Ed25519 public keys, threshold 2, domain
  `wasm-biotic.r5-external-custody.release.v1`.
- **Independent human reviewer key** ($K_{\text{rev}}$): 1 Ed25519 public key,
  domain `wasm-biotic.r5-independent-review.v1`.

All six public keys $\{K_{\text{leaf}}, K_{\text{notary}}, K_{c1}, K_{c2},
K_{c3}, K_{\text{rev}}\}$ MUST be pairwise distinct ($|\mathcal{K}| = 6$). Any
key collision, malformed signature, digest mismatch, `rehearsal_only` flag,
single-operator custody declaration, or reviewer verdict other than `"approved"`
MUST cause `closure-evaluator` to reject or return `NotYet` with explicit sorted
blockers.

---

## 5. Mandatory R5 Gates

| Gate | Requirement | Evaluative Authority |
| --- | --- | --- |
| `R5-C0` | Frozen R5 source/graph/TCB precommit before external execution | Offline verifier + `closure-evaluator` blob digest check |
| `R5-C1` | Live OpenRouter HTTPS proposal via `exchange-service`, zero secret leakage, single-dispatch replay, and 6-worker cycle completion | Production `wasm-biotic-kernel` + `closure-evaluator` |
| `R5-C2` | Cross-host 2PC `tlsn` MPC-TLS `openrouter.ai` presentation with redacted credential and verified WebPKI chain | `r5-tlsn-witness verify` + `closure-evaluator` Ed25519 check |
| `R5-C3` | Live OCI (`ghcr.io`) + GitHub Releases publication and clean-directory HTTPS digest resolution | `r5-external-registry.py` + `closure-evaluator` |
| `R5-C4` | 2-of-3 Ed25519 quorum from genuinely separate external custodians (disjoint from operator/notary/reviewer) | `closure-evaluator` `#![no_std]` RFC 8032 Ed25519 verifier |
| `R5-C5` | Detached Ed25519 approval from an independent human reviewer + pure Wasm `closure-evaluator` reopen/evaluation | `closure-evaluator` `#![no_std]` RFC 8032 Ed25519 verifier |
