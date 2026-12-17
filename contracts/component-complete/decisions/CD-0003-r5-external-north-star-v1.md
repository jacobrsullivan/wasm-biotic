# CD-0003: R5 External North-Star Qualification & Component Schemas v1

Status: accepted for the R5 external qualification pipeline  
Decision ID: `CD-0003-r5-external-north-star-v1`

## Decision

R5 qualifies live external provider proposals, two-party MPC-TLS (`tlsn`)
provenance, external OCI/release-registry distribution, multi-party external
custody and independent human review **without altering** the
`wasm-biotic:factory@0.1.0` WIT package bytes
(`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`) or
adding domain semantics to `wasm-biotic-kernel`.

### 1. Component-owned OpenRouter proposal exchange (`exchange-service`)

`exchange-service.create-envelope` continues to accept
`wasm-biotic.transfer-request.v1` unchanged and additionally accepts
`wasm-biotic.provider-exchange-request.v1`:

```json
{
  "schema": "wasm-biotic.provider-exchange-request.v1",
  "proposal_id": "r5-openrouter-proposal-01",
  "provider": "openrouter-chat-completions-v1",
  "destination_url": "https://openrouter.ai/api/v1/chat/completions",
  "transport_credential_handle": "openrouter-api",
  "signing_key_handle": "factory-exchange-signing",
  "model": "openai/gpt-4o-mini",
  "request_digest_hex": "<64-lowercase-hex>",
  "tree_digest_hex": "<64-lowercase-hex>",
  "artifact_digest_hex": "<64-lowercase-hex>",
  "expires_at_ms": 1893456000000,
  "idempotency_key": "<64-lowercase-hex>"
}
```

`exchange-service` constructs the exact OpenRouter JSON request body inside
`#![no_std]` Wasm, commits a durable `TransportOutbox` record before invoking
its content-derived `http-transport` alias, parses the returned OpenRouter
`choices[0].message.content` JSON payload in Wasm, verifies that the model
returned a canonical recommendation (`"validate"` or `"reject"`) bound to the
candidate digests, signs a `wasm-biotic.provider-proposal-envelope.v1` document
with `key-service`, and stores it in `blob-store` and `transaction-store`.

When a six-worker factory job request selects
`provider_mode: "openrouter-exchange-v1"` and supplies the `BlobRef` of a
verified `wasm-biotic.provider-proposal-envelope.v1` artifact,
`validation-service` (`factory-provider-proposal` and `validation-prove`) and
`review-service` (`review-candidate`) verify its schema, signature metadata,
`external_transport_used == true`, and exact `(request_digest_hex,
tree_digest_hex, artifact_digest_hex)` bindings. Existing `local-fixture` jobs
remain byte-for-byte unchanged.

### 2. Pure `#![no_std]` Wasm External North-Star evaluation (`closure-evaluator`)

`closure-evaluator.evaluate` continues to accept
`wasm-biotic.component-complete-dossier.v1` (which always sets
`external_qualification_claimed: false`) and additionally accepts
`wasm-biotic.external-north-star-dossier.v1`.

When running on `wasm32`, `closure-evaluator` resolves each referenced evidence
blob directly from `blob-store`, verifies its SHA-256 digest and canonical
schema, and verifies detached RFC 8032 Ed25519 signatures in pure `#![no_std]`
Rust over:

1. the two-party `tlsn` MPC-TLS provenance witness
   (`wasm-biotic.r5-tls-provenance-witness.v1`, domain
   `wasm-biotic.r5-tls-provenance.v1`);
2. the 2-of-3 external custody ceremony
   (`wasm-biotic.r5-external-custody-attestation.v1`, domain
   `wasm-biotic.r5-external-custody.release.v1`); and
3. the independent human reviewer attestation
   (`wasm-biotic.r5-independent-review-attestation.v1`, domain
   `wasm-biotic.r5-independent-review.v1`).

It enforces pairwise distinctness across all six Ed25519 public keys (leaf
certifier, TLS witness signer, three external custodians and independent
reviewer), rejects `rehearsal_only_not_release_authority: true` or
`single_operator` custody declarations as operational authority, and emits
`wasm-biotic.external-north-star-decision.v1` with
`external_qualification_claimed: true` **if and only if** `status == "closed"`
and `blockers` is empty.
