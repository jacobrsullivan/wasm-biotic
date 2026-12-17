# R5 External Multi-Party Custody & Independent Human Review Ceremony

This packet binds exact R5 cohort digests for independent counter-signing outside
single-operator homelab custody:

- `graph_manifest_digest`: `bd5570235746538b82846d6febe07cb8158829a0e7313415b229d610ec586fd7`
- `native_tcb_digest`: `3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0`
- `package_certifier_public_key_hex` ($K_{\text{leaf}}$): `e25f8a4d8d6c686ff5a88b0fae4b433e1ba60e0908a31d943b940d26613ca3ad`
- `tls_witness_signer_public_key_hex` ($K_{\text{notary}}$): `dc0ef079ceab47a932463e447c34f9a8d329df34a5304c5c130740234d18857f`
- `custody_statement_digest_hex`: `aef4d5db7645aa6ff98784b4efb4a0a2aaf94097a2e78f9e9e01f258fcbb5940`
- `review_statement_digest_hex`: `32ca3569e58ddffa675710b7835fbc04ced9a136744359d7746d92fb52e371fb`

All six Ed25519 public keys ($K_{\text{leaf}}$, $K_{\text{notary}}$, three external
custodians $K_{c1..c3}$, and independent human reviewer $K_{\text{rev}}$) MUST be
pairwise distinct. `closure-evaluator` verifies every detached RFC 8032 signature
inside `#![no_std]` WebAssembly.

## 1. External Custodians (2-of-3 Quorum — Domain `wasm-biotic.r5-external-custody.release.v1`)

Each of the 3 external custodians generates or uses an offline Ed25519 keypair on
their own hardware:

```bash
openssl genpkey -algorithm Ed25519 -out custodian-private.pem
openssl pkey -in custodian-private.pem -pubout -out custodian-public.pem
shasum -a 256 custody-statement.json
cat custody-signing-payload.msg
openssl pkeyutl -sign -inkey custodian-private.pem -rawin \
  -in custody-signing-payload.msg -out custodian.sig
```

Return **only** `custodian-public.pem` and `custodian.sig` (never `custodian-private.pem`).

## 2. Independent Human Reviewer (Domain `wasm-biotic.r5-independent-review.v1`)

After independently pulling the R5 bundle from `ghcr.io/jacobrsullivan/wasm-biotic`
and GitHub Releases, verifying `presentation.tlsn`, and running `./scripts/verify.sh`:

```bash
openssl genpkey -algorithm Ed25519 -out reviewer-private.pem
openssl pkey -in reviewer-private.pem -pubout -out reviewer-public.pem
shasum -a 256 review-statement.json
cat review-signing-payload.msg
openssl pkeyutl -sign -inkey reviewer-private.pem -rawin \
  -in review-signing-payload.msg -out reviewer.sig
```

Return **only** `reviewer-public.pem` and `reviewer.sig`.
