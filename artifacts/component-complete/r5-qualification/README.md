# R5 External North-Star Qualification Bundle & Human Ceremony Packet

This directory holds the compact, machine-verifiable qualification evidence and
ready-to-sign external human ceremony packet for **R5 — External Operational
North Star**
([`../../../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md`](../../../contracts/component-complete/R5_EXTERNAL_NORTH_STAR.md),
[`../../../contracts/component-complete/decisions/CD-0003-r5-external-north-star-v1.md`](../../../contracts/component-complete/decisions/CD-0003-r5-external-north-star-v1.md)).

It contains **zero secret values or private signing keys**. Every temporary
offline package-certifier key, live provider material directory, Notary signing
seed, and isolated negative-control rehearsal key was immediately destroyed
after its single scoped step.

---

## 1. Current Component-Evaluated Decision (`Not yet`)

Evaluating [`external-north-star-dossier.json`](external-north-star-dossier.json)
inside `wasm-biotic-kernel` through the `#![no_std]` WebAssembly
`closure-evaluator` component (`POST /v1/closure/evaluate`, including durable
state reopen determinism) produces
[`external-north-star-decision.json`](external-north-star-decision.json):

```json
{
  "blockers": [
    "pending-external-custodian-quorum",
    "pending-independent-human-reviewer-signature"
  ],
  "external_qualification_claimed": false,
  "graph_manifest_digest": "bd5570235746538b82846d6febe07cb8158829a0e7313415b229d610ec586fd7",
  "native_tcb_digest": "3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0",
  "schema": "wasm-biotic.external-north-star-decision.v1",
  "scope": "external-operational-north-star-cohort",
  "status": "not-yet"
}
```

In strict adherence to Principle 5 (Epistemic Hygiene), gates `R5-C0` through
`R5-C3`, pure `#![no_std]` RFC 8032 Ed25519 verification inside
`closure-evaluator`, and the 16-case Wasm negative-control tamper matrix are
verified, while `status` remains `"not-yet"` until **two of three genuinely
separate external human custodians (`R5-C4`)** and **one independent human
reviewer (`R5-C5`)** counter-sign the ceremony packet in [`ceremony/`](ceremony/).

---

## 2. Exact Cohort & Evidence Identities

| Artifact / Identity | Exact SHA-256 or Public Key |
| --- | --- |
| Incumbent 22-component R5 graph manifest | `sha256:bd5570235746538b82846d6febe07cb8158829a0e7313415b229d610ec586fd7` |
| Successor 22-component R5 graph manifest | `sha256:0406542ba3da0ea33891acb31bafaba110c07d67757fdb6a437ab48acc3d1c3d` |
| Composed root executable (`factory-root.wasm`) | `sha256:c9a17f0d63d91212bbd110a6e5ac1ff760533763d5b84e96e731f807e617401b` |
| Strict validation / lifecycle evidence | `sha256:4d896ccf056cef149b6968d680cf6b8ddcdbac23aad0fe0339faf238a342522d` / `sha256:02564f02eed9814e32b07f600766fbdfd5074757df451262ef39e7662f19eba8` |
| Incumbent / successor release certificates | `sha256:ef3525d4d6092eb02d7db88909473263f91544bd2861c830188ec8b2b2ca4b56` / `sha256:3f99bab24b7c0d44fb401269c9159a55bb6d1f2d4186665b343ef686e2cca4d5` |
| Unchanged WIT package (`wasm-biotic:factory@0.1.0`) | `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633` |
| Unchanged native TCB inventory (`kernel/native-tcb.json`) | `sha256:3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0` |
| Offline package-certifier leaf key ($K_{\text{leaf}}$, key ID `sha256:8858428209436e41ad4171967b525527ebf9511d8136d1f37424c9bc07661640`) | `e25f8a4d8d6c686ff5a88b0fae4b433e1ba60e0908a31d943b940d26613ca3ad` |
| Cross-host MPC-TLS witness Ed25519 key ($K_{\text{notary}}$ on `navillus`) | `dc0ef079ceab47a932463e447c34f9a8d329df34a5304c5c130740234d18857f` |
| Precommitted repository tree digest (`source_tree_digest_hex`) | `sha256:2dea03fb99765ac4b72aa122ae49d75ea2a8d8c72520e356864a8001c39a0b7d` |
| [`r5-http-constraints.json`](r5-http-constraints.json) | `sha256:638bd9e4cfc3acd42c00ababea17cd45d93740c81b1f55731ad64eea28449a83` |
| [`precommit.json`](precommit.json) (`R5-C0`) | `sha256:175ab7871b1bc7096ef07a96df5c4bcb5a340705d6ed27f7571f7310339f9a35` |
| `signed-graph-package.tar.gz` (published to GHCR & GitHub Releases) | `sha256:` recorded in [`external-registry-resolution.json`](external-registry-resolution.json) |
| [`live-provider-exchange.json`](live-provider-exchange.json) (`R5-C1`, job `job-sha256-865f75d86536d5eda41da5079eb23c17830ccad4e34809c66afb3ea2c1aa61a1`) | `sha256:470c6d534a3958e1a5e72a251cdafd6f937b8e9144b75d43733f0b6e65c119c9` |
| [`presentation.tlsn`](presentation.tlsn) (`R5-C2` 2PC `tlsn` `0.1.0-beta.1` presentation, credential redacted) | `sha256:aa9a817b6acd32d968c3b216443c997d11d492df6a142ec00d3bd0184257edda` |
| [`tls-provenance-witness.json`](tls-provenance-witness.json) (`R5-C2` offline WebPKI-verified witness) | `sha256:356355b874a43ece97cb55b2c84c7d0168f9f451b7bc3d7b6c488caced64ab3a` |
| GHCR OCI v2 manifest (`ghcr.io/jacobrsullivan/wasm-biotic:r5-qualification`) | `sha256:fcc61b52e10af9307ed89cac4cab73e4881d17f4e35ee2df8282e982a920c5c0` |
| [`external-registry-resolution.json`](external-registry-resolution.json) (`R5-C3` clean-directory pull) | `sha256:a1a6fb3fa3f9bf5020ffd1ca8b17075f2e84a74a2487c3d54ed8410d7a034442` |
| [`ceremony/custody-statement.json`](ceremony/custody-statement.json) (`R5-C4` canonical statement) | `sha256:aef4d5db7645aa6ff98784b4efb4a0a2aaf94097a2e78f9e9e01f258fcbb5940` |
| [`ceremony/review-statement.json`](ceremony/review-statement.json) (`R5-C5` canonical statement) | `sha256:32ca3569e58ddffa675710b7835fbc04ced9a136744359d7746d92fb52e371fb` |
| [`external-north-star-dossier.json`](external-north-star-dossier.json) | `sha256:b5002eca2e725a9456c37b2b1990d5c44fd9f0b8699f8071f90350b120fdfe82` |
| [`external-north-star-decision.json`](external-north-star-decision.json) | `sha256:9ed465c1436a1b56bd079d9d3b23714434cf92143fdffc113c8c3cf24a395375` |
| [`negative-controls.json`](negative-controls.json) (16/16 Wasm cases under 50M fuel) | `sha256:2501485afcc87cad5beffd947e1c8743ab2a618b4d2d8509d30b5251400a5b3c` |

---

## 3. External Distribution Channels (`R5-C3`)

- **GitHub Release (anonymously public HTTPS downloads):**
  `https://github.com/jacobrsullivan/wasm-biotic/releases/tag/r5-qualification`
- **GHCR OCI Distribution v2 Registry:**
  `ghcr.io/jacobrsullivan/wasm-biotic:r5-qualification`
  (`sha256:fcc61b52e10af9307ed89cac4cab73e4881d17f4e35ee2df8282e982a920c5c0`).
  *(Note: GitHub personal container packages default to `private` visibility on
  first push and cannot be toggled via REST API; toggle package visibility to
  `Public` once in GitHub Package Settings at
  `https://github.com/users/jacobrsullivan/packages/container/wasm-biotic/settings`
  for unauthenticated anonymous GHCR token pulls, or pass `--gh-user` with
  `read:packages`.)*

Re-verify clean-directory resolution across GHCR OCI v2 and GitHub Releases:

```bash
python3 tools/r5-external-registry.py resolve \
  --precommit-digest-hex 175ab7871b1bc7096ef07a96df5c4bcb5a340705d6ed27f7571f7310339f9a35 \
  --graph-manifest-digest bd5570235746538b82846d6febe07cb8158829a0e7313415b229d610ec586fd7 \
  --oci-registry ghcr.io \
  --oci-repository jacobrsullivan/wasm-biotic \
  --oci-reference r5-qualification \
  --release-repository jacobrsullivan/wasm-biotic \
  --release-tag r5-qualification \
  --work-dir /tmp/r5-clean-verify \
  --out /tmp/r5-resolution-check.json
```

---

## 4. Independent Verification & External Human Signing Ceremony (`R5-C4` & `R5-C5`)

Full step-by-step OpenSSL 3 Ed25519 key-generation and detached-signature
instructions for the three external custodians (`R5-C4`, 2-of-3 quorum) and the
independent human reviewer (`R5-C5`) are in
[`ceremony/CEREMONY_INSTRUCTIONS.md`](ceremony/CEREMONY_INSTRUCTIONS.md).

1. **Verify `presentation.tlsn` offline against Mozilla WebPKI roots:**
   Build `tools/r5-tlsn-witness/build.sh` and inspect/verify
   `artifacts/component-complete/r5-qualification/presentation.tlsn` against the
   Notary secp256k1 verifying key recorded in `tls-provenance-witness.json`.
2. **Verify precommitted repository tree digest (`R5-C0`, pinned at tag
   `r5-qualification` / commit `fc07b5d685341d8d93171972174ec4060a50175a`):**
   ```bash
   git checkout r5-qualification
   python3 -c '
   import importlib.util, json
   from pathlib import Path
   spec = importlib.util.spec_from_file_location("d", "tools/r5-dossier.py")
   mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
   pre = json.loads(Path("artifacts/component-complete/r5-qualification/precommit.json").read_text())
   assert mod.compute_git_tree_digest_hex(Path(".")) == pre["source_tree_digest_hex"]
   print("OK:", pre["source_tree_digest_hex"])
   '
   ```
3. **Assemble counter-signed human ceremony attestations (`R5-C4` & `R5-C5`)
   and re-evaluate through `#![no_std]` Wasm `closure-evaluator`:**
   Once at least two of the three external custodians sign
   `ceremony/custody-signing-payload.msg` and the independent human reviewer
   signs `ceremony/review-signing-payload.msg` with pairwise-disjoint Ed25519
   keys, run `tools/r5-ceremony.py assemble-custody`,
   `tools/r5-ceremony.py assemble-review`, `tools/r5-dossier.py build-dossier`,
   and `tools/r5-dossier.py evaluate` against the extracted
   `signed-graph-package.tar.gz` (`sha256-bd557023...`). `closure-evaluator`
   verifies all four detached RFC 8032 Ed25519 signatures and 6-key pairwise
   disjointness inside WebAssembly before transitioning `status` from `"not-yet"`
   to `"closed"`.
