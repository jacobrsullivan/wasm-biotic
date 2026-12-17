#!/usr/bin/env python3
"""Prepare and verify R5 multi-party external custody (2-of-3) and independent review packets.

Uses OpenSSL 3 (`WASM_BIOTIC_OPENSSL` or `openssl` on PATH) for RFC 8032 Ed25519
public-key extraction and detached signature verification. No private key material
is ever written into repository artifacts or ceremony output directories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


CUSTODY_SCHEMA = "wasm-biotic.r5-external-custody-attestation.v1"
REVIEW_SCHEMA = "wasm-biotic.r5-independent-review-attestation.v1"
CUSTODY_DOMAIN = "wasm-biotic.r5-external-custody.release.v1"
REVIEW_DOMAIN = "wasm-biotic.r5-independent-review.v1"

# SubjectPublicKeyInfo DER prefix for RFC 8410 Ed25519 32-byte public keys (12 bytes)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class CeremonyError(RuntimeError):
    """Fail-closed R5 external custody / independent review ceremony error."""


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_hex(field: str, value: str, byte_len: int) -> str:
    cleaned = value.strip()
    if len(cleaned) != byte_len * 2 or any(c not in "0123456789abcdef" for c in cleaned):
        raise CeremonyError(f"{field} must be {byte_len * 2} lower-case hex characters")
    return cleaned


def domain_separated_message(domain: str, statement_digest_hex: str) -> bytes:
    validate_hex("statement_digest_hex", statement_digest_hex, 32)
    return f"{domain}\nsha256:{statement_digest_hex}\n".encode("ascii")


def resolve_openssl() -> str:
    candidate = os.environ.get("WASM_BIOTIC_OPENSSL") or shutil.which("openssl")
    if not candidate:
        raise CeremonyError("OpenSSL 3 is required (set WASM_BIOTIC_OPENSSL or add openssl to PATH)")
    proc = subprocess.run([candidate, "version"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.startswith("OpenSSL 3."):
        raise CeremonyError(f"OpenSSL 3 is required; found {proc.stdout.strip()!r} at {candidate}")
    return candidate


def load_ed25519_public_key_hex(openssl_bin: str, key_or_path: str) -> str:
    raw = key_or_path.strip()
    if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw):
        return raw
    path = Path(raw)
    if not path.is_file():
        raise CeremonyError(f"public key {raw!r} is neither 64 lower-case hex chars nor a file")
    text = path.read_text(encoding="utf-8", errors="ignore").strip()
    if len(text) == 64 and all(c in "0123456789abcdef" for c in text):
        return text
    proc = subprocess.run(
        [openssl_bin, "pkey", "-pubin", "-in", str(path), "-outform", "DER"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise CeremonyError(f"OpenSSL could not read Ed25519 public key {path}")
    der = proc.stdout
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        raise CeremonyError(f"{path} is not a 32-byte RFC 8410 Ed25519 SubjectPublicKeyInfo key")
    return der[12:].hex()


def load_signature_hex(sig_or_path: str) -> str:
    raw = sig_or_path.strip()
    if len(raw) == 128 and all(c in "0123456789abcdef" for c in raw):
        return raw
    path = Path(raw)
    if not path.is_file():
        raise CeremonyError(f"signature {raw!r} is neither 128 lower-case hex chars nor a file")
    data = path.read_bytes()
    if len(data) == 64:
        return data.hex()
    as_text = data.decode("utf-8", errors="ignore").strip()
    if len(as_text) == 128 and all(c in "0123456789abcdef" for c in as_text):
        return as_text
    raise CeremonyError(f"signature file {path} must contain 64 raw bytes or 128 lower-case hex chars")


def verify_ed25519_openssl(
    openssl_bin: str,
    public_key_hex: str,
    message: bytes,
    signature_hex: str,
) -> bool:
    pub_raw = bytes.fromhex(validate_hex("public_key_hex", public_key_hex, 32))
    sig_raw = bytes.fromhex(validate_hex("signature_hex", signature_hex, 64))
    spki_der = ED25519_SPKI_PREFIX + pub_raw
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        pub_der_path = root / "pub.der"
        pub_pem_path = root / "pub.pem"
        msg_path = root / "msg.bin"
        sig_path = root / "sig.bin"
        pub_der_path.write_bytes(spki_der)
        msg_path.write_bytes(message)
        sig_path.write_bytes(sig_raw)
        conv = subprocess.run(
            [
                openssl_bin,
                "pkey",
                "-pubin",
                "-inform",
                "DER",
                "-in",
                str(pub_der_path),
                "-out",
                str(pub_pem_path),
            ],
            capture_output=True,
            check=False,
        )
        if conv.returncode != 0:
            return False
        ver = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
            check=False,
        )
        return ver.returncode == 0


def build_statements(
    *,
    precommit_path: Path,
    live_exchange_path: Path,
    tls_witness_path: Path,
    registry_resolution_path: Path,
    graph_manifest_digest: str,
    native_tcb_digest: str,
    package_certifier_public_key_hex: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    validate_hex("graph_manifest_digest", graph_manifest_digest, 32)
    validate_hex("native_tcb_digest", native_tcb_digest, 32)
    validate_hex("package_certifier_public_key_hex", package_certifier_public_key_hex, 32)

    precommit_bytes = precommit_path.read_bytes()
    live_bytes = live_exchange_path.read_bytes()
    tls_bytes = tls_witness_path.read_bytes()
    reg_bytes = registry_resolution_path.read_bytes()

    tls_doc = json.loads(tls_bytes.decode("utf-8"))
    notary_pk_hex = validate_hex(
        "tls_witness.witness_signer_public_key_hex",
        tls_doc["witness_signer_public_key_hex"],
        32,
    )
    if notary_pk_hex == package_certifier_public_key_hex:
        raise CeremonyError("TLS witness signer key collides with package certifier leaf key")

    base_fields = {
        "external_registry_resolution_digest_hex": sha256_hex(reg_bytes),
        "graph_manifest_digest": graph_manifest_digest,
        "live_provider_exchange_digest_hex": sha256_hex(live_bytes),
        "native_tcb_digest": native_tcb_digest,
        "precommit_digest_hex": sha256_hex(precommit_bytes),
        "tls_provenance_witness_digest_hex": sha256_hex(tls_bytes),
    }
    custody_stmt = {
        **base_fields,
        "threshold": 2,
        "total_custodians": 3,
    }
    review_stmt = dict(base_fields)
    return custody_stmt, review_stmt, notary_pk_hex


def render_ceremony_instructions(
    *,
    graph_manifest_digest: str,
    native_tcb_digest: str,
    package_certifier_public_key_hex: str,
    notary_public_key_hex: str,
    custody_stmt_digest: str,
    review_stmt_digest: str,
) -> str:
    return f"""# R5 External Multi-Party Custody & Independent Human Review Ceremony

This packet binds exact R5 cohort digests for independent counter-signing outside
single-operator homelab custody:

- `graph_manifest_digest`: `{graph_manifest_digest}`
- `native_tcb_digest`: `{native_tcb_digest}`
- `package_certifier_public_key_hex` ($K_{{\\text{{leaf}}}}$): `{package_certifier_public_key_hex}`
- `tls_witness_signer_public_key_hex` ($K_{{\\text{{notary}}}}$): `{notary_public_key_hex}`
- `custody_statement_digest_hex`: `{custody_stmt_digest}`
- `review_statement_digest_hex`: `{review_stmt_digest}`

All six Ed25519 public keys ($K_{{\\text{{leaf}}}}$, $K_{{\\text{{notary}}}}$, three external
custodians $K_{{c1..c3}}$, and independent human reviewer $K_{{\\text{{rev}}}}$) MUST be
pairwise distinct. `closure-evaluator` verifies every detached RFC 8032 signature
inside `#![no_std]` WebAssembly.

## 1. External Custodians (2-of-3 Quorum — Domain `{CUSTODY_DOMAIN}`)

Each of the 3 external custodians generates or uses an offline Ed25519 keypair on
their own hardware:

```bash
openssl genpkey -algorithm Ed25519 -out custodian-private.pem
openssl pkey -in custodian-private.pem -pubout -out custodian-public.pem
shasum -a 256 custody-statement.json
cat custody-signing-payload.msg
openssl pkeyutl -sign -inkey custodian-private.pem -rawin \\
  -in custody-signing-payload.msg -out custodian.sig
```

Return **only** `custodian-public.pem` and `custodian.sig` (never `custodian-private.pem`).

## 2. Independent Human Reviewer (Domain `{REVIEW_DOMAIN}`)

After independently pulling the R5 bundle from `ghcr.io/jacobrsullivan/wasm-biotic`
and GitHub Releases, verifying `presentation.tlsn`, and running `./scripts/verify.sh`:

```bash
openssl genpkey -algorithm Ed25519 -out reviewer-private.pem
openssl pkey -in reviewer-private.pem -pubout -out reviewer-public.pem
shasum -a 256 review-statement.json
cat review-signing-payload.msg
openssl pkeyutl -sign -inkey reviewer-private.pem -rawin \\
  -in review-signing-payload.msg -out reviewer.sig
```

Return **only** `reviewer-public.pem` and `reviewer.sig`.
"""


def prepare_ceremony_packet(
    *,
    precommit_path: Path,
    live_exchange_path: Path,
    tls_witness_path: Path,
    registry_resolution_path: Path,
    graph_manifest_digest: str,
    native_tcb_digest: str,
    package_certifier_public_key_hex: str,
    out_dir: Path,
) -> dict[str, Path]:
    custody_stmt, review_stmt, notary_pk_hex = build_statements(
        precommit_path=precommit_path,
        live_exchange_path=live_exchange_path,
        tls_witness_path=tls_witness_path,
        registry_resolution_path=registry_resolution_path,
        graph_manifest_digest=graph_manifest_digest,
        native_tcb_digest=native_tcb_digest,
        package_certifier_public_key_hex=package_certifier_public_key_hex,
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    custody_stmt_bytes = canonical_json_bytes(custody_stmt)
    custody_stmt_digest = sha256_hex(custody_stmt_bytes)
    custody_msg = domain_separated_message(CUSTODY_DOMAIN, custody_stmt_digest)

    review_stmt_bytes = canonical_json_bytes(review_stmt)
    review_stmt_digest = sha256_hex(review_stmt_bytes)
    review_msg = domain_separated_message(REVIEW_DOMAIN, review_stmt_digest)

    unsigned_custody = {
        "custodian_public_keys_hex": [],
        "custody_independence": "external-multi-party",
        "rehearsal_only_not_release_authority": False,
        "schema": CUSTODY_SCHEMA,
        "signatures": [],
        "statement": custody_stmt,
        "statement_digest_hex": custody_stmt_digest,
    }
    unsigned_review = {
        "rehearsal_only_not_release_authority": False,
        "reviewer_independence": "external-independent-human",
        "reviewer_public_key_hex": None,
        "schema": REVIEW_SCHEMA,
        "signature_hex": None,
        "statement": review_stmt,
        "statement_digest_hex": review_stmt_digest,
        "verdict": "pending",
    }

    paths = {
        "custody_statement": out_dir / "custody-statement.json",
        "custody_payload": out_dir / "custody-signing-payload.msg",
        "custody_attestation": out_dir / "external-custody-attestation.json",
        "review_statement": out_dir / "review-statement.json",
        "review_payload": out_dir / "review-signing-payload.msg",
        "review_attestation": out_dir / "independent-review-attestation.json",
        "instructions": out_dir / "CEREMONY_INSTRUCTIONS.md",
    }
    paths["custody_statement"].write_bytes(custody_stmt_bytes)
    paths["custody_payload"].write_bytes(custody_msg)
    paths["custody_attestation"].write_bytes(canonical_json_bytes(unsigned_custody))
    paths["review_statement"].write_bytes(review_stmt_bytes)
    paths["review_payload"].write_bytes(review_msg)
    paths["review_attestation"].write_bytes(canonical_json_bytes(unsigned_review))
    paths["instructions"].write_text(
        render_ceremony_instructions(
            graph_manifest_digest=graph_manifest_digest,
            native_tcb_digest=native_tcb_digest,
            package_certifier_public_key_hex=package_certifier_public_key_hex,
            notary_public_key_hex=notary_pk_hex,
            custody_stmt_digest=custody_stmt_digest,
            review_stmt_digest=review_stmt_digest,
        ),
        encoding="utf-8",
    )
    return paths


def assemble_custody_attestation(
    *,
    custody_statement_path: Path,
    package_certifier_public_key_hex: str,
    tls_witness_public_key_hex: str,
    custodian_public_keys: list[str],
    signature_specs: list[str],
    rehearsal: bool,
    custody_independence: str = "external-multi-party",
) -> dict[str, Any]:
    openssl_bin = resolve_openssl()
    leaf_pk = validate_hex("package_certifier_public_key_hex", package_certifier_public_key_hex, 32)
    notary_pk = validate_hex("tls_witness_public_key_hex", tls_witness_public_key_hex, 32)
    if leaf_pk == notary_pk:
        raise CeremonyError("leaf certifier key collides with TLS witness signer key")

    if len(custodian_public_keys) != 3:
        raise CeremonyError("R5-C4 requires exactly 3 external custodian public keys")
    resolved_pks = sorted(
        load_ed25519_public_key_hex(openssl_bin, item) for item in custodian_public_keys
    )
    if len(set(resolved_pks)) != 3:
        raise CeremonyError("custodian public keys must be 3 distinct Ed25519 keys")
    for pk in resolved_pks:
        if pk in (leaf_pk, notary_pk):
            raise CeremonyError("custodian public key collides with leaf certifier or TLS witness")

    stmt = json.loads(custody_statement_path.read_text(encoding="utf-8"))
    stmt_bytes = canonical_json_bytes(stmt)
    stmt_digest = sha256_hex(stmt_bytes)
    msg = domain_separated_message(CUSTODY_DOMAIN, stmt_digest)

    signatures: list[dict[str, str]] = []
    seen_signers: set[str] = set()
    for spec in signature_specs:
        parts = spec.split(":", 2)
        if len(parts) != 3:
            raise CeremonyError(
                f"signature spec {spec!r} must use CUSTODIAN_ID:PUBKEY_OR_PATH:SIG_OR_PATH"
            )
        cid, pub_arg, sig_arg = parts
        if not cid.strip():
            raise CeremonyError("custodian_id must not be blank")
        pk = load_ed25519_public_key_hex(openssl_bin, pub_arg)
        if pk not in resolved_pks:
            raise CeremonyError(f"signer {cid} public key is not in the 3-custodian policy set")
        if pk in seen_signers:
            raise CeremonyError(f"duplicate signature from custodian key {pk}")
        sig_hex = load_signature_hex(sig_arg)
        if not verify_ed25519_openssl(openssl_bin, pk, msg, sig_hex):
            raise CeremonyError(f"Ed25519 signature verification failed for {cid}")
        seen_signers.add(pk)
        signatures.append(
            {
                "custodian_id": cid.strip(),
                "public_key_hex": pk,
                "signature_hex": sig_hex,
            }
        )

    if len(signatures) < 2:
        raise CeremonyError("R5-C4 assembly requires at least 2 valid custodian signatures (2-of-3)")
    signatures.sort(key=lambda item: item["public_key_hex"])
    return {
        "custodian_public_keys_hex": resolved_pks,
        "custody_independence": custody_independence,
        "rehearsal_only_not_release_authority": bool(rehearsal),
        "schema": CUSTODY_SCHEMA,
        "signatures": signatures,
        "statement": stmt,
        "statement_digest_hex": stmt_digest,
    }


def assemble_review_attestation(
    *,
    review_statement_path: Path,
    package_certifier_public_key_hex: str,
    tls_witness_public_key_hex: str,
    custodian_public_keys_hex: list[str],
    reviewer_public_key: str,
    signature: str,
    verdict: str,
    rehearsal: bool,
    reviewer_independence: str = "external-independent-human",
) -> dict[str, Any]:
    openssl_bin = resolve_openssl()
    if verdict not in ("approved", "rejected"):
        raise CeremonyError("assembled reviewer verdict must be 'approved' or 'rejected'")
    forbidden = {
        validate_hex("package_certifier_public_key_hex", package_certifier_public_key_hex, 32),
        validate_hex("tls_witness_public_key_hex", tls_witness_public_key_hex, 32),
        *(validate_hex("custodian_public_key_hex", k, 32) for k in custodian_public_keys_hex),
    }
    rev_pk = load_ed25519_public_key_hex(openssl_bin, reviewer_public_key)
    if rev_pk in forbidden:
        raise CeremonyError("independent reviewer public key collides with another R5 role key")
    sig_hex = load_signature_hex(signature)

    stmt = json.loads(review_statement_path.read_text(encoding="utf-8"))
    stmt_bytes = canonical_json_bytes(stmt)
    stmt_digest = sha256_hex(stmt_bytes)
    msg = domain_separated_message(REVIEW_DOMAIN, stmt_digest)
    if not verify_ed25519_openssl(openssl_bin, rev_pk, msg, sig_hex):
        raise CeremonyError("independent reviewer Ed25519 signature verification failed")

    return {
        "rehearsal_only_not_release_authority": bool(rehearsal),
        "reviewer_independence": reviewer_independence,
        "reviewer_public_key_hex": rev_pk,
        "schema": REVIEW_SCHEMA,
        "signature_hex": sig_hex,
        "statement": stmt,
        "statement_digest_hex": stmt_digest,
        "verdict": verdict,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    prep = sub.add_parser("prepare", help="Create unsigned R5 human ceremony packet")
    prep.add_argument("--precommit", required=True, type=Path)
    prep.add_argument("--live-provider-exchange", required=True, type=Path)
    prep.add_argument("--tls-provenance-witness", required=True, type=Path)
    prep.add_argument("--external-registry-resolution", required=True, type=Path)
    prep.add_argument("--graph-manifest-digest", required=True)
    prep.add_argument("--native-tcb-digest", required=True)
    prep.add_argument("--package-certifier-public-key-hex", required=True)
    prep.add_argument("--out-dir", required=True, type=Path)

    cust = sub.add_parser("assemble-custody", help="Verify and assemble 2-of-3 external custody JSON")
    cust.add_argument("--custody-statement", required=True, type=Path)
    cust.add_argument("--package-certifier-public-key-hex", required=True)
    cust.add_argument("--tls-witness-public-key-hex", required=True)
    cust.add_argument("--custodian-public-key", action="append", default=[], required=True)
    cust.add_argument("--signature", action="append", default=[], required=True)
    cust.add_argument("--rehearsal", action="store_true")
    cust.add_argument("--out", required=True, type=Path)

    rev = sub.add_parser("assemble-review", help="Verify and assemble independent reviewer JSON")
    rev.add_argument("--review-statement", required=True, type=Path)
    rev.add_argument("--package-certifier-public-key-hex", required=True)
    rev.add_argument("--tls-witness-public-key-hex", required=True)
    rev.add_argument("--custody-attestation", required=True, type=Path)
    rev.add_argument("--reviewer-public-key", required=True)
    rev.add_argument("--signature", required=True)
    rev.add_argument("--verdict", default="approved", choices=["approved", "rejected"])
    rev.add_argument("--rehearsal", action="store_true")
    rev.add_argument("--out", required=True, type=Path)
    return parser


def main() -> int:
    try:
        args = build_parser().parse_args()
        if args.command == "prepare":
            paths = prepare_ceremony_packet(
                precommit_path=args.precommit,
                live_exchange_path=args.live_provider_exchange,
                tls_witness_path=args.tls_provenance_witness,
                registry_resolution_path=args.external_registry_resolution,
                graph_manifest_digest=args.graph_manifest_digest,
                native_tcb_digest=args.native_tcb_digest,
                package_certifier_public_key_hex=args.package_certifier_public_key_hex,
                out_dir=args.out_dir,
            )
            for label, path in sorted(paths.items()):
                print(f"{label}={path}")
            return 0
        if args.command == "assemble-custody":
            att = assemble_custody_attestation(
                custody_statement_path=args.custody_statement,
                package_certifier_public_key_hex=args.package_certifier_public_key_hex,
                tls_witness_public_key_hex=args.tls_witness_public_key_hex,
                custodian_public_keys=args.custodian_public_key,
                signature_specs=args.signature,
                rehearsal=args.rehearsal,
            )
            payload = canonical_json_bytes(att)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(payload)
            print(f"custody_attestation_digest=sha256:{sha256_hex(payload)}")
            return 0

        custody_doc = json.loads(args.custody_attestation.read_text(encoding="utf-8"))
        att = assemble_review_attestation(
            review_statement_path=args.review_statement,
            package_certifier_public_key_hex=args.package_certifier_public_key_hex,
            tls_witness_public_key_hex=args.tls_witness_public_key_hex,
            custodian_public_keys_hex=custody_doc.get("custodian_public_keys_hex", []),
            reviewer_public_key=args.reviewer_public_key,
            signature=args.signature,
            verdict=args.verdict,
            rehearsal=args.rehearsal,
        )
        payload = canonical_json_bytes(att)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(payload)
        print(f"review_attestation_digest=sha256:{sha256_hex(payload)}")
        return 0
    except (CeremonyError, OSError, KeyError, ValueError) as err:
        print(f"r5-ceremony: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
