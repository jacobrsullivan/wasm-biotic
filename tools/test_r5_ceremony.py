#!/usr/bin/env python3
"""Unit tests for tools/r5-ceremony.py multi-party Ed25519 custody & review ceremony."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


def load_module():
    path = Path(__file__).resolve().parent / "r5-ceremony.py"
    spec = importlib.util.spec_from_file_location("r5_ceremony", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cer = load_module()


def gen_keypair(openssl_bin: str, directory: Path, name: str) -> tuple[Path, Path, str]:
    priv = directory / f"{name}-priv.pem"
    pub = directory / f"{name}-pub.pem"
    subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "Ed25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    pub_hex = cer.load_ed25519_public_key_hex(openssl_bin, str(pub))
    return priv, pub, pub_hex


def sign_msg(openssl_bin: str, priv_pem: Path, msg_path: Path, out_sig: Path) -> None:
    subprocess.run(
        [
            openssl_bin,
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv_pem),
            "-rawin",
            "-in",
            str(msg_path),
            "-out",
            str(out_sig),
        ],
        check=True,
        capture_output=True,
    )


class R5CeremonyTests(unittest.TestCase):
    def test_prepare_and_assemble_enforces_six_key_separation_and_rehearsal_flag(self) -> None:
        openssl_bin = cer.resolve_openssl()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keys_dir = root / "ephemeral-keys"
            keys_dir.mkdir()
            _, _, leaf_hex = gen_keypair(openssl_bin, keys_dir, "leaf")
            _, _, notary_hex = gen_keypair(openssl_bin, keys_dir, "notary")
            c1_priv, c1_pub, _ = gen_keypair(openssl_bin, keys_dir, "c1")
            _, c2_pub, _ = gen_keypair(openssl_bin, keys_dir, "c2")
            c3_priv, c3_pub, c3_hex = gen_keypair(openssl_bin, keys_dir, "c3")
            rev_priv, rev_pub, _ = gen_keypair(openssl_bin, keys_dir, "rev")

            precommit = root / "precommit.json"
            live = root / "live.json"
            tls = root / "tls.json"
            reg = root / "reg.json"
            precommit.write_bytes(b'{"schema":"precommit"}')
            live.write_bytes(b'{"schema":"live"}')
            tls.write_text(
                json.dumps({"witness_signer_public_key_hex": notary_hex}),
                encoding="utf-8",
            )
            reg.write_bytes(b'{"schema":"reg"}')

            out_dir = root / "packet"
            paths = cer.prepare_ceremony_packet(
                precommit_path=precommit,
                live_exchange_path=live,
                tls_witness_path=tls,
                registry_resolution_path=reg,
                graph_manifest_digest="a" * 64,
                native_tcb_digest="b" * 64,
                package_certifier_public_key_hex=leaf_hex,
                out_dir=out_dir,
            )
            unsigned_custody = json.loads(paths["custody_attestation"].read_text(encoding="utf-8"))
            self.assertEqual(unsigned_custody["signatures"], [])
            self.assertFalse(unsigned_custody["rehearsal_only_not_release_authority"])

            c1_sig = keys_dir / "c1.sig"
            c3_sig = keys_dir / "c3.sig"
            sign_msg(openssl_bin, c1_priv, paths["custody_payload"], c1_sig)
            sign_msg(openssl_bin, c3_priv, paths["custody_payload"], c3_sig)

            rehearsal_custody = cer.assemble_custody_attestation(
                custody_statement_path=paths["custody_statement"],
                package_certifier_public_key_hex=leaf_hex,
                tls_witness_public_key_hex=notary_hex,
                custodian_public_keys=[str(c1_pub), str(c2_pub), str(c3_pub)],
                signature_specs=[
                    f"custodian-1:{c1_pub}:{c1_sig}",
                    f"custodian-3:{c3_pub}:{c3_sig}",
                ],
                rehearsal=True,
            )
            self.assertTrue(rehearsal_custody["rehearsal_only_not_release_authority"])
            self.assertEqual(len(rehearsal_custody["signatures"]), 2)

            rev_sig = keys_dir / "rev.sig"
            sign_msg(openssl_bin, rev_priv, paths["review_payload"], rev_sig)
            rehearsal_review = cer.assemble_review_attestation(
                review_statement_path=paths["review_statement"],
                package_certifier_public_key_hex=leaf_hex,
                tls_witness_public_key_hex=notary_hex,
                custodian_public_keys_hex=rehearsal_custody["custodian_public_keys_hex"],
                reviewer_public_key=str(rev_pub),
                signature=str(rev_sig),
                verdict="approved",
                rehearsal=True,
            )
            self.assertTrue(rehearsal_review["rehearsal_only_not_release_authority"])
            self.assertEqual(rehearsal_review["verdict"], "approved")

            # Reviewer colliding with custodian-3 must fail closed
            c3_rev_sig = keys_dir / "c3-as-rev.sig"
            sign_msg(openssl_bin, c3_priv, paths["review_payload"], c3_rev_sig)
            with self.assertRaises(cer.CeremonyError):
                cer.assemble_review_attestation(
                    review_statement_path=paths["review_statement"],
                    package_certifier_public_key_hex=leaf_hex,
                    tls_witness_public_key_hex=notary_hex,
                    custodian_public_keys_hex=rehearsal_custody["custodian_public_keys_hex"],
                    reviewer_public_key=c3_hex,
                    signature=str(c3_rev_sig),
                    verdict="approved",
                    rehearsal=True,
                )

            # Wrong payload signature must fail closed
            with self.assertRaises(cer.CeremonyError):
                cer.assemble_review_attestation(
                    review_statement_path=paths["review_statement"],
                    package_certifier_public_key_hex=leaf_hex,
                    tls_witness_public_key_hex=notary_hex,
                    custodian_public_keys_hex=rehearsal_custody["custodian_public_keys_hex"],
                    reviewer_public_key=str(rev_pub),
                    signature=str(c1_sig),
                    verdict="approved",
                    rehearsal=True,
                )


if __name__ == "__main__":
    unittest.main()
