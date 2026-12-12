"""Pytest suite covering all 5 verification outcomes, tamper attacks, and key revocation."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from core.benchmarks import run_benchmarks
from core.crypto_engine import b64_decode, b64_encode, generate_keypair
from core.package_signer import sign_package, verify_package
from core.revocation import restore_key, revoke_key


def _make_sample_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "print('hello from PQVerify sample package')\n")
        zf.writestr("version.txt", "1.0.0\n")
    return path


@pytest.fixture()
def signed_env(tmp_path: Path) -> dict[str, Path]:
    keys_dir = tmp_path / "keys"
    revocation_path = keys_dir / "revoked_keys.json"
    _, _, priv_path, pub_path = generate_keypair(algorithm="ML-DSA-65", out_dir=tmp_path)
    pkg_path = _make_sample_zip(tmp_path / "sample_app_v1.0.zip")
    _, sig_path = sign_package(pkg_path, priv_path)
    return {
        "tmp": tmp_path,
        "priv": priv_path,
        "pub": pub_path,
        "pkg": pkg_path,
        "sig": sig_path,
        "rev": revocation_path,
    }


def test_valid_signature_authentic(signed_env: dict[str, Path]) -> None:
    res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert res.status == "AUTHENTIC"
    assert res.expected_hash == res.actual_hash
    assert res.algorithm == "ML-DSA-65"


def test_binary_tamper_detected(signed_env: dict[str, Path]) -> None:
    data = bytearray(signed_env["pkg"].read_bytes())
    mid = len(data) // 2
    data[mid] ^= 0x01
    signed_env["pkg"].write_bytes(bytes(data))

    res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert res.status == "TAMPERED"
    assert res.expected_hash != res.actual_hash


def test_signature_forgery_rejected(signed_env: dict[str, Path]) -> None:
    manifest = json.loads(signed_env["sig"].read_text(encoding="utf-8"))
    sig_bytes = bytearray(b64_decode(manifest["signature_b64"]))
    sig_bytes[10] ^= 0xFF
    manifest["signature_b64"] = b64_encode(bytes(sig_bytes))
    signed_env["sig"].write_text(json.dumps(manifest), encoding="utf-8")

    res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert res.status == "INVALID_SIGNATURE"


def test_metadata_spoofing_rejected(signed_env: dict[str, Path]) -> None:
    manifest = json.loads(signed_env["sig"].read_text(encoding="utf-8"))
    manifest["signed_metadata"]["timestamp"] = "2099-01-01T00:00:00Z"
    signed_env["sig"].write_text(json.dumps(manifest), encoding="utf-8")

    res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert res.status == "INVALID_SIGNATURE"


def test_wrong_public_key_rejected(signed_env: dict[str, Path]) -> None:
    other_dir = signed_env["tmp"] / "other"
    _, _, _, other_pub = generate_keypair(algorithm="ML-DSA-65", out_dir=other_dir)

    res = verify_package(signed_env["pkg"], signed_env["sig"], other_pub, signed_env["rev"])
    assert res.status == "INVALID_SIGNATURE"
    assert "does not match" in res.details


def test_malformed_manifest_rejected(signed_env: dict[str, Path]) -> None:
    signed_env["sig"].write_text("{not valid json", encoding="utf-8")
    res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert res.status == "INVALID_SIGNATURE"


def test_revoked_key_rejected_and_restored(signed_env: dict[str, Path]) -> None:
    pub_data = json.loads(signed_env["pub"].read_text(encoding="utf-8"))
    revoke_key(pub_data["key_id"], "Compromised CI runner", signed_env["rev"])

    rev_res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert rev_res.status == "REVOKED_KEY"

    assert restore_key(pub_data["key_id"], signed_env["rev"]) is True
    ok_res = verify_package(signed_env["pkg"], signed_env["sig"], signed_env["pub"], signed_env["rev"])
    assert ok_res.status == "AUTHENTIC"


@pytest.mark.parametrize("algo", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_all_ml_dsa_variants(tmp_path: Path, algo: str) -> None:
    _, _, priv_path, pub_path = generate_keypair(algorithm=algo, out_dir=tmp_path)
    pkg_path = _make_sample_zip(tmp_path / f"{algo}.zip")
    _, sig_path = sign_package(pkg_path, priv_path)
    res = verify_package(pkg_path, sig_path, pub_path, tmp_path / "revoked.json")
    assert res.status == "AUTHENTIC"
    assert res.algorithm == algo


def test_benchmarks_run() -> None:
    rows = run_benchmarks(iterations=1)
    assert [r["Algorithm"] for r in rows] == [
        "Ed25519",
        "RSA-2048",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    ]
    for row in rows:
        assert row["Public Key (Bytes)"] > 0
        assert row["Signature (Bytes)"] > 0
