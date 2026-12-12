"""Streaming SHA-256 package hashing, detached manifest creation, and 5-step verification."""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.crypto_engine import (
    ALGORITHMS,
    DEFAULT_ALGORITHM,
    b64_decode,
    b64_encode,
    canonical_json_bytes,
    generate_keypair,
    sign_bytes,
    utc_now_iso,
    verify_bytes,
)
from core.revocation import DEFAULT_REVOCATION_PATH, is_revoked

CHUNK_SIZE = 65536


@dataclass
class VerificationResult:
    """Structured result from the 5-step PQC verification pipeline."""

    status: str  # AUTHENTIC | TAMPERED | REVOKED_KEY | INVALID_SIGNATURE
    title: str
    details: str
    expected_hash: str | None
    actual_hash: str | None
    algorithm: str | None
    key_id: str | None


def compute_sha256(file_path: str | Path) -> tuple[str, int]:
    """Compute streaming SHA-256 hex digest and byte size for a file."""
    path = Path(file_path)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _load_json(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


def sign_package(
    file_path: str | Path,
    private_key_path: str | Path,
    output_sig_path: str | Path | None = None,
) -> tuple[dict[str, Any], Path]:
    """Hash a package file, build signed_metadata, sign with ML-DSA, and save .pqsig.json."""
    pkg_path = Path(file_path)
    if not pkg_path.is_file():
        raise FileNotFoundError(f"Package file not found: {pkg_path}")

    key_data = _load_json(private_key_path)
    for field in ("key_id", "algorithm", "private_key_b64"):
        if not isinstance(key_data.get(field), str) or not key_data[field]:
            raise ValueError(f"Private key file missing required field '{field}'")

    algorithm = key_data["algorithm"]
    sk_bytes = b64_decode(key_data["private_key_b64"])
    sha256_hex, file_size = compute_sha256(pkg_path)

    signed_metadata = {
        "package_name": pkg_path.name,
        "file_size_bytes": file_size,
        "sha256_digest": sha256_hex,
        "algorithm": algorithm,
        "key_id": key_data["key_id"],
        "timestamp": utc_now_iso(),
    }
    signature_bytes = sign_bytes(algorithm, sk_bytes, canonical_json_bytes(signed_metadata))
    manifest = {
        "signed_metadata": signed_metadata,
        "signature_b64": b64_encode(signature_bytes),
    }

    sig_path = Path(output_sig_path) if output_sig_path else Path(f"{pkg_path}.pqsig.json")
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    sig_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest, sig_path


def _invalid(
    details: str,
    expected_hash: str | None = None,
    actual_hash: str | None = None,
    algorithm: str | None = None,
    key_id: str | None = None,
) -> VerificationResult:
    return VerificationResult(
        status="INVALID_SIGNATURE",
        title="Invalid Signature",
        details=details,
        expected_hash=expected_hash,
        actual_hash=actual_hash,
        algorithm=algorithm,
        key_id=key_id,
    )


def verify_package(
    file_path: str | Path,
    sig_path: str | Path,
    public_key_path: str | Path,
    revocation_path: str | Path = DEFAULT_REVOCATION_PATH,
) -> VerificationResult:
    """Execute the deterministic 5-step post-quantum verification pipeline."""
    # Step 1: Manifest & Key Parse
    try:
        manifest = _load_json(sig_path)
        pub_key = _load_json(public_key_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return _invalid(f"Malformed manifest or public key JSON: {exc}")

    meta = manifest.get("signed_metadata")
    sig_b64 = manifest.get("signature_b64")
    if not isinstance(meta, dict) or not isinstance(sig_b64, str):
        return _invalid("Manifest missing 'signed_metadata' object or 'signature_b64'")

    required_meta = ("package_name", "file_size_bytes", "sha256_digest", "algorithm", "key_id", "timestamp")
    for field in required_meta:
        if field not in meta or meta[field] in (None, ""):
            return _invalid(f"Manifest signed_metadata missing required field '{field}'")

    for field in ("key_id", "algorithm", "public_key_b64"):
        if not isinstance(pub_key.get(field), str) or not pub_key[field]:
            return _invalid(f"Public key missing required field '{field}'")

    expected_hash = meta.get("sha256_digest") if isinstance(meta.get("sha256_digest"), str) else None
    algorithm = meta.get("algorithm") if isinstance(meta.get("algorithm"), str) else None
    key_id = meta.get("key_id") if isinstance(meta.get("key_id"), str) else None

    if algorithm not in ALGORITHMS:
        return _invalid(f"Unsupported algorithm '{algorithm}'", expected_hash, None, algorithm, key_id)

    try:
        sig_bytes = b64_decode(sig_b64)
        pk_bytes = b64_decode(pub_key["public_key_b64"])
    except ValueError as exc:
        return _invalid(f"Invalid base64 in manifest or public key: {exc}", expected_hash, None, algorithm, key_id)

    # Step 2: Key Revocation Check
    try:
        rev_entry = is_revoked(key_id, revocation_path)
    except ValueError as exc:
        return _invalid(str(exc), expected_hash, None, algorithm, key_id)

    if rev_entry is not None:
        reason = rev_entry.get("reason", "No reason specified")
        return VerificationResult(
            status="REVOKED_KEY",
            title="Key Revoked",
            details=f"Signing key {key_id} has been revoked: {reason}",
            expected_hash=expected_hash,
            actual_hash=None,
            algorithm=algorithm,
            key_id=key_id,
        )

    # Step 3: Key Identity Match
    if pub_key["key_id"] != key_id:
        return _invalid(
            "Public key ID does not match signature manifest",
            expected_hash,
            None,
            algorithm,
            key_id,
        )
    if pub_key["algorithm"] != algorithm:
        return _invalid(
            "Public key algorithm does not match signature manifest",
            expected_hash,
            None,
            algorithm,
            key_id,
        )

    # Step 4: File Integrity Check (Tamper Detection)
    pkg_path = Path(file_path)
    if not pkg_path.is_file():
        return _invalid(f"Target package file not found: {pkg_path}", expected_hash, None, algorithm, key_id)

    actual_hash, _ = compute_sha256(pkg_path)
    if actual_hash != expected_hash:
        return VerificationResult(
            status="TAMPERED",
            title="Package Tampered",
            details="File contents modified after signing",
            expected_hash=expected_hash,
            actual_hash=actual_hash,
            algorithm=algorithm,
            key_id=key_id,
        )

    # Step 5: PQC Signature Verification
    canonical_bytes = canonical_json_bytes(meta)
    if not verify_bytes(algorithm, pk_bytes, canonical_bytes, sig_bytes):
        return _invalid(
            "Cryptographic signature invalid or manifest metadata altered",
            expected_hash,
            actual_hash,
            algorithm,
            key_id,
        )

    return VerificationResult(
        status="AUTHENTIC",
        title="Authentic Package",
        details="Package integrity and post-quantum signature verified",
        expected_hash=expected_hash,
        actual_hash=actual_hash,
        algorithm=algorithm,
        key_id=key_id,
    )


def create_sample_zip(path: str | Path) -> Path:
    """Create a deterministic sample package archive for demo/lab workflows."""
    zip_path = Path(path)
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", 'def main():\n    print("Hello from PQVerify Sample Package v1.0!")\n')
        zf.writestr("MANIFEST.txt", "PQVerify Demo Artifact v1.0\nSigned with NIST FIPS 204 ML-DSA\n")
        zf.writestr("assets/payload.bin", bytes(range(256)) * 4)
    return zip_path


def bootstrap_workspace(
    workspace_dir: str | Path = "workspace",
    revocation_file: str | Path = DEFAULT_REVOCATION_PATH,
    force: bool = False,
) -> dict[str, Path]:
    """Ensure demo keys, sample package, detached signature, and revocation registry exist."""
    ws = Path(workspace_dir)
    ws.mkdir(parents=True, exist_ok=True)
    priv_path = ws / "publisher_private.key.json"
    pub_path = ws / "publisher_public.key.json"
    zip_path = ws / "sample_app_v1.0.zip"
    sig_path = ws / "sample_app_v1.0.zip.pqsig.json"
    rev_path = Path(revocation_file)

    if force or not (priv_path.exists() and pub_path.exists()):
        generate_keypair(algorithm=DEFAULT_ALGORITHM, out_dir=ws)
    if force or not zip_path.exists():
        create_sample_zip(zip_path)
    if force or not sig_path.exists():
        sign_package(zip_path, priv_path, sig_path)
    if force or not rev_path.exists():
        rev_path.parent.mkdir(parents=True, exist_ok=True)
        rev_path.write_text(json.dumps({"revoked": []}, indent=2), encoding="utf-8")

    return {
        "workspace": ws,
        "priv": priv_path,
        "pub": pub_path,
        "zip": zip_path,
        "sig": sig_path,
        "rev": rev_path,
    }
