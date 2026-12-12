"""ML-DSA (FIPS 204) post-quantum cryptographic engine and serialization helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

ALGORITHMS = {
    "ML-DSA-44": ML_DSA_44,
    "ML-DSA-65": ML_DSA_65,
    "ML-DSA-87": ML_DSA_87,
}
DEFAULT_ALGORITHM = "ML-DSA-65"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 Z format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def derive_key_id(public_key_bytes: bytes) -> str:
    """Derive 16-char hex key_id from raw public key bytes."""
    return hashlib.sha256(public_key_bytes).hexdigest()[:16]


def b64_encode(data: bytes) -> str:
    """Encode raw bytes to ASCII base64 string."""
    return base64.b64encode(data).decode("ascii")


def b64_decode(encoded: str) -> bytes:
    """Decode strict base64 string to raw bytes."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("Base64 value must be a non-empty string")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("Invalid base64 encoding") from exc


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dict deterministically for signing and verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _get_scheme(algorithm: str):
    scheme = ALGORITHMS.get(algorithm)
    if scheme is None:
        supported = ", ".join(ALGORITHMS.keys())
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Expected one of: {supported}")
    return scheme


def sign_bytes(algorithm: str, secret_key_bytes: bytes, message: bytes) -> bytes:
    """Sign message bytes with the specified ML-DSA variant."""
    return _get_scheme(algorithm).sign(secret_key_bytes, message)


def verify_bytes(
    algorithm: str, public_key_bytes: bytes, message: bytes, signature_bytes: bytes
) -> bool:
    """Verify an ML-DSA signature; return False on cryptographic/format failure."""
    scheme = _get_scheme(algorithm)
    try:
        return bool(scheme.verify(public_key_bytes, message, signature_bytes))
    except Exception:
        return False


def generate_keypair(
    algorithm: str = DEFAULT_ALGORITHM,
    out_dir: str | Path = "workspace",
) -> tuple[dict[str, Any], dict[str, Any], Path, Path]:
    """Generate an ML-DSA keypair and save private/public JSON key files."""
    scheme = _get_scheme(algorithm)
    pk_bytes, sk_bytes = scheme.keygen()
    key_id = derive_key_id(pk_bytes)
    created_at = utc_now_iso()
    pk_b64 = b64_encode(pk_bytes)

    public_record = {
        "key_id": key_id,
        "algorithm": algorithm,
        "created_at": created_at,
        "public_key_b64": pk_b64,
    }
    private_record = {
        **public_record,
        "private_key_b64": b64_encode(sk_bytes),
    }

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    private_path = target_dir / "publisher_private.key.json"
    public_path = target_dir / "publisher_public.key.json"

    private_path.write_text(json.dumps(private_record, indent=2), encoding="utf-8")
    public_path.write_text(json.dumps(public_record, indent=2), encoding="utf-8")
    return private_record, public_record, private_path, public_path
