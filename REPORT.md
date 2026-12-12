# PQVerify — Descriptive Technical Report

## 1. Executive Summary

**PQVerify** is a deterministic Post-Quantum Cryptography (PQC) software package signing and verification system built around **NIST FIPS 204 ML-DSA** (formerly CRYSTALS-Dilithium). It enables software publishers to cryptographically sign release artifacts (`.zip`, `.tar.gz`, `.exe`, `.whl`, or any binary file) into detached `.pqsig.json` manifests and lets recipients verify both file integrity and quantum-resistant publisher authenticity before installation.

To avoid native C-toolchain compilation hurdles across platforms, PQVerify pairs pure-Python `dilithium-py` (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) for post-quantum signatures with `cryptography` (`Ed25519`, `RSA-2048`) as classical baselines in its benchmark suite.

---

## 2. Motivation & Threat Model

Classical asymmetric signature algorithms widely used in software distribution (`RSA-2048`, `ECDSA`, `Ed25519`) derive their security from integer factorization or discrete logarithms, both of which are vulnerable to Shor's algorithm on a fault-tolerant quantum computer. Software supply chains face three immediate integrity and authenticity threats:

1. **Binary Tampering:** Modifying even a single bit of a distributed package after signing.
2. **Signature Forgery & Key Substitution:** Fabricating signatures or substituting an untrusted public key.
3. **Manifest Metadata Spoofing:** Altering package metadata (e.g., `package_name`, `timestamp`, `sha256_digest`) without invalidating a naive hash-only check.
4. **Compromised Key Persistence:** Continuing to trust artifacts signed by a key after a build server or publisher key has been compromised.

PQVerify addresses these threats by binding a streaming `SHA-256` file digest inside a canonically serialized metadata block signed under NIST FIPS 204 ML-DSA, paired with an explicit key-revocation check.

---

## 3. System Architecture & Module Breakdown

All three user interfaces share a single core engine under `core/`:

```text
pqverify/
├── core/
│   ├── crypto_engine.py    # ML-DSA-44/65/87 keygen, sign, verify, key_id, canonical JSON & Base64 helpers
│   ├── package_signer.py   # Streaming SHA-256, .pqsig.json generation, 5-step verifier, workspace bootstrap
│   ├── revocation.py       # JSON-backed revocation registry (keys/revoked_keys.json)
│   └── benchmarks.py       # In-memory Ed25519, RSA-2048, and ML-DSA-44/65/87 timing & size benchmarks
├── cli.py                  # Typer + Rich CLI (keygen, sign, verify, batch-verify, revoke-key, restore-key)
├── desktop_app.py          # Native 5-tab Tkinter desktop application (launched directly or via PQVerify.bat)
├── app.py                  # 5-tab Streamlit web dashboard with Plotly charts and Tamper Attack Lab
├── launcher.py             # Standalone PyInstaller-friendly launcher for the Streamlit app
├── pqverify-cli.spec       # PyInstaller spec bundling cli.py and dilithium_py
├── PQVerify.bat            # Windows double-click launcher for desktop_app.py
└── tests/
    └── test_verification.py # Pytest suite covering all verification outcomes, variants, and benchmarks
```

### Core Responsibilities

- **`core/crypto_engine.py`**: Maps `"ML-DSA-44"`, `"ML-DSA-65"` (default), and `"ML-DSA-87"` to `dilithium_py.ml_dsa`. Derives a 16-character hexadecimal `key_id` (`hashlib.sha256(public_key_bytes).hexdigest()[:16]`), enforces strict ASCII Base64 validation (`b64_decode`), and performs deterministic JSON serialization (`json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")`).
- **`core/package_signer.py`**: Computes `SHA-256` in `65536`-byte chunks (`compute_sha256`) so large binaries do not exhaust memory. Produces `<package>.pqsig.json`, executes the 5-step `verify_package()` pipeline returning a structured `VerificationResult` dataclass, and provides `bootstrap_workspace()` to seed demo keys (`workspace/publisher_private.key.json`, `workspace/publisher_public.key.json`), `workspace/sample_app_v1.0.zip`, its detached signature, and `keys/revoked_keys.json`.
- **`core/revocation.py`**: Manages `keys/revoked_keys.json` via `list_revoked`, `is_revoked`, `revoke_key`, and `restore_key`, validating schema integrity on load.
- **`core/benchmarks.py`**: Benchmarks `Ed25519`, `RSA-2048` (PSS + SHA-256), and `ML-DSA-44/65/87` in memory across configurable iterations (`iterations=5` by default).

---

## 4. Data Schemas & Canonical Serialization

### 4.1 Key Files (`*.key.json`)

- **Public Key (`publisher_public.key.json`)**: `key_id`, `algorithm`, `created_at` (UTC ISO-8601 `Z`), and `public_key_b64`.
- **Private Key (`publisher_private.key.json`)**: Extends the public record with `private_key_b64`.

### 4.2 Detached Signature Manifest (`<filename>.pqsig.json`)

```json
{
  "signed_metadata": {
    "package_name": "sample_app_v1.0.zip",
    "file_size_bytes": 1234,
    "sha256_digest": "<64-char lowercase hex>",
    "algorithm": "ML-DSA-65",
    "key_id": "<16-char hex key_id>",
    "timestamp": "2026-12-12T00:00:00Z"
  },
  "signature_b64": "<base64 ML-DSA signature>"
}
```

Both `sign_package()` and `verify_package()` serialize `signed_metadata` with sorted keys and compact separators (`(",", ":")`) before signing or verifying, ensuring any alteration to metadata fields invalidates the signature.

### 4.3 Revocation Registry (`keys/revoked_keys.json`)

Stores `{"revoked": [{"key_id": "...", "reason": "...", "revoked_at": "..."}]}`.

---

## 5. Deterministic 5-Step Verification Pipeline

`verify_package()` in `core/package_signer.py` executes five ordered checks and returns `VerificationResult(status, title, details, expected_hash, actual_hash, algorithm, key_id)`:

1. **Manifest & Key Parse:** Loads and validates JSON structure, required `signed_metadata` fields (`package_name`, `file_size_bytes`, `sha256_digest`, `algorithm`, `key_id`, `timestamp`), required public key fields (`key_id`, `algorithm`, `public_key_b64`), supported algorithm membership, and Base64 decoding. Failure yields **`INVALID_SIGNATURE`**.
2. **Key Revocation Check:** Queries `revoked_keys.json` for `key_id`. Match yields **`REVOKED_KEY`** before trusting the artifact.
3. **Key Identity Match:** Confirms `public_key["key_id"] == manifest["signed_metadata"]["key_id"]` and matching `algorithm`. Mismatch yields **`INVALID_SIGNATURE`**.
4. **File Integrity Check (Tamper Detection):** Streams the target package file in 64 KiB chunks to compute `actual_hash` (`SHA-256`). If `actual_hash != expected_hash`, returns **`TAMPERED`**.
5. **PQC Signature Verification:** Re-serializes `signed_metadata` canonically and runs `ML-DSA` verification against `pk_bytes` and `sig_bytes`. Failure returns **`INVALID_SIGNATURE`**; success returns **`AUTHENTIC`**.

---

## 6. Interfaces & Interactive Capabilities

| Interface | Entrypoint | Key Capabilities |
|---|---|---|
| **Native Desktop App** | `desktop_app.py` / `PQVerify.bat` | 5-tab Tkinter UI (`Publisher`, `Verifier & Tamper Lab`, `Batch Verification`, `Benchmarks`, `Key Revocation`) with zero browser dependency. |
| **Web Dashboard** | `app.py` (`streamlit run app.py`) | 5-tab Streamlit UI with auto-bootstrapped `./workspace`, Plotly size & latency visualizations, and one-click Tamper Attack simulations. |
| **Command-Line Tool** | `cli.py` | Typer + Rich commands: `keygen`, `sign`, `verify`, `batch-verify`, `revoke-key`, `restore-key`, returning non-zero exit codes on verification failure. |

### Interactive Tamper Attack Lab

Both `app.py` and `desktop_app.py` execute three non-destructive attack simulations on temporary copies of the demo package:
- **Binary Tamper Attack:** Flips 1 bit (`^ 0x01`) at the midpoint of the `.zip` payload $\rightarrow$ `TAMPERED`.
- **Signature Forgery Attack:** Corrupts 1 byte (`^ 0xFF`) in the decoded signature $\rightarrow$ `INVALID_SIGNATURE`.
- **Metadata Spoofing Attack:** Mutates `signed_metadata["timestamp"]` without re-signing $\rightarrow$ `INVALID_SIGNATURE`.

---

## 7. Observed Benchmark Results (Classical vs. Post-Quantum)

Measured via `core.benchmarks.run_benchmarks(iterations=5)` on Python 3.14.7 (Windows):

| Algorithm | Type | KeyGen (ms) | Sign (ms) | Verify (ms) | Public Key (Bytes) | Private Key (Bytes) | Signature (Bytes) |
|---|---|---:|---:|---:|---:|---:|---:|
| **Ed25519** | Classical | 0.66 | 0.10 | 0.19 | 32 | 32 | 64 |
| **RSA-2048** | Classical | 81.30 | 1.34 | 0.06 | 294 | 1,217 | 256 |
| **ML-DSA-44** | Post-Quantum | 10.16 | 104.52 | 15.10 | 1,312 | 2,560 | 2,420 |
| **ML-DSA-65** | Post-Quantum | 21.60 | 110.78 | 23.81 | 1,952 | 4,032 | 3,309 |
| **ML-DSA-87** | Post-Quantum | 32.77 | 283.33 | 38.53 | 2,592 | 4,896 | 4,627 |

**Takeaway:** Pure-Python ML-DSA produces larger keys and signatures (e.g., 1,952 B public key and 3,309 B signature for `ML-DSA-65`) and ~15–39 ms verification latency per manifest—well within practical bounds for software release artifacts, while remaining immune to Shor's algorithm.

---

## 8. Verification & Test Coverage

The test suite in `tests/test_verification.py` verifies 11 cases (`pytest -v` — 11/11 passing):

- `test_valid_signature_authentic` (`AUTHENTIC`)
- `test_binary_tamper_detected` (`TAMPERED`)
- `test_signature_forgery_rejected` (`INVALID_SIGNATURE`)
- `test_metadata_spoofing_rejected` (`INVALID_SIGNATURE`)
- `test_wrong_public_key_rejected` (`INVALID_SIGNATURE`)
- `test_malformed_manifest_rejected` (`INVALID_SIGNATURE`)
- `test_revoked_key_rejected_and_restored` (`REVOKED_KEY` $\rightarrow$ `AUTHENTIC` after restore)
- `test_all_ml_dsa_variants` (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- `test_benchmarks_run` (all 5 benchmarked algorithms produce positive key/signature sizes)
