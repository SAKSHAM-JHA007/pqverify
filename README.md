# PQVerify — Post-Quantum Software Package Verification System

PQVerify enables software publishers to sign release packages (`.zip`, `.tar.gz`, `.exe`, `.whl`, or any binary) with **NIST FIPS 204 ML-DSA** (formerly CRYSTALS-Dilithium) signatures and lets recipients deterministically verify file integrity and post-quantum authenticity before installation.

See [REPORT.md](REPORT.md) for the full descriptive technical report covering architecture, threat model, schemas, 5-step verification pipeline, and benchmark results.

## Why Post-Quantum Cryptography?

Classical signature schemes such as **RSA-2048** and **Ed25519** rely on integer factorization and elliptic-curve discrete logarithms, which a sufficiently large fault-tolerant quantum computer running Shor's algorithm can break. **ML-DSA** is lattice-based (Module Learning With Errors / Short Integer Solution) and standardized by NIST in **FIPS 204** to protect software supply chains against quantum-era forgery.

## Project Structure

```text
pqverify/
├── README.md
├── requirements.txt
├── PQVerify.bat               # Double-click Windows launcher for the native Tkinter desktop app
├── desktop_app.py             # Native 5-tab Tkinter desktop application (no browser needed)
├── app.py                     # Streamlit 5-tab dashboard (auto-bootstraps ./workspace)
├── cli.py                     # Typer CLI (keygen, sign, verify, batch-verify, revoke-key, restore-key)
├── core/
│   ├── __init__.py
│   ├── crypto_engine.py       # ML-DSA-44/65/87 keygen, sign, verify, canonical JSON & Base64 helpers
│   ├── package_signer.py      # Streaming SHA-256, .pqsig.json creation, 5-step verifier
│   ├── revocation.py          # JSON-backed revocation registry (keys/revoked_keys.json)
│   └── benchmarks.py          # Ed25519, RSA-2048, and ML-DSA-44/65/87 timing & size benchmarks
└── tests/
    └── test_verification.py   # Pytest verification & tamper-attack test suite
```

## Quickstart

```bash
cd pqverify
pip install -r requirements.txt
```

### Run the Native Desktop App (Recommended on Windows)

Double-click **`PQVerify.bat`**, or run:

```bash
python desktop_app.py
```

### Run the Streamlit Web Dashboard

```bash
streamlit run app.py
```

On first launch, `app.py` automatically creates `./workspace/sample_app_v1.0.zip`, demo ML-DSA-65 keys, and `sample_app_v1.0.zip.pqsig.json` so all 5 tabs work immediately.

### CLI Usage

```bash
# 1. Generate ML-DSA-65 keypair
python cli.py keygen --algo ML-DSA-65 --out-dir ./workspace

# 2. Sign a package
python cli.py sign --file ./workspace/sample_app_v1.0.zip --key ./workspace/publisher_private.key.json

# 3. Verify a package
python cli.py verify --file ./workspace/sample_app_v1.0.zip --sig ./workspace/sample_app_v1.0.zip.pqsig.json --pub ./workspace/publisher_public.key.json

# 4. Batch-verify all *.pqsig.json manifests in a directory
python cli.py batch-verify --dir ./workspace --pub ./workspace/publisher_public.key.json

# 5. Revoke or restore a key
python cli.py revoke-key --key-id <key_id> --reason "Compromised key"
python cli.py restore-key --key-id <key_id>
```

### Run Tests

```bash
pytest -v
```
