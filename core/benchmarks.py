"""Classical (Ed25519, RSA-2048) vs. Post-Quantum (ML-DSA) benchmark suite."""

from __future__ import annotations

import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from core.crypto_engine import ALGORITHMS

BENCHMARK_PAYLOAD = b"PQVerify benchmark payload for package manifest canonicalization v1.0"


def _bench_ed25519(iterations: int) -> dict[str, Any]:
    kg_times, sign_times, ver_times = [], [], []
    pk_size = sk_size = sig_size = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        sk = ed25519.Ed25519PrivateKey.generate()
        pk = sk.public_key()
        kg_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        sig = sk.sign(BENCHMARK_PAYLOAD)
        sign_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        pk.verify(sig, BENCHMARK_PAYLOAD)
        ver_times.append((time.perf_counter() - t0) * 1000)

        pk_size = len(pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        sk_size = len(
            sk.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )
        sig_size = len(sig)

    return {
        "Algorithm": "Ed25519",
        "Type": "Classical",
        "KeyGen (ms)": round(sum(kg_times) / iterations, 2),
        "Sign (ms)": round(sum(sign_times) / iterations, 2),
        "Verify (ms)": round(sum(ver_times) / iterations, 2),
        "Public Key (Bytes)": pk_size,
        "Private Key (Bytes)": sk_size,
        "Signature (Bytes)": sig_size,
    }


def _bench_rsa2048(iterations: int) -> dict[str, Any]:
    kg_times, sign_times, ver_times = [], [], []
    pk_size = sk_size = sig_size = 0
    pss_pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    for _ in range(iterations):
        t0 = time.perf_counter()
        sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pk = sk.public_key()
        kg_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        sig = sk.sign(BENCHMARK_PAYLOAD, pss_pad, hashes.SHA256())
        sign_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        pk.verify(sig, BENCHMARK_PAYLOAD, pss_pad, hashes.SHA256())
        ver_times.append((time.perf_counter() - t0) * 1000)

        pk_size = len(
            pk.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        sk_size = len(
            sk.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        sig_size = len(sig)

    return {
        "Algorithm": "RSA-2048",
        "Type": "Classical",
        "KeyGen (ms)": round(sum(kg_times) / iterations, 2),
        "Sign (ms)": round(sum(sign_times) / iterations, 2),
        "Verify (ms)": round(sum(ver_times) / iterations, 2),
        "Public Key (Bytes)": pk_size,
        "Private Key (Bytes)": sk_size,
        "Signature (Bytes)": sig_size,
    }


def _bench_ml_dsa(name: str, scheme: Any, iterations: int) -> dict[str, Any]:
    kg_times, sign_times, ver_times = [], [], []
    pk_size = sk_size = sig_size = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        pk, sk = scheme.keygen()
        kg_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        sig = scheme.sign(sk, BENCHMARK_PAYLOAD)
        sign_times.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        ok = scheme.verify(pk, BENCHMARK_PAYLOAD, sig)
        ver_times.append((time.perf_counter() - t0) * 1000)
        if not ok:
            raise RuntimeError(f"Benchmark verification failed for {name}")

        pk_size, sk_size, sig_size = len(pk), len(sk), len(sig)

    return {
        "Algorithm": name,
        "Type": "Post-Quantum",
        "KeyGen (ms)": round(sum(kg_times) / iterations, 2),
        "Sign (ms)": round(sum(sign_times) / iterations, 2),
        "Verify (ms)": round(sum(ver_times) / iterations, 2),
        "Public Key (Bytes)": pk_size,
        "Private Key (Bytes)": sk_size,
        "Signature (Bytes)": sig_size,
    }


def run_benchmarks(iterations: int = 5) -> list[dict[str, Any]]:
    """Run in-memory benchmarks across Ed25519, RSA-2048, and ML-DSA-44/65/87."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    rows = [
        _bench_ed25519(iterations),
        _bench_rsa2048(iterations),
    ]
    for name, scheme in ALGORITHMS.items():
        rows.append(_bench_ml_dsa(name, scheme, iterations))
    return rows
