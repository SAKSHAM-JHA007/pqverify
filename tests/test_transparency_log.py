from __future__ import annotations

import json
from pathlib import Path

from core.archive_inspector import evaluate_deployment_policy
from core.package_signer import VerificationResult
from core.transparency_log import append_log_entry, verify_ledger_integrity


def _result(
    status: str = "AUTHENTIC",
    algorithm: str = "ML-DSA-65",
) -> VerificationResult:
    return VerificationResult(
        status=status,
        title="Test result",
        details="Test details",
        expected_hash="a" * 64,
        actual_hash="a" * 64,
        algorithm=algorithm,
        key_id="test-key",
    )


def test_ledger_hash_chain_verifies_appended_entries(tmp_path: Path) -> None:
    ledger_path = tmp_path / "workspace" / "transparency_log.jsonl"

    first = append_log_entry(
        ledger_path, "VERIFY", "package.zip", "a" * 64, "key-1", "ML-DSA-65", "AUTHENTIC"
    )
    second = append_log_entry(
        ledger_path, "AUDIT", "other.zip", "b" * 64, "key-2", "ML-DSA-87", "POLICY_BLOCKED"
    )

    is_valid, total_entries, error = verify_ledger_integrity(ledger_path)

    assert first["index"] == 0
    assert first["prev_hash"] == "0" * 64
    assert second["index"] == 1
    assert second["prev_hash"] == first["entry_hash"]
    assert second["entry_hash"] != second["prev_hash"]
    assert (is_valid, total_entries, error) == (True, 2, "")


def test_ledger_tampering_is_detected_and_prevents_appends(tmp_path: Path) -> None:
    ledger_path = tmp_path / "transparency.jsonl"
    append_log_entry(
        ledger_path, "VERIFY", "package.zip", "a" * 64, "key-1", "ML-DSA-65", "AUTHENTIC"
    )
    entry = json.loads(ledger_path.read_text(encoding="utf-8"))
    entry["package_name"] = "tampered.zip"
    ledger_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")

    is_valid, total_entries, error = verify_ledger_integrity(ledger_path)

    assert is_valid is False
    assert total_entries == 1
    assert "Entry hash mismatch" in error


def test_deployment_policy_enforces_signature_level_and_archive_alerts() -> None:
    clean_report = {"alerts": []}
    passed, violations = evaluate_deployment_policy(_result(), clean_report)
    assert passed is True
    assert violations == []

    passed, violations = evaluate_deployment_policy(
        _result(algorithm="ML-DSA-44"),
        {
            "alerts": [
                "Suspicious executable/script (.sh): payload.sh",
                "ZIP-Slip/path traversal: ../evil.txt",
            ]
        },
    )

    assert passed is False
    assert any("NIST Level 2" in violation for violation in violations)
    assert any("Executable/script payload blocked" in violation for violation in violations)
    assert any("Path traversal blocked" in violation for violation in violations)

    passed, violations = evaluate_deployment_policy(
        _result(status="TAMPERED"),
        clean_report,
        block_executables=False,
        block_traversal=False,
    )
    assert passed is False
    assert any("not AUTHENTIC" in violation for violation in violations)
