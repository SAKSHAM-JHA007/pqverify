from __future__ import annotations

import zipfile
from pathlib import Path

from core.archive_inspector import (
    compare_archives,
    generate_audit_certificate_html,
    inspect_archive,
)
from core.package_signer import VerificationResult


def _make_zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


def test_clean_archive_inspection_and_merkle_determinism(tmp_path: Path) -> None:
    first = _make_zip(
        tmp_path / "first.zip",
        {"b.txt": b"two", "a.txt": b"one"},
    )
    second = _make_zip(
        tmp_path / "second.zip",
        {"a.txt": b"one", "b.txt": b"two"},
    )

    first_report = inspect_archive(first)
    second_report = inspect_archive(second)

    assert first_report["corrupted"] is False
    assert first_report["archive_type"] == "zip"
    assert len(first_report["files"]) == 2
    assert first_report["merkle_root"] == second_report["merkle_root"]
    assert first_report["package_sha256"]
    assert first_report["files"][0]["path"] == "a.txt"


def test_zip_slip_and_suspicious_executable_detection(tmp_path: Path) -> None:
    archive_path = _make_zip(
        tmp_path / "risky.zip",
        {"../escape.exe": b"MZ", "scripts/start.sh": b"#!/bin/sh", ".secret": b"x"},
    )

    report = inspect_archive(archive_path)
    alert_text = "\n".join(report["alerts"])

    assert "ZIP-Slip/path traversal" in alert_text
    assert "Suspicious executable/script (.exe)" in alert_text
    assert "Suspicious executable/script (.sh)" in alert_text
    assert "Hidden dotfile" in alert_text


def test_multi_file_archive_diff_pinpoints_changes(tmp_path: Path) -> None:
    baseline = _make_zip(
        tmp_path / "baseline.zip",
        {
            "kept.txt": b"same",
            "modified.txt": b"before",
            "deleted.txt": b"remove me",
        },
    )
    suspect = _make_zip(
        tmp_path / "suspect.zip",
        {
            "kept.txt": b"same",
            "modified.txt": b"after",
            "injected.txt": b"new file",
        },
    )

    differences = {
        item["path"]: item
        for item in compare_archives(baseline, suspect)
    }

    assert differences["modified.txt"]["status"] == "MODIFIED"
    assert differences["modified.txt"]["before_sha256"]
    assert differences["modified.txt"]["after_sha256"]
    assert differences["injected.txt"]["status"] == "INJECTED"
    assert differences["injected.txt"]["before_sha256"] is None
    assert differences["deleted.txt"]["status"] == "DELETED"
    assert differences["deleted.txt"]["after_sha256"] is None


def test_html_audit_certificate_generation(tmp_path: Path) -> None:
    package = _make_zip(tmp_path / "demo.zip", {"main.py": b"print('ok')\n"})
    report = inspect_archive(package)
    result = VerificationResult(
        status="AUTHENTIC",
        title="Authentic Package",
        details="Package integrity and post-quantum signature verified",
        expected_hash="a" * 64,
        actual_hash="a" * 64,
        algorithm="ML-DSA-65",
        key_id="test-key",
    )

    certificate = generate_audit_certificate_html(result, report)

    assert "<!DOCTYPE html>" in certificate
    assert "AUTHENTIC" in certificate
    assert "main.py" in certificate
    assert "ML-DSA-65" in certificate
    assert report["merkle_root"] in certificate
