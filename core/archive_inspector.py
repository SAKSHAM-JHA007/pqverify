"""In-memory archive inspection and file-level tamper comparison utilities."""

from __future__ import annotations

import hashlib
import html
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from core.package_signer import VerificationResult


SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".so", ".bat", ".cmd", ".ps1", ".sh", ".vbs",
}


@dataclass(frozen=True)
class FileManifestEntry:
    path: str
    size: int
    sha256: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _merkle_root(file_entries: list[dict]) -> str:
    leaves = sorted(entry["sha256"] for entry in file_entries)
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = [bytes.fromhex(leaf) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[index] + level[index + 1]).digest()
            for index in range(0, len(level), 2)
        ]
    return level[0].hex()


def _security_alerts(path: str) -> list[str]:
    alerts: list[str] = []
    normalized = path.replace("\\", "/")
    parts = normalized.split("/")

    if normalized.startswith("/") or normalized.startswith("//"):
        alerts.append(f"ZIP-Slip/absolute path: {path}")
    if ".." in parts:
        alerts.append(f"ZIP-Slip/path traversal: {path}")

    suffix = Path(parts[-1]).suffix.lower() if parts else ""
    if suffix in SUSPICIOUS_EXTENSIONS:
        alerts.append(f"Suspicious executable/script ({suffix}): {path}")
    if any(part.startswith(".") and part not in (".", "..") for part in parts):
        alerts.append(f"Hidden dotfile/directory: {path}")
    return alerts


def inspect_archive(file_path: str | Path) -> dict:
    """Inspect a ZIP, TAR.GZ, or raw file without extracting it to disk."""
    path = Path(file_path)
    if not path.is_file():
        return {
            "file_path": str(path),
            "package_name": path.name,
            "package_sha256": None,
            "package_size": 0,
            "merkle_root": hashlib.sha256(b"").hexdigest(),
            "files": [],
            "alerts": ["Corrupted/unreadable archive: package file not found"],
            "corrupted": True,
            "archive_type": "unknown",
        }

    try:
        package_data = path.read_bytes()
    except OSError as exc:
        return {
            "file_path": str(path),
            "package_name": path.name,
            "package_sha256": None,
            "package_size": 0,
            "merkle_root": hashlib.sha256(b"").hexdigest(),
            "files": [],
            "alerts": [f"Corrupted/unreadable archive: {exc}"],
            "corrupted": True,
            "archive_type": "unknown",
        }
    package_sha256 = _sha256_bytes(package_data)
    package_size = len(package_data)
    entries: list[dict] = []
    alerts: list[str] = []
    corrupted = False
    archive_type = "raw"

    try:
        if zipfile.is_zipfile(path):
            archive_type = "zip"
            with zipfile.ZipFile(path, "r") as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename
                    try:
                        data = archive.read(info)
                    except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError) as exc:
                        corrupted = True
                        alerts.append(f"Corrupted ZIP member '{name}': {exc}")
                        continue
                    entries.append({
                        "path": name,
                        "size": len(data),
                        "sha256": _sha256_bytes(data),
                    })
                    alerts.extend(_security_alerts(name))
        elif tarfile.is_tarfile(path):
            archive_type = "tar.gz"
            with tarfile.open(path, "r:gz") as archive:
                for member in archive.getmembers():
                    if not member.isfile():
                        continue
                    name = member.name
                    try:
                        extracted = archive.extractfile(member)
                        data = extracted.read() if extracted is not None else b""
                    except (tarfile.TarError, EOFError, OSError) as exc:
                        corrupted = True
                        alerts.append(f"Corrupted TAR member '{name}': {exc}")
                        continue
                    entries.append({
                        "path": name,
                        "size": len(data),
                        "sha256": _sha256_bytes(data),
                    })
                    alerts.extend(_security_alerts(name))
        else:
            suffix = path.name.lower()
            if suffix.endswith(".zip"):
                corrupted = True
                archive_type = "zip"
                alerts.append("Corrupted/truncated ZIP archive")
            elif suffix.endswith(".tar.gz") or suffix.endswith(".tgz"):
                corrupted = True
                archive_type = "tar.gz"
                alerts.append("Corrupted/truncated TAR.GZ archive")
            else:
                entries.append({
                    "path": path.name,
                    "size": package_size,
                    "sha256": package_sha256,
                })
                alerts.extend(_security_alerts(path.name))
    except (
        zipfile.BadZipFile,
        tarfile.TarError,
        EOFError,
        OSError,
        zlib.error,
        ValueError,
    ) as exc:
        corrupted = True
        alerts.append(f"Corrupted/truncated archive: {exc}")

    entries.sort(key=lambda item: item["path"])
    return {
        "file_path": str(path),
        "package_name": path.name,
        "package_sha256": package_sha256,
        "package_size": package_size,
        "overall_hash": package_sha256,
        "merkle_root": _merkle_root(entries),
        "files": entries,
        "manifest": entries,
        "alerts": alerts,
        "corrupted": corrupted,
        "archive_type": archive_type,
    }


def compare_archives(baseline_path: str | Path, suspect_path: str | Path) -> list[dict]:
    """Pinpoint MODIFIED, INJECTED, and DELETED files between two packages."""
    baseline = inspect_archive(baseline_path)
    suspect = inspect_archive(suspect_path)
    baseline_files = {entry["path"]: entry for entry in baseline["files"]}
    suspect_files = {entry["path"]: entry for entry in suspect["files"]}
    differences: list[dict] = []

    for name in sorted(set(baseline_files) | set(suspect_files)):
        before = baseline_files.get(name)
        after = suspect_files.get(name)
        if before is None:
            status = "INJECTED"
            before_hash = None
            after_hash = after["sha256"]
        elif after is None:
            status = "DELETED"
            before_hash = before["sha256"]
            after_hash = None
        elif before["sha256"] != after["sha256"]:
            status = "MODIFIED"
            before_hash = before["sha256"]
            after_hash = after["sha256"]
        else:
            continue
        differences.append({
            "path": name,
            "status": status,
            "change": status,
            "before_sha256": before_hash,
            "after_sha256": after_hash,
        })
    return differences


def evaluate_deployment_policy(
    result: VerificationResult,
    report: dict,
    min_nist_level: int = 3,
    block_executables: bool = True,
    block_traversal: bool = True,
) -> tuple[bool, list[str]]:
    """Evaluate signature, algorithm strength, and archive security policy."""
    violations: list[str] = []
    if result.status != "AUTHENTIC":
        violations.append(f"Package signature status is {result.status}, not AUTHENTIC.")

    nist_levels = {
        "ML-DSA-44": 2,
        "ML-DSA-65": 3,
        "ML-DSA-87": 5,
    }
    actual_level = nist_levels.get(result.algorithm or "")
    if actual_level is None:
        violations.append(f"Unsupported or missing signature algorithm: {result.algorithm or 'N/A'}.")
    elif actual_level < min_nist_level:
        violations.append(
            f"{result.algorithm} provides NIST Level {actual_level}; "
            f"Level {min_nist_level} or higher is required."
        )

    alerts = report.get("alerts", [])
    for alert in alerts:
        message = str(alert)
        lowered = message.lower()
        if block_executables and "suspicious executable/script" in lowered:
            violations.append(f"Executable/script payload blocked: {message}")
        if block_traversal and ("zip-slip" in lowered or "path traversal" in lowered):
            violations.append(f"Path traversal blocked: {message}")

    return not violations, violations


def generate_audit_certificate_html(result: VerificationResult, report: dict) -> str:
    """Generate a clean, self-contained HTML verification and forensics certificate."""
    status = html.escape(str(result.status))
    title = html.escape(str(result.title))
    details = html.escape(str(result.details))
    expected_hash = html.escape(result.expected_hash or "-")
    actual_hash = html.escape(result.actual_hash or "-")
    algorithm = html.escape(result.algorithm or "-")
    key_id = html.escape(result.key_id or "-")
    package_name = html.escape(str(report.get("package_name", "-")))
    package_hash = html.escape(str(report.get("package_sha256") or "-"))
    merkle_root = html.escape(str(report.get("merkle_root") or "-"))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    alert_rows = "".join(
        f"<li>{html.escape(str(alert))}</li>" for alert in report.get("alerts", [])
    ) or "<li>No security alerts detected.</li>"

    manifest_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(entry.get('path', '-')))}</td>"
        f"<td>{int(entry.get('size', 0))}</td>"
        f"<td><code>{html.escape(str(entry.get('sha256', '-')))}</code></td>"
        "</tr>"
        for entry in report.get("files", [])
    ) or "<tr><td colspan=\"3\">No internal files found.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQVerify Audit Certificate</title>
<style>
body {{ font-family: Arial, sans-serif; background: #f5f7fb; color: #172033; margin: 0; }}
.certificate {{ max-width: 1100px; margin: 32px auto; background: white; border-radius: 12px; padding: 32px; box-shadow: 0 8px 30px rgba(20,40,80,.12); }}
h1 {{ margin-top: 0; }} .status {{ display: inline-block; padding: 8px 14px; border-radius: 20px; background: #eef2ff; font-weight: bold; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
.card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; overflow-wrap: anywhere; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }} th, td {{ border: 1px solid #dbe3ef; padding: 8px; text-align: left; }}
th {{ background: #eef2ff; }} code {{ font-size: 12px; }}
.footer {{ color: #64748b; margin-top: 24px; font-size: 13px; }}
</style>
</head>
<body>
<main class="certificate">
  <h1>Post-Quantum Verification &amp; Forensics Audit Certificate</h1>
  <p><span class="status">{status} - {title}</span></p>
  <p>{details}</p>
  <div class="grid">
    <div class="card"><strong>Package</strong><br>{package_name}</div>
    <div class="card"><strong>Algorithm</strong><br>{algorithm}</div>
    <div class="card"><strong>Key ID</strong><br>{key_id}</div>
    <div class="card"><strong>Package SHA-256</strong><br><code>{package_hash}</code></div>
  </div>
  <h2>Cryptographic Hashes</h2>
  <div class="grid">
    <div class="card"><strong>Expected SHA-256</strong><br><code>{expected_hash}</code></div>
    <div class="card"><strong>Actual SHA-256</strong><br><code>{actual_hash}</code></div>
    <div class="card"><strong>Internal Content Merkle Root</strong><br><code>{merkle_root}</code></div>
  </div>
  <h2>Security Alerts</h2>
  <ul>{alert_rows}</ul>
  <h2>Internal File Manifest</h2>
  <table>
    <thead><tr><th>Internal Path</th><th>Size (Bytes)</th><th>SHA-256</th></tr></thead>
    <tbody>{manifest_rows}</tbody>
  </table>
  <p class="footer">Generated {html.escape(generated_at)} | PQVerify Audit Certificate</p>
</main>
</body>
</html>
"""
