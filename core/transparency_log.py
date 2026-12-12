"""Append-only, hash-chained transparency ledger for package audit events."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


GENESIS_HASH = "0" * 64
_ENTRY_FIELDS = (
    "index",
    "timestamp",
    "event_type",
    "package_name",
    "sha256_digest",
    "key_id",
    "algorithm",
    "status",
    "prev_hash",
)


def _canonical_json(payload):
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _entry_hash(payload):
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def verify_ledger_integrity(log_path):
    """Validate ledger entries and their full hash chain."""
    path = Path(log_path)
    if not path.exists():
        return True, 0, ""

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return False, 0, f"Unable to read ledger: {exc}"

    previous_hash = GENESIS_HASH
    valid_entries = 0
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            return False, len(lines), f"Empty ledger entry at line {line_number}"
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, len(lines), f"Invalid JSON at line {line_number}: {exc}"
        if not isinstance(entry, dict):
            return False, len(lines), f"Ledger entry at line {line_number} is not an object"

        expected_fields = set(_ENTRY_FIELDS) | {"entry_hash"}
        if set(entry) != expected_fields:
            return False, len(lines), f"Unexpected or missing fields at line {line_number}"
        if entry["index"] != line_number - 1:
            return False, len(lines), f"Invalid index at line {line_number}"
        if entry["prev_hash"] != previous_hash:
            return False, len(lines), f"Previous hash mismatch at line {line_number}"
        calculated_hash = _entry_hash({key: entry[key] for key in _ENTRY_FIELDS})
        if entry["entry_hash"] != calculated_hash:
            return False, len(lines), f"Entry hash mismatch at line {line_number}"

        previous_hash = calculated_hash
        valid_entries += 1

    return True, valid_entries, ""


def append_log_entry(
    log_path,
    event_type,
    package_name,
    sha256_digest,
    key_id,
    algorithm,
    status,
):
    """Append one audit event, refusing to extend a damaged ledger."""
    path = Path(log_path)
    is_valid, total_entries, error_detail = verify_ledger_integrity(path)
    if not is_valid:
        raise ValueError(f"Cannot append to invalid transparency ledger: {error_detail}")

    previous_hash = GENESIS_HASH
    if total_entries:
        last_line = path.read_text(encoding="utf-8").splitlines()[-1]
        previous_hash = json.loads(last_line)["entry_hash"]

    payload = {
        "index": total_entries,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "package_name": package_name,
        "sha256_digest": sha256_digest,
        "key_id": key_id,
        "algorithm": algorithm,
        "status": status,
        "prev_hash": previous_hash,
    }
    entry = dict(payload)
    entry["entry_hash"] = _entry_hash(payload)

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as ledger:
        ledger.write(_canonical_json(entry) + "\n")
    return entry
