"""JSON-backed key revocation registry manager."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.crypto_engine import utc_now_iso

DEFAULT_REVOCATION_PATH = Path("keys/revoked_keys.json")


def _load_registry(registry_path: str | Path = DEFAULT_REVOCATION_PATH) -> dict[str, Any]:
    path = Path(registry_path)
    if not path.exists():
        return {"revoked": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed revocation registry at {path}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("revoked"), list):
        raise ValueError(f"Invalid revocation registry schema at {path}")
    return data


def _save_registry(data: dict[str, Any], registry_path: str | Path = DEFAULT_REVOCATION_PATH) -> Path:
    path = Path(registry_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def list_revoked(registry_path: str | Path = DEFAULT_REVOCATION_PATH) -> list[dict[str, Any]]:
    """Return all revoked key entries from the registry."""
    return list(_load_registry(registry_path)["revoked"])


def is_revoked(key_id: str, registry_path: str | Path = DEFAULT_REVOCATION_PATH) -> dict[str, Any] | None:
    """Return the revocation entry if key_id is revoked, else None."""
    if not Path(registry_path).exists():
        return None
    for entry in _load_registry(registry_path)["revoked"]:
        if isinstance(entry, dict) and entry.get("key_id") == key_id:
            return entry
    return None


def revoke_key(
    key_id: str,
    reason: str = "Key revoked by administrator",
    registry_path: str | Path = DEFAULT_REVOCATION_PATH,
) -> dict[str, Any]:
    """Add or update a revoked key entry in the registry."""
    clean_id = key_id.strip()
    if not clean_id:
        raise ValueError("key_id must not be empty")

    data = _load_registry(registry_path)
    entry = {
        "key_id": clean_id,
        "reason": reason.strip() or "Key revoked by administrator",
        "revoked_at": utc_now_iso(),
    }
    data["revoked"] = [e for e in data["revoked"] if not (isinstance(e, dict) and e.get("key_id") == clean_id)]
    data["revoked"].append(entry)
    _save_registry(data, registry_path)
    return entry


def restore_key(key_id: str, registry_path: str | Path = DEFAULT_REVOCATION_PATH) -> bool:
    """Remove a key_id from the revocation registry. Return True if it existed."""
    path = Path(registry_path)
    if not path.exists():
        return False
    data = _load_registry(path)
    before = len(data["revoked"])
    data["revoked"] = [e for e in data["revoked"] if not (isinstance(e, dict) and e.get("key_id") == key_id)]
    if len(data["revoked"]) == before:
        return False
    _save_registry(data, path)
    return True
