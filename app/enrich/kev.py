"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations
import json
import time
from pathlib import Path

import requests

from ..config import KEV_CACHE, KEV_URL

CACHE_TTL_SECONDS = 24 * 3600


def _fresh(path: Path) -> bool:
    return path.exists() and (time.time() - path.stat().st_mtime) < CACHE_TTL_SECONDS


def load(force: bool = False) -> set[str]:
    """Return the set of KEV-listed CVE IDs (uppercase)."""
    if force or not _fresh(KEV_CACHE):
        try:
            r = requests.get(KEV_URL, timeout=20)
            r.raise_for_status()
            KEV_CACHE.write_text(r.text, encoding="utf-8")
        except Exception:  # noqa: BLE001
            if not KEV_CACHE.exists():
                return set()
    try:
        data = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return set()
    return {v["cveID"].upper() for v in data.get("vulnerabilities", []) if "cveID" in v}
