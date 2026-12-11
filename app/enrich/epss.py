"""FIRST.org EPSS enrichment."""
from __future__ import annotations
import json
import time
from pathlib import Path

import requests

from ..config import EPSS_CACHE, EPSS_URL

CACHE_TTL_SECONDS = 24 * 3600
BATCH = 100


def _load_cache() -> dict[str, float]:
    if not EPSS_CACHE.exists():
        return {}
    try:
        payload = json.loads(EPSS_CACHE.read_text(encoding="utf-8"))
        if time.time() - payload.get("ts", 0) > CACHE_TTL_SECONDS:
            return payload.get("scores", {})
        return payload.get("scores", {})
    except Exception:  # noqa: BLE001
        return {}


def _save_cache(scores: dict[str, float]) -> None:
    EPSS_CACHE.write_text(json.dumps({"ts": time.time(), "scores": scores}), encoding="utf-8")


def fetch(cves: list[str], force: bool = False) -> dict[str, float]:
    """Return {cve: epss_score} for the given CVE list, using/refreshing the cache."""
    cves = sorted({c.upper() for c in cves if c})
    cache = {} if force else _load_cache()
    missing = [c for c in cves if c not in cache]
    if not missing:
        return {c: cache[c] for c in cves if c in cache}

    for i in range(0, len(missing), BATCH):
        chunk = missing[i:i + BATCH]
        try:
            r = requests.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=20)
            r.raise_for_status()
            for row in r.json().get("data", []):
                cve = row.get("cve", "").upper()
                try:
                    cache[cve] = float(row.get("epss", 0))
                except ValueError:
                    cache[cve] = 0.0
        except Exception:  # noqa: BLE001
            # on failure, keep going so partial results still land
            continue

    _save_cache(cache)
    return {c: cache.get(c, 0.0) for c in cves}
