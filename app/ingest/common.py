"""Shared helpers for scan parsers."""
from __future__ import annotations
import hashlib
import re
from datetime import datetime, timezone

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def extract_cves(text: str) -> list[str]:
    if not text:
        return []
    seen = set()
    out = []
    for m in CVE_RE.finditer(text):
        c = m.group(0).upper()
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def finding_id(scanner: str, asset_id: str, plugin: str, cve: str = "") -> str:
    raw = f"{scanner}|{asset_id}|{plugin}|{cve}".encode()
    return "FND-" + hashlib.sha1(raw).hexdigest()[:12].upper()


def asset_id_for(ip_or_host: str) -> str:
    raw = ip_or_host.encode()
    return "AST-" + hashlib.sha1(raw).hexdigest()[:8].upper()


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
