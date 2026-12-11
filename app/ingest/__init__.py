"""Scan ingestion facade. `run(dir)` auto-dispatches every file in fixtures/."""
from __future__ import annotations
from pathlib import Path

from ..config import FIXTURES_DIR
from ..db.store import init_db, upsert_assets, upsert_findings
from ..schema import Finding, Asset
from . import nmap, zap, openvas, nessus, ciscat, csv_fixture


def dispatch(path: Path) -> tuple[list[Asset], list[Finding]]:
    name = path.name.lower()
    if path.is_dir():
        if "ciscat" in name:
            return ciscat.parse(path)
        return [], []
    if name.endswith(".nessus"):
        return nessus.parse(path)
    if name.endswith(".xml") and "nmap" in name:
        return nmap.parse(path)
    if name.endswith(".xml") and ("openvas" in name or "gvm" in name):
        return openvas.parse(path)
    if name.endswith(".json") and "zap" in name:
        return zap.parse(path)
    if name.endswith(".csv"):
        return csv_fixture.parse(path)
    if name.endswith(".xml"):
        # fallback: try openvas then nmap
        try:
            return openvas.parse(path)
        except Exception:
            try:
                return nmap.parse(path)
            except Exception:
                return [], []
    return [], []


def run(fixtures_dir: Path | None = None) -> dict:
    """Parse every scan fixture and upsert into SQLite. Returns per-file counts."""
    fixtures_dir = fixtures_dir or FIXTURES_DIR
    init_db()
    all_assets: dict[str, Asset] = {}
    all_findings: list[Finding] = []
    report: dict[str, dict] = {}
    for entry in sorted(fixtures_dir.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.name.lower() in {"readme.md", "zap.yaml"}:
            continue
        try:
            assets, findings = dispatch(entry)
            for a in assets:
                all_assets[a.asset_id] = a
            all_findings.extend(findings)
            report[entry.name] = {"assets": len(assets), "findings": len(findings), "error": ""}
        except Exception as e:  # noqa: BLE001
            report[entry.name] = {"assets": 0, "findings": 0, "error": repr(e)}

    upsert_assets(all_assets.values())
    upsert_findings(all_findings)
    return {"files": report, "total_assets": len(all_assets), "total_findings": len(all_findings)}
