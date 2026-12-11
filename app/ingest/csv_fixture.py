"""Load a hand-authored CSV of findings (for demo seeding).

CSV columns: finding_id,cve,asset_id,asset_name,asset_os,asset_criticality,
owner,scanner,plugin,title,cvss,description,remediation
"""
from __future__ import annotations
import csv
from pathlib import Path

from ..schema import Finding, Asset
from .common import today


def parse(path: Path) -> tuple[list[Asset], list[Finding]]:
    assets: dict[str, Asset] = {}
    findings: list[Finding] = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            aid = row["asset_id"]
            if aid not in assets:
                assets[aid] = Asset(
                    asset_id=aid,
                    name=row["asset_name"],
                    os=row.get("asset_os", ""),
                    criticality=row.get("asset_criticality", "Medium"),
                    owner=row.get("owner", ""),
                )
            try:
                cvss = float(row.get("cvss", "0") or 0)
            except ValueError:
                cvss = 0.0
            findings.append(Finding(
                finding_id=row["finding_id"],
                asset_id=aid,
                scanner=row.get("scanner", "manual"),
                plugin_id=row.get("plugin", ""),
                title=row.get("title", ""),
                description=row.get("description", ""),
                cve=row.get("cve", "").upper(),
                cvss=cvss,
                remediation=row.get("remediation", ""),
                discovered=row.get("discovered", today()),
            ))
    return list(assets.values()), findings
