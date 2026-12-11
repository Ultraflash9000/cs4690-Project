"""OpenVAS GMP report XML parser -> Finding list."""
from __future__ import annotations
from pathlib import Path
from defusedxml import ElementTree as ET

from ..schema import Finding, Asset
from .common import finding_id, asset_id_for, today, extract_cves


def parse(path: Path) -> tuple[list[Asset], list[Finding]]:
    tree = ET.parse(str(path))
    root = tree.getroot()
    assets: dict[str, Asset] = {}
    findings: list[Finding] = []
    disc = today()

    for result in root.iter("result"):
        host = (result.findtext("host") or "").strip()
        if not host:
            continue
        aid = asset_id_for(host)
        if aid not in assets:
            assets[aid] = Asset(asset_id=aid, name=host, ip=host, criticality="Medium")

        name = (result.findtext("name") or "OpenVAS finding").strip()
        desc = (result.findtext("description") or "").strip()
        nvt = result.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        try:
            cvss = float((result.findtext("severity") or "0") or 0)
        except ValueError:
            cvss = 0.0
        cves = extract_cves(desc + " " + name + " " + (nvt.findtext("cve") if nvt is not None else ""))
        cve = cves[0] if cves else ""

        fid = finding_id("openvas", aid, oid or name[:40], cve)
        findings.append(Finding(
            finding_id=fid,
            asset_id=aid,
            scanner="OpenVAS",
            plugin_id=oid,
            title=name,
            description=desc,
            cve=cve,
            cvss=cvss,
            discovered=disc,
        ))

    return list(assets.values()), findings
