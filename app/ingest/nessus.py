"""Nessus .nessus v2 parser -> Finding list."""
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

    for host in root.iter("ReportHost"):
        host_name = host.get("name", "unknown")
        aid = asset_id_for(host_name)
        os_name = ""
        for hp in host.findall("HostProperties/tag"):
            if hp.get("name") == "operating-system":
                os_name = (hp.text or "").split("\n")[0]
        assets[aid] = Asset(asset_id=aid, name=host_name, os=os_name, ip=host_name, criticality="Medium")

        for item in host.findall("ReportItem"):
            plugin = item.get("pluginID", "")
            title = item.get("pluginName", "Nessus finding")
            desc = (item.findtext("description") or "").strip()
            solution = (item.findtext("solution") or "").strip()
            cvss_txt = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score") or "0"
            try:
                cvss = float(cvss_txt)
            except ValueError:
                cvss = 0.0
            cve_el = item.findtext("cve") or ""
            cves = extract_cves(cve_el + " " + desc)
            cve = cves[0] if cves else ""

            fid = finding_id("nessus", aid, plugin, cve)
            findings.append(Finding(
                finding_id=fid,
                asset_id=aid,
                scanner="Nessus Essentials",
                plugin_id=plugin,
                title=title,
                description=desc,
                cve=cve,
                cvss=cvss,
                remediation=solution,
                discovered=disc,
            ))

    return list(assets.values()), findings
