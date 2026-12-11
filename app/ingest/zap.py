"""OWASP ZAP JSON parser -> Finding list."""
from __future__ import annotations
import json
from pathlib import Path
from urllib.parse import urlparse

from ..schema import Finding, Asset
from .common import finding_id, asset_id_for, today, extract_cves

RISK_TO_CVSS = {"0": 1.0, "1": 3.5, "2": 5.5, "3": 7.5, "4": 9.0,
                "Informational": 1.0, "Low": 3.5, "Medium": 5.5, "High": 7.5}


def parse(path: Path) -> tuple[list[Asset], list[Finding]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    assets: dict[str, Asset] = {}
    findings: list[Finding] = []
    disc = today()

    for site in data.get("site", []):
        host = urlparse(site.get("@name", "")).hostname or site.get("@host", "unknown")
        aid = asset_id_for(host)
        assets[aid] = Asset(asset_id=aid, name=host, os="Web app", ip=site.get("@host", ""),
                            criticality="Medium")

        for alert in site.get("alerts", []):
            risk = alert.get("riskcode", alert.get("risk", "Informational"))
            cvss = RISK_TO_CVSS.get(str(risk), 1.0)
            plugin = alert.get("pluginid", "zap-" + alert.get("alert", "unknown")[:12])
            title = alert.get("name", alert.get("alert", "ZAP finding"))
            desc = alert.get("desc", "")
            solution = alert.get("solution", "")
            cves = extract_cves(desc + " " + alert.get("reference", ""))
            cve = cves[0] if cves else ""

            fid = finding_id("zap", aid, plugin, cve)
            findings.append(Finding(
                finding_id=fid,
                asset_id=aid,
                scanner="OWASP ZAP",
                plugin_id=str(plugin),
                title=title,
                description=desc.strip(),
                cve=cve,
                cvss=cvss,
                remediation=solution.strip(),
                discovered=disc,
            ))

    return list(assets.values()), findings
