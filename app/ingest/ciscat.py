"""CIS-CAT Lite XCCDF parser -> Finding list.

CIS-CAT outputs standard XCCDF. We look at <rule-result> elements with 'fail'
status and surface each as a Medium-severity config finding.
"""
from __future__ import annotations
from pathlib import Path
from defusedxml import ElementTree as ET

from ..schema import Finding, Asset
from .common import finding_id, asset_id_for, today

XCCDF_NS = {"x": "http://checklists.nist.gov/xccdf/1.2"}


def parse(path: Path) -> tuple[list[Asset], list[Finding]]:
    # Accept either a single XCCDF XML file or a folder with one such file.
    xml_path = Path(path)
    if xml_path.is_dir():
        xmls = list(xml_path.glob("*.xml"))
        if not xmls:
            return [], []
        xml_path = xmls[0]

    tree = ET.parse(str(xml_path))
    root = tree.getroot()
    disc = today()

    # Target host
    target = root.find(".//x:target", XCCDF_NS)
    host = (target.text if target is not None else "ciscat-host").strip()
    aid = asset_id_for(host)
    asset = Asset(asset_id=aid, name=host, os="CIS-CAT scanned host", ip=host, criticality="Medium")

    findings: list[Finding] = []
    for rr in root.findall(".//x:rule-result", XCCDF_NS):
        result = (rr.findtext("x:result", namespaces=XCCDF_NS) or "").strip()
        if result != "fail":
            continue
        rid = rr.get("idref", "")
        title_el = root.find(f".//x:Rule[@id='{rid}']/x:title", XCCDF_NS)
        title = (title_el.text if title_el is not None else rid).strip()
        sev_attr = rr.get("severity", "medium").lower()
        sev_map = {"low": 3.0, "medium": 5.0, "high": 7.0, "unknown": 3.0}
        cvss = sev_map.get(sev_attr, 5.0)

        fid = finding_id("ciscat", aid, rid)
        findings.append(Finding(
            finding_id=fid,
            asset_id=aid,
            scanner="CIS-CAT Lite",
            plugin_id=rid,
            title=title[:160],
            description=f"CIS Benchmark rule failed: {rid}",
            cvss=cvss,
            discovered=disc,
        ))

    return [asset], findings
