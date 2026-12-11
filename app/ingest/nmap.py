"""Nmap XML parser -> Finding list."""
from __future__ import annotations
from pathlib import Path
from defusedxml import ElementTree as ET

from ..schema import Finding, Asset
from .common import finding_id, asset_id_for, today

# Service-level risk heuristic (anonymous-access risky protocols)
RISKY_PORTS = {
    21: ("FTP service exposed", 4.3),
    23: ("Telnet service exposed (cleartext credentials)", 7.5),
    25: ("SMTP service exposed (relay testing warranted)", 3.7),
    445: ("SMB service exposed (worm propagation risk)", 7.5),
    139: ("NetBIOS session service exposed", 5.3),
    3306: ("MySQL exposed to network", 5.3),
    5900: ("VNC service exposed", 7.5),
    6667: ("IRC service exposed (often backdoor sign)", 5.3),
    512: ("rexec service exposed (unauthenticated shell)", 9.0),
    513: ("rlogin service exposed (unauthenticated shell)", 9.0),
    514: ("rsh service exposed (unauthenticated shell)", 9.0),
    2049: ("NFS exposed without ACL check", 5.3),
    1524: ("ingreslock backdoor port listening", 9.8),
}


def parse(path: Path) -> tuple[list[Asset], list[Finding]]:
    tree = ET.parse(str(path))
    root = tree.getroot()
    assets: dict[str, Asset] = {}
    findings: list[Finding] = []
    disc = today()

    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']") or host.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        host_name_el = host.find("hostnames/hostname")
        name = host_name_el.get("name") if host_name_el is not None else ip
        os_el = host.find("os/osmatch")
        os_name = os_el.get("name", "") if os_el is not None else ""

        aid = asset_id_for(ip)
        assets[aid] = Asset(asset_id=aid, name=name, os=os_name, ip=ip, criticality="Medium")

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portnum = int(port.get("portid", "0"))
            service_el = port.find("service")
            svc = service_el.get("name", "") if service_el is not None else ""
            product = service_el.get("product", "") if service_el is not None else ""
            version = service_el.get("version", "") if service_el is not None else ""

            if portnum in RISKY_PORTS:
                desc, cvss = RISKY_PORTS[portnum]
                fid = finding_id("nmap", aid, f"port-{portnum}")
                findings.append(Finding(
                    finding_id=fid,
                    asset_id=aid,
                    scanner="Nmap",
                    plugin_id=f"nmap-port-{portnum}",
                    title=desc,
                    description=f"port {portnum}/{port.get('protocol','tcp')} {svc} {product} {version}".strip(),
                    cvss=cvss,
                    discovered=disc,
                ))
            # Service banner finding for every open port (low signal but tracked)
            fid = finding_id("nmap", aid, f"svc-{portnum}")
            findings.append(Finding(
                finding_id=fid,
                asset_id=aid,
                scanner="Nmap",
                plugin_id=f"nmap-svc-{portnum}",
                title=f"Open {svc or 'unknown'} service on port {portnum}",
                description=f"{product} {version}".strip() or f"port {portnum} open",
                cvss=2.0,
                discovered=disc,
            ))

    return list(assets.values()), findings
