"""Normalized finding + asset schema."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional


@dataclass
class Asset:
    asset_id: str
    name: str
    os: str = ""
    criticality: str = "Medium"  # Low / Medium / High
    owner: str = ""
    ip: str = ""


@dataclass
class Finding:
    finding_id: str
    asset_id: str
    scanner: str
    plugin_id: str
    title: str
    description: str = ""
    cve: str = ""
    cvss: float = 0.0
    epss: float = 0.0
    kev: bool = False
    composite: float = 0.0
    tier: str = "Info"
    status: str = "Open"
    discovered: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    sla_due: str = ""
    remediation: str = ""
    llm_justification: str = ""
    llm_triage: str = ""
    llm_remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
