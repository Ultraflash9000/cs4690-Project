"""Composite risk score + tier + SLA due date."""
from __future__ import annotations
from datetime import date, datetime, timedelta

from ..config import CRIT_MULT, SLA_HOURS
from ..db.store import conn


def composite(cvss: float, epss: float, kev: bool, criticality: str) -> float:
    kev_mult = 1.5 if kev else 1.0
    c_mult = CRIT_MULT.get(criticality, 1.0)
    return round(max(0.0, cvss) * (0.4 + 0.6 * max(0.0, min(epss, 1.0))) * kev_mult * c_mult, 2)


def tier_for(score: float, kev: bool) -> str:
    if kev or score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 0.1:
        return "Low"
    return "Info"


def sla_due(discovered_iso: str, tier: str) -> str:
    try:
        d = datetime.strptime(discovered_iso, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        d = date.today()
    hours = SLA_HOURS.get(tier, 24 * 365)
    due = d + timedelta(hours=hours)
    return due.isoformat()


def run() -> dict:
    """Recompute composite + tier + SLA for every finding."""
    updated = 0
    with conn() as c:
        rows = c.execute(
            """SELECT f.finding_id, f.cvss, f.epss, f.kev, f.discovered, a.criticality
               FROM finding f LEFT JOIN asset a ON f.asset_id = a.asset_id"""
        ).fetchall()
        for r in rows:
            crit = r["criticality"] or "Medium"
            score = composite(r["cvss"] or 0.0, r["epss"] or 0.0, bool(r["kev"]), crit)
            tier = tier_for(score, bool(r["kev"]))
            due = sla_due(r["discovered"], tier)
            c.execute(
                "UPDATE finding SET composite=?, tier=?, sla_due=? WHERE finding_id=?",
                (score, tier, due, r["finding_id"]),
            )
            updated += 1
    return {"updated": updated}
