"""Enrichment orchestration: pull EPSS + KEV for every finding with a CVE."""
from __future__ import annotations
from ..db.store import conn
from . import epss, kev


def run() -> dict:
    kev_set = kev.load()
    with conn() as c:
        cves = [r[0] for r in c.execute("SELECT DISTINCT cve FROM finding WHERE cve != '' AND cve IS NOT NULL").fetchall()]
    scores = epss.fetch(cves) if cves else {}
    kev_hits = 0
    epss_hits = 0
    with conn() as c:
        for cve in cves:
            is_kev = cve in kev_set
            e = scores.get(cve, 0.0)
            if is_kev:
                kev_hits += 1
            if e:
                epss_hits += 1
            c.execute("UPDATE finding SET epss=?, kev=? WHERE cve=?", (e, int(is_kev), cve))
    return {"cves": len(cves), "kev_hits": kev_hits, "epss_hits": epss_hits, "kev_catalog_size": len(kev_set)}
