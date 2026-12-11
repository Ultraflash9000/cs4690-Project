"""SQLite persistence for assets and findings."""
from __future__ import annotations
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator

from ..config import DB_PATH
from ..schema import Finding, Asset


SCHEMA = """
CREATE TABLE IF NOT EXISTS asset (
    asset_id TEXT PRIMARY KEY,
    name TEXT,
    os TEXT,
    criticality TEXT,
    owner TEXT,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS finding (
    finding_id TEXT PRIMARY KEY,
    asset_id TEXT,
    scanner TEXT,
    plugin_id TEXT,
    title TEXT,
    description TEXT,
    cve TEXT,
    cvss REAL,
    epss REAL,
    kev INTEGER,
    composite REAL,
    tier TEXT,
    status TEXT,
    discovered TEXT,
    sla_due TEXT,
    remediation TEXT,
    llm_justification TEXT,
    llm_triage TEXT,
    llm_remediation TEXT,
    FOREIGN KEY(asset_id) REFERENCES asset(asset_id)
);

CREATE INDEX IF NOT EXISTS ix_finding_asset ON finding(asset_id);
CREATE INDEX IF NOT EXISTS ix_finding_cve ON finding(cve);
CREATE INDEX IF NOT EXISTS ix_finding_tier ON finding(tier);
"""


@contextmanager
def conn() -> Iterator[sqlite3.Connection]:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init_db() -> None:
    with conn() as c:
        c.executescript(SCHEMA)
        _migrate_lifecycle_columns(c)


def _migrate_lifecycle_columns(c: sqlite3.Connection) -> None:
    existing = {r["name"] for r in c.execute("PRAGMA table_info(finding)").fetchall()}
    for col in ("remediation_applied_at", "last_rescan_at",
                "last_rescan_result", "closed_at", "closed_by"):
        if col not in existing:
            c.execute(f"ALTER TABLE finding ADD COLUMN {col} TEXT")


def upsert_assets(assets: Iterable[Asset]) -> int:
    rows = [(a.asset_id, a.name, a.os, a.criticality, a.owner, a.ip) for a in assets]
    with conn() as c:
        c.executemany(
            "INSERT OR REPLACE INTO asset(asset_id,name,os,criticality,owner,ip) VALUES(?,?,?,?,?,?)",
            rows,
        )
    return len(rows)


def upsert_findings(findings: Iterable[Finding]) -> int:
    """Insert new findings; refresh scanner data on existing ones but preserve
    lifecycle state (status, patch/rescan/close timestamps) and LLM work product."""
    count = 0
    with conn() as c:
        for f in findings:
            exists = c.execute(
                "SELECT 1 FROM finding WHERE finding_id=?", (f.finding_id,)
            ).fetchone()
            if exists:
                # Refresh scanner-derived fields; leave status + lifecycle + LLM work alone.
                c.execute(
                    """UPDATE finding SET
                        asset_id=?, scanner=?, plugin_id=?, title=?, description=?,
                        cve=?, cvss=?, epss=?, kev=?, composite=?, tier=?,
                        discovered=?, sla_due=?, remediation=?
                    WHERE finding_id=?""",
                    (
                        f.asset_id, f.scanner, f.plugin_id, f.title, f.description,
                        f.cve, f.cvss, f.epss, int(f.kev), f.composite, f.tier,
                        f.discovered, f.sla_due, f.remediation, f.finding_id,
                    ),
                )
            else:
                c.execute(
                    """INSERT INTO finding(
                        finding_id,asset_id,scanner,plugin_id,title,description,
                        cve,cvss,epss,kev,composite,tier,status,
                        discovered,sla_due,remediation,llm_justification,llm_triage,llm_remediation
                    ) VALUES(?,?,?,?,?,?, ?,?,?,?,?,?,?, ?,?,?,?,?,?)""",
                    (
                        f.finding_id, f.asset_id, f.scanner, f.plugin_id, f.title, f.description,
                        f.cve, f.cvss, f.epss, int(f.kev), f.composite, f.tier, f.status,
                        f.discovered, f.sla_due, f.remediation,
                        f.llm_justification, f.llm_triage, f.llm_remediation,
                    ),
                )
            count += 1
    return count


def reset_all_lifecycle() -> int:
    """Wipe lifecycle state on every finding — for demo rehearsal only."""
    with conn() as c:
        cur = c.execute(
            """UPDATE finding SET
                status='Open',
                remediation_applied_at=NULL,
                last_rescan_at=NULL,
                last_rescan_result=NULL,
                closed_at=NULL,
                closed_by=NULL,
                llm_triage=NULL,
                llm_justification=NULL,
                llm_remediation=NULL"""
        )
        return cur.rowcount


def all_findings_df():
    import pandas as pd
    with conn() as c:
        return pd.read_sql_query(
            """SELECT f.*, a.name AS asset_name, a.criticality AS asset_criticality, a.owner AS asset_owner
               FROM finding f LEFT JOIN asset a ON f.asset_id = a.asset_id
               ORDER BY f.composite DESC""",
            c,
        )


def all_assets_df():
    import pandas as pd
    with conn() as c:
        return pd.read_sql_query("SELECT * FROM asset", c)


def update_finding_fields(finding_id: str, **fields) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = list(fields.values()) + [finding_id]
    with conn() as c:
        c.execute(f"UPDATE finding SET {cols} WHERE finding_id=?", vals)
