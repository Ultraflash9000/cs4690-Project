"""Central configuration for SentinelRank."""
from __future__ import annotations
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = PROJECT_ROOT / "app"
DATA_DIR = APP_DIR / "data"
FIXTURES_DIR = PROJECT_ROOT / "fixtures"
DOCS_DIR = PROJECT_ROOT / "docs"

DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "sentinelrank.sqlite"
KEV_CACHE = DATA_DIR / "kev_catalog.json"
EPSS_CACHE = DATA_DIR / "epss_cache.json"

# External endpoints
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# Ollama
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("SENTINELRANK_MODEL", "llama3.1:8b")

# Scoring SLA (hours, matches the policy doc)
SLA_HOURS = {
    "Critical": 72,
    "High": 24 * 7,
    "Medium": 24 * 30,
    "Low": 24 * 90,
    "Info": 24 * 365,
}

# Asset criticality multipliers
CRIT_MULT = {"Low": 0.5, "Medium": 1.0, "High": 1.5}
