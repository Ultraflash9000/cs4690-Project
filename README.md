# SentinelRank

**LLM-Assisted Risk-Based Vulnerability Management**
CyberOps Capstone · Project 04

SentinelRank runs the Project-04 vulnerability-management lifecycle
(**discover → assess → prioritize → remediate → verify**) on a small-team
budget and uses a locally hosted LLM (Llama 3.1 8B via Ollama) to re-rank
findings by business context, triage false positives, draft remediation
guidance, and generate the leadership report.

---

## Repository layout

```
4690 project/
├─ docs/
│  ├─ VM_Policy_and_SLAs.docx        ← program governance and SLA tiers
│  ├─ Risk_Register_Template.xlsx    ← scoring formulas + sample rows
│  ├─ Lab_Runbook.docx               ← Phase 2 step-by-step setup guide
│  └─ Architecture.png               ← system diagram
├─ deck/
│  └─ Capstone_Presentation.pptx     ← 14-slide capstone deck
├─ lab/                                (populated in Phase 2)
├─ fixtures/                           (sample scan outputs, Phase 2)
├─ app/                                (Streamlit code, Phase 3)
│  ├─ ingest/
│  ├─ enrich/
│  ├─ score/
│  ├─ llm/
│  └─ pages/
└─ README.md                           ← you are here
```

---

## Phase roadmap

| Phase | Status | What ships |
|------|--------|-----------|
| **1. Docs & deck** | ✓ done | Policy, register template, runbook, architecture, deck |
| **2. Lab stand-up** | up next | Docker Desktop + DVWA + Metasploitable + OpenVAS + Nessus + ZAP + DefectDojo + Ollama + baseline scans into `fixtures/` |
| **3. Streamlit app** | planned | Scan parsers, EPSS/KEV enrichment, composite scoring, LLM triage/re-rank/advisor, dashboard + chat + executive report |
| **Stretch** | planned | Daily EPSS + KEV refresh job that re-ranks the register overnight |

See `docs/Lab_Runbook.docx` for the full Phase 2 instructions.

---

## 10-week plan (from the capstone brief)

| Weeks | Work | Checkpoint |
|------|------|-----------|
| 1–2 | Build the environment, discover assets, draft the VM policy and remediation SLAs | Asset inventory |
| 3–4 | Credentialed, uncredentialed and web-app scans; triage false positives | Findings validated |
| 5–6 | Risk-based prioritization combining CVSS, EPSS, KEV and asset criticality | Risk register |
| 7–8 | Patch, harden to CIS Benchmarks, add compensating controls; rescan | Remediation proof |
| 9–10 | Build the metrics dashboard, write the executive report and defend | Report and defense |

---

## Scoring model

```
Composite = CVSS_base x (0.4 + 0.6 x EPSS) x KEV_multiplier x AssetCriticality
```

| Input | Values | Source |
|------|--------|--------|
| CVSS_base | 0.0 – 10.0 | NVD / scanner output |
| EPSS | 0.0 – 1.0 (30-day exploit probability) | FIRST.org EPSS API, daily refresh |
| KEV_multiplier | 1.5 if CVE on CISA KEV, else 1.0 | CISA KEV catalog, daily refresh |
| AssetCriticality | Low 0.5 / Medium 1.0 / High 1.5 | Asset Inventory (owner-set) |

| Tier | Composite | SLA |
|------|-----------|-----|
| Critical | ≥ 9.0 OR any KEV listing | 72 hours |
| High | 7.0 – 8.9 | 7 days |
| Medium | 4.0 – 6.9 | 30 days |
| Low | 0.1 – 3.9 | 90 days |
| Info | < 0.1 | Backlog |

---

## Stack (planned for Phase 3)

| Layer | Choice |
|------|--------|
| App framework | Streamlit |
| Language | Python 3.11 |
| Store | SQLite (findings) + Parquet (snapshots) |
| LLM runtime | Ollama, local |
| LLM model | `llama3.1:8b` (any Ollama tag works) |
| Scanners | Nmap, Greenbone/OpenVAS, Nessus Essentials, OWASP ZAP, CIS-CAT Lite |
| Aggregator | DefectDojo |
| Virtualization | Docker Desktop on Windows 10 |

---

## How to use the Phase-1 artifacts

- **`docs/VM_Policy_and_SLAs.docx`** — the policy that governs the program; edit author / org names as needed before submission.
- **`docs/Risk_Register_Template.xlsx`** — open in Excel; the Composite Score, Tier, and SLA Due columns are live formulas. The `Lookups` sheet is hidden but controls dropdowns and multipliers. Sample rows demonstrate the scoring.
- **`docs/Lab_Runbook.docx`** — the exact commands for Phase 2. Follow top to bottom.
- **`docs/Architecture.png`** — embed in the deck or future write-ups.
- **`deck/Capstone_Presentation.pptx`** — 14 slides following the provided outline (Title → Problem → Solution → Use Cases) plus Architecture, Demo, Metrics, Roadmap, Defense Q&A. Edit Slide 1 to add teammate names.

---

## License & attribution

Educational / academic use. Capstone project for CS 4690 — CyberOps Capstone, 2026.
