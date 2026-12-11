# Fixtures

Scan outputs the Streamlit app in Phase 3 ingests. One file per scanner, per
baseline. The app re-reads these on every launch; drop new files in and they
show up in the next ingest cycle.

## What is here now (Phase 2 autobuild)

| File | Scanner | Target(s) | Captured |
|------|---------|-----------|----------|
| `nmap_baseline.xml` | Nmap 7.98 (in-network container) | all 5 lab targets | 2026-11-29 |
| `zap_dvwa_baseline.json` | OWASP ZAP baseline | DVWA (172.30.0.10) | 2026-11-29 |

## What is still pending

| File | Scanner | How to produce |
|------|---------|----------------|
| `openvas_baseline.xml` | OpenVAS | Wait for OpenVAS feed sync (first boot: 20-40 min), then `.\lab\run_openvas_scan.ps1` |
| `nessus_ubuntu.nessus` | Nessus Essentials | Install Nessus per `lab\MANUAL_INSTALLS.md`, create credentialed Linux scan against the Ubuntu target (SSH scanuser / ScanPass123!), export .nessus to this folder |
| `ciscat_win10/` | CIS-CAT Lite | Install CIS-CAT per `lab\MANUAL_INSTALLS.md`, scan Windows 10, export HTML+XML to this subfolder |

## File formats

- **Nmap XML** — standard `<nmaprun>` tree; one `<host>` per IP, `<port>` per port
- **ZAP JSON** — `{site: [{alerts: [...]}]}`; alerts have `riskcode`, `cweid`, `wascid`, `pluginid`
- **OpenVAS XML** — GMP `<get_reports_response>` with `<results>` children
- **Nessus XML** — `.nessus` v2 format, `<ReportHost>` with `<ReportItem>` children
- **CIS-CAT** — per-benchmark XCCDF XML + an HTML report
