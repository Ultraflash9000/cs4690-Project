# Manual-registration tools

Two tools in the stack cannot be installed non-interactively because the vendor
requires you to register for a free license. Do these yourself; Phase 2 is
otherwise automated.

---

## 1. Nessus Essentials (Tenable)

Nessus Essentials is free for up to 16 IPs with a vendor-issued activation code.

1. Register: <https://www.tenable.com/products/nessus/nessus-essentials>
2. Check your email for an **activation code** (looks like `XXXX-XXXX-XXXX-XXXX`).
3. Download the Windows 64-bit `.msi` from the Tenable download page.
4. Install with default options. The service listens on `https://localhost:8834`.
5. On first launch, browse to <https://localhost:8834>, accept the self-signed
   cert warning, pick **Nessus Essentials**, paste your activation code.
6. Create an admin account and wait 15\u201330 minutes for plugin compilation.

### Scan credentials to add

- **Linux SSH**: user `scanuser`, password `ScanPass123!`
  (this user is created on the `ubuntu-target` container in the Phase 2 automated
  scripts; see `lab/README.md` for container details).
- **Windows local**: a local admin account on this Windows 10 host, created just
  for scans. Do not reuse your daily account password.

### Reaching the Docker targets from Nessus

Nessus runs on the Windows host. The lab containers live on
`172.30.0.0/24` inside WSL2 and are reachable from the Windows host via their
*published* ports (DVWA on `localhost:8081`, OpenVAS UI on `localhost:9392`,
ZAP API on `localhost:8090`). To scan the containers' network services directly,
scan `host.docker.internal` or open a WSL shell and target the container IPs
there.

---

## 2. CIS-CAT Lite

Free-tier CIS-CAT scans against a small set of CIS Benchmarks.

1. Register: <https://www.cisecurity.org/cybersecurity-tools/cis-cat-lite>
2. CIS sends a download link by email.
3. Unzip into `C:\Tools\CIS-CAT-Lite\`.
4. Run `Assessor-GUI.bat`.
5. Pick the CIS Microsoft Windows 10 Benchmark (or Ubuntu 22.04 if available in
   the free tier), scan, and export both HTML and XML to
   `C:\Users\bauer\OneDrive\Desktop\4690 project\fixtures\ciscat_win10\`.

---

## Verification

Both tools are optional for Phase 3 development because the Streamlit app
reads from `fixtures/`, which the automated Phase 2 steps have already
populated with Nmap, OpenVAS, and ZAP outputs. Add Nessus and CIS-CAT outputs
when ready and the app picks them up on the next ingest run.
