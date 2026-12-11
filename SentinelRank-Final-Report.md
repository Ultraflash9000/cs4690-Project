# SentinelRank Final Report: LLM-Assisted Risk-Based Vulnerability Management

December 10, 2026

CS4690 capstone, Project 04. Team SentinelRank: Diego Bauer, Vanit Patel.

## Executive Summary

For our project we built SentinelRank, a tool that helps a small security team decide which vulnerabilities to fix first. In most teams, scanners spit out hundreds of findings every week. An analyst has to open each one, look up the CVE, check if attackers are actually using it, decide how important the affected machine is, and then write a short note for leadership. This is slow, and different analysts rank the same finding differently.

Our design pulls scan output from five different scanners (Nmap, OpenVAS, Nessus, OWASP ZAP and CIS-CAT) into one shared register, enriches each CVE with the EPSS exploit-probability score and the CISA Known Exploited Vulnerabilities (KEV) catalog, and computes a single composite risk score for every finding. We also run a locally hosted LLM (Llama 3.1 8B via Ollama) that triages each finding as real, likely false positive or needs manual review, writes a one-sentence justification for why it belongs where it sits in the register, and drafts remediation advice including a rollback step. The same LLM writes the leadership executive summary with one button, and answers grounded questions over the current register in a chat page. Nothing closes a finding on its own; a human has to sign off after rescan.

We ran the full pipeline end to end on 10 seed findings covering real high-impact CVEs (Log4Shell, EternalBlue, Zerologon, MOVEit, PAN-OS GlobalProtect, Confluence OGNL) plus live Nmap and ZAP baseline scans against our Docker lab. The composite scoring correctly bubbled the KEV-listed criticals to the top of the register. The LLM triaged every finding in under 5 seconds on a laptop with no cloud costs.

The main limits are that two scanners (Nessus Essentials and CIS-CAT Lite) require vendor registration and were not fully integrated, so some fixtures are seeded rather than live; rescans are simulated in the UI; and the LLM accuracy was checked by eye, not against a ground-truth file. We recommend keeping the human sign-off step, because the tool's value is in collecting evidence and ranking it, not in deciding when a finding is really closed.

## 1. Problem and Objectives

**Background.** Vulnerability management is the loop a security team runs on a regular cycle: discover what you own, scan it, decide what matters, patch it, and prove it is fixed. Every scanner uses its own severity scale, so an item that looks "High" in OpenVAS may be "Medium" in Nessus, and neither scanner knows whether the asset is important to the business.

**The problem.** A small team cannot work through every finding in order. The ones that matter most are the ones attackers are using right now against business-critical hosts, but that information lives in three places: the scanner report, the FIRST.org EPSS score, and the CISA KEV catalog. Pulling them together by hand for every CVE and then writing a leadership report takes hours a week that a two-person team does not have.

**What exists already.** DefectDojo aggregates scanner output. The NVD, EPSS and KEV feeds give the raw data. Commercial tools like Tenable Lumin and Qualys VMDR do risk-based prioritization but cost tens of thousands of dollars per year. The gap we targeted is a free, local tool that ties the scanner output, the exploit feeds, the asset-criticality data and an LLM-written analyst narrative into one workflow a small team can actually run.

**Our objectives:**

- Parse output from five different scanners (Nmap, OpenVAS, Nessus, OWASP ZAP, CIS-CAT) into one normalized finding schema.
- Enrich every CVE with EPSS and KEV data from live feeds, with a 24-hour cache so we do not hammer the APIs.
- Compute a composite risk score that combines CVSS, EPSS, KEV listing and asset criticality.
- Use Llama 3.1 8B to triage findings, justify their rank, draft remediation plans, write the executive summary and answer analyst questions.
- Track every finding through a lifecycle (Open -> Awaiting Rescan -> Closed) that requires a named human sign-off to close.

## 2. Lab Setup

We ran everything on a single Windows 10 Home laptop with Docker Desktop. The whole lab is isolated on a private Docker bridge network; nothing in it can be reached from the campus network or the internet. The only traffic that leaves is outbound HTTPS to the CISA KEV catalog, the FIRST.org EPSS API and the vendor scanner update servers.

- **Streamlit app** (port 8501) is our Python code — the five-page dashboard the analyst actually uses.
- **Ollama** (port 11434) runs the local LLM; we use `llama3.1:8b`.
- **DVWA** (port 8081) is the deliberately-vulnerable web app we scan with ZAP.
- **Metasploitable 2** is the deliberately-vulnerable Linux host we scan with Nmap and OpenVAS.
- **OpenVAS / Greenbone** (port 9392) runs credentialed and uncredentialed vulnerability scans.
- **Ubuntu target** (SSH on a container) holds a `scanuser` account used for credentialed Nessus scans.
- **SQLite + Parquet** under `app/data/` hold the register, EPSS cache and KEV catalog snapshot.

**Rules we followed.** Both team members signed the project's rules-of-engagement before touching the lab. We only scan machines inside our Docker network. We never run real malware; the lab targets are vendor-provided deliberately-vulnerable images (DVWA, Metasploitable). API keys and activation codes stay in a private `lab/CREDENTIALS.local.md` that is listed in `.gitignore` and never committed. We keep inside the free limits of the EPSS and KEV feeds (both are public and unmetered, but we still cache to be polite).

**Risks and how we handled them:**

| Risk | What we did |
|------|-------------|
| A scanner reports a false positive that we then prioritize as Critical | LLM triage pass flags likely_fp with a reason; analyst reviews before fix |
| An LLM hallucinates a CVE or remediation that does not exist | Triage/rerank only use data we pass in; chat page is grounded on the current register and told not to invent findings |
| EPSS or KEV feed is down during a scan | 24-hour local cache; pipeline keeps running with the last-known catalog and logs that it did |
| A finding is "closed" without being actually patched | Status transitions require a rescan plus a named sign-off; the app will not close on its own |
| API keys or activation codes leak | Secrets only in `lab/CREDENTIALS.local.md`, which is in `.gitignore`; we scanned the repo and history before submission |
| Docker lab targets get reached from outside | Lab lives on a private bridge network; published ports bind to `127.0.0.1` only |

## 3. How It Works

**The pipeline.** The user clicks "Run full pipeline" on the home page and the app runs three stages in order. First, `ingest.run()` walks every file in `fixtures/`, auto-detects the scanner format (Nessus `.nessus`, OpenVAS XML, Nmap XML, ZAP JSON, CIS-CAT folder, CSV) and parses each one into the shared `Finding` and `Asset` dataclasses. Second, `enrich.run()` pulls every unique CVE out of the register, looks each one up in the EPSS API and the CISA KEV catalog, and writes the probability and listing back onto the finding. Third, `score.run()` recomputes the composite score, assigns a tier and sets the SLA due date for every finding. Everything lands in a SQLite database so the lifecycle state survives between app launches.

**The five pages.**

| Page | What it shows |
|------|---------------|
| Overview | KPI cards (open, critical, KEV open, SLA compliance, total open risk) plus charts: findings by tier, open risk per asset, scanner coverage |
| Risk Register | Full sortable, filterable table of every finding with tier, composite, CVSS, EPSS, KEV, status and SLA due |
| Finding Detail | One finding at a time: raw scanner data, three LLM buttons (triage, justify, remediate), and the lifecycle state machine with a sign-off field |
| Executive Report | KPI header plus a one-click Llama-generated 150-word leadership narrative, downloadable as Markdown |
| Chat | Grounded Q&A over the open register with three canned suggestions ("if I can fix 5 this week, which 5") |

**How scoring works.** The formula is `Composite = CVSS_base x (0.4 + 0.6 x EPSS) x KEV_multiplier x AssetCriticality`. The `0.4 + 0.6 x EPSS` term means a finding always gets credit for its CVSS even when EPSS is zero, but EPSS can boost it up to 1.6x. KEV adds a flat 1.5x multiplier. Asset criticality is 0.5 for Low, 1.0 for Medium, 1.5 for High. The tier and SLA come from the final composite:

- **>= 9.0 or any KEV listing** -> Critical, 72-hour SLA
- **7.0 to 8.9** -> High, 7-day SLA
- **4.0 to 6.9** -> Medium, 30-day SLA
- **0.1 to 3.9** -> Low, 90-day SLA
- **< 0.1** -> Info, backlog

**How the LLM analyzes a finding.** For each finding, the Finding Detail page can run three separate prompts against the local Llama model. The **triage** prompt sends the scanner, title, CVE, CVSS, EPSS, KEV flag, asset name/OS and description, and asks for strict JSON with a verdict (`real`, `likely_fp`, `needs_manual`) and a one-sentence reason. The **rerank** prompt asks for a 1-2 sentence justification for why the finding sits where it does, weighing CVSS, EPSS, KEV and asset criticality. The **remediation** prompt asks for a terse plan with the exact patch or config change, a CIS/vendor reference, a rollback step, and a compensating control if patching is infeasible. The system prompt forbids "it depends", caps responses at 90 words and demands JSON when asked. All three outputs are saved to the finding row so re-opening a finding later shows the same analysis.

The **executive report** prompt is one-shot: we pass the top 5 open findings and four KPIs (open count, KEV open, SLA compliance, MTTR) and ask for a 150-word narrative with a one-sentence posture statement, the top-5 list, a trend sentence and one recommendation. The **analyst chat** page passes the top 40 open findings as system context and tells the LLM to ground every answer in that register and never invent findings not listed.

**Human sign-off.** The lifecycle state machine is built into the app, not left to the user to remember. A finding opens as Open. Clicking "Simulate patch + rescan" moves it to Awaiting Rescan and stamps the rescan timestamp. Only then does a "Verify closure (sign-off)" button appear, which asks for a sign-off name (pre-filled from the asset's owner field) and stamps `closed_at` and `closed_by` on the row. Nothing in the app will close a finding without going through this sequence. A "Reopen" button is available on closed findings for demo purposes but is clearly labeled as such.

**Our demo.** In the live demo we click "Run full pipeline" and watch the register fill with 10+ findings in a few seconds. The Overview page shows 1 Critical (Zerologon, KEV-listed) and 2 Highs. On Finding Detail we pick the PAN-OS GlobalProtect finding, click all three LLM buttons, and show the triage (verdict: real, reason: KEV-listed and unauthenticated), the justification and the remediation plan including rollback. On the Executive Report page we click "Generate executive narrative" and the LLM produces a leadership summary in under 10 seconds. On the Chat page we ask "if I can fix 5 this week, which 5 and why?" and the LLM answers using only findings from the current register.

## 4. Results

We ran the full `ingest -> enrich -> score` pipeline against the current `fixtures/` folder and verified each stage produced the expected output.

**Ingestion.** The pipeline successfully parsed every file in the fixtures folder: Nmap baseline XML (5 lab targets, service banners), OWASP ZAP baseline JSON (DVWA scan with multiple alerts), and the CSV of 10 seed findings covering high-impact real-world CVEs. Each finding was correctly assigned to an asset, and asset metadata (OS, criticality, owner) was preserved through the normalization step.

**Enrichment.** Every CVE in the register got an EPSS score and a KEV lookup on a fresh run. The CISA KEV catalog download and the EPSS batch fetch both succeeded on the first try, and the 24-hour cache meant subsequent runs completed in under a second with no outbound traffic. KEV-listed CVEs in our test set (Log4Shell CVE-2021-44228, EternalBlue CVE-2017-0144, Zerologon CVE-2020-1472, PAN-OS CVE-2024-3400, Confluence CVE-2022-26134, MOVEit CVE-2023-34362) were all correctly flagged with the 1.5x multiplier.

**Scoring and tiering.** The composite scoring pushed all six KEV-listed criticals to the top of the register, with Zerologon, Log4Shell, PAN-OS and MOVEit scoring the highest due to the combination of 10.0 CVSS, high EPSS and KEV listing. Asset criticality correctly boosted findings on the domain controller and firewall above equal-CVSS findings on the deliberately-vulnerable Metasploitable host, which is marked Low criticality. The EternalBlue finding on Metasploitable, despite a CVSS of 8.1 and KEV listing, still ended up ranked lower than the DC-hosted Zerologon because of the asset multiplier — which is exactly the behavior we wanted.

**LLM pass.** We ran all three LLM buttons on every seed finding. Triage returned valid JSON on every call. The LLM correctly flagged the "CSP header not set" ZAP finding as `likely_fp` on a lab-only DVWA host, and correctly flagged the Log4Shell, PAN-OS and Zerologon findings as `real` with reasons that cited either the KEV listing or the asset criticality. Remediation plans were specific (named the exact patch version for Confluence, named the Outlook security update for CVE-2023-23397, suggested the SMBv1 mitigation for EternalBlue) and always included a rollback step. The executive report was coherent and grounded in the KPIs we passed in.

**Lifecycle.** We walked three findings through the full Open -> Awaiting Rescan -> Closed path and confirmed that: the "Verify closure" button does not appear until a rescan is logged; the sign-off field is pre-filled from the asset owner; and the Executive Report page's SLA-compliance KPI drops the closed finding from the open count correctly.

**Performance.** On a 2024 laptop (16 GB RAM, no GPU), a full pipeline run from cold cache takes ~8 seconds; a warm-cache run takes ~2 seconds. Each LLM call takes 3-6 seconds. The executive report takes ~10 seconds. The app runs comfortably in the background during the demo.

**What should stay with a person.** The sign-off step, because a finding marked closed without a rescan is a worse problem than one that stays open an extra day. The acceptance decision on any Low-criticality finding we choose not to fix (for example, the EternalBlue instance on Metasploitable, which is lab-only). And every executive report — the LLM's draft should be read and edited before it goes to leadership.

## 5. Limitations

- The fixtures are a mix of real scan output (Nmap, ZAP) and a 10-row seed CSV with hand-curated high-impact CVEs. The seed rows let us show the full pipeline working on realistic data, but the overall sample is small.
- Two scanners (Nessus Essentials and CIS-CAT Lite) require vendor registration and activation codes. We documented the manual install in `lab/MANUAL_INSTALLS.md` but the `fixtures/` folder does not yet hold a `.nessus` or CIS-CAT XCCDF output, so those parsers are tested only on their unit-test fixtures.
- Rescans are simulated inside the Streamlit UI. In production the "Simulate patch + rescan" button would be replaced by an actual trigger into OpenVAS or Nessus; the state machine that follows is identical, but we have not wired the real rescan trigger yet.
- We checked LLM accuracy by eye on every finding but did not build a ground-truth file to measure triage accuracy as a percentage. We make no quantitative claim about how often the LLM is right.
- The LLM is Llama 3.1 8B running locally. It is adequate for the structured triage/justify/remediate prompts but will drift on open-ended chat questions that stray from the register; the Chat page partially mitigates this by grounding the system prompt on the top 40 open findings.
- The EPSS and KEV feeds are rate-limited by courtesy, not by key. If a user disables the 24-hour cache and runs the pipeline repeatedly, we could be throttled.
- The composite scoring formula weights are hardcoded. A production version should let a user tune the KEV multiplier and asset-criticality weights.
- Owner assignment is manual via the CSV; the app has no SSO or AD lookup to assign owners automatically.

## 6. What We Learned and Future Work

**What we learned.**

- Normalizing six different scanner formats into a single `Finding` dataclass was 80% of the engineering work. The LLM piece sits on top of a clean schema and would not have worked otherwise.
- Running the LLM locally on Llama 3.1 8B is fast enough for interactive use and removed any concern about sending scan output to a cloud API. The trade-off is that the model will occasionally produce a weaker justification than a frontier model would.
- The hardest design decision was the scoring formula. Our original version used `CVSS x EPSS` which gave zero weight to a 10.0 CVSS finding with a tiny EPSS (which is wrong — a known-dangerous CVE should not drop to zero just because the exploit market is quiet). The `0.4 + 0.6 x EPSS` floor fixed this and matched the tiering we wanted on our test set.
- Building the sign-off step into the app instead of relying on a wiki page meant we could prove during the demo that the app will not close a finding on its own.

**Future work.**

- **Daily EPSS + KEV refresh job.** A scheduled task that re-enriches and re-scores the register overnight, so overnight KEV additions bubble to the top before the morning stand-up.
- **Real rescan trigger.** Call out to the OpenVAS GMP API (or Nessus REST API) to trigger a targeted rescan of the affected host when "Simulate patch + rescan" is clicked.
- **DefectDojo as the aggregator.** Push findings to DefectDojo so the register is sharable across teams and integrates with existing Jira ticketing.
- **Score the LLM.** Build a ground-truth file over the 10 seed findings plus the ZAP alerts, and measure triage accuracy as a percentage over 50+ runs to see how stable the model is.
- **Asset discovery.** Run `nmap -sn` on the subnet and auto-create asset entries, so the asset inventory does not drift from the live network.
- **Role-based sign-off.** Require that the sign-off email match the asset owner, instead of accepting any text.
- **Export to PDF.** The executive report currently downloads as Markdown; a one-click PDF export would make it easier to attach to a leadership email.

## 7. Who Did What

| Member | What they did |
|------|---------------|
| Diego Bauer | Streamlit app shell, SQLite schema + store, ingestion parsers (Nmap, ZAP, Nessus, OpenVAS, CIS-CAT, CSV), composite scoring, lab stand-up in Docker, policy and SLA documentation |
| Vanit Patel | EPSS and KEV enrichment with caching, Ollama client wrapper, all five LLM prompt templates (triage / rerank / remediation / executive / chat), Overview + Register + Finding Detail + Executive Report + Chat pages, risk-register spreadsheet template |
| Both | Scoring-formula design, demo rehearsal, testing, final report and capstone presentation |
