"""Prompt templates and runners for the four LLM passes."""
from __future__ import annotations
import json
from textwrap import dedent

from . import client

SYSTEM = dedent("""
    You are a vulnerability-management analyst assisting a human operator.
    You read scanner findings plus threat-intel context and produce short,
    auditable guidance. Rules:
    - Be concrete and specific; name the technique, the port, the CVE, the fix.
    - Never say "it depends"; pick the best call and name it.
    - Keep responses under 90 words unless asked otherwise.
    - When asked for JSON, respond with JSON only, no prose, no fences.
""").strip()


def triage(finding: dict) -> dict:
    """Flag a finding as real, likely_fp, or needs_manual with a 1-sentence reason."""
    prompt = dedent(f"""
        Classify this vulnerability finding as one of: real, likely_fp, needs_manual.
        Return STRICT JSON with keys verdict and reason.

        finding:
        - scanner: {finding.get('scanner')}
        - title: {finding.get('title')}
        - cve: {finding.get('cve') or 'none'}
        - cvss: {finding.get('cvss')}
        - epss: {finding.get('epss')}
        - kev: {finding.get('kev')}
        - asset: {finding.get('asset_name')} ({finding.get('asset_os')})
        - description: {(finding.get('description') or '')[:400]}

        JSON only.
    """).strip()
    resp = client.generate(prompt, system=SYSTEM, format="json", temperature=0.1)
    try:
        return client.parse_json(resp)
    except Exception:  # noqa: BLE001
        return {"verdict": "needs_manual", "reason": resp[:200] or "LLM returned no JSON"}


def rerank(finding: dict) -> str:
    """Return a 1-2 sentence justification for the finding's position in the register."""
    prompt = dedent(f"""
        Explain in 1-2 sentences why this finding should (or should not) be prioritized
        this week. Weigh CVSS, EPSS, KEV, and asset criticality. Do not add preamble;
        write only the justification.

        - scanner: {finding.get('scanner')}
        - title: {finding.get('title')}
        - cve: {finding.get('cve') or 'none'}
        - cvss: {finding.get('cvss')}
        - epss: {finding.get('epss')}
        - kev: {bool(finding.get('kev'))}
        - asset: {finding.get('asset_name')} ({finding.get('asset_criticality')} criticality)
        - composite: {finding.get('composite')}
    """).strip()
    return client.generate(prompt, system=SYSTEM, temperature=0.2)


def remediation_advice(finding: dict) -> str:
    """Produce a terse remediation plan including a rollback note."""
    prompt = dedent(f"""
        Write a remediation plan (<=90 words) for this finding. Include:
        - the exact patch / config change / mitigation
        - a CIS Benchmark or vendor advisory reference if applicable
        - a rollback step
        - a compensating control if patching is infeasible

        Finding:
        - title: {finding.get('title')}
        - cve: {finding.get('cve') or 'none'}
        - cvss: {finding.get('cvss')}, epss: {finding.get('epss')}, kev: {bool(finding.get('kev'))}
        - asset: {finding.get('asset_name')} ({finding.get('asset_os')})
        - existing solution text (if any): {(finding.get('remediation') or '')[:300]}
    """).strip()
    return client.generate(prompt, system=SYSTEM, temperature=0.2)


def executive_report(top_findings: list[dict], kpis: dict) -> str:
    """Generate a short leadership narrative."""
    bullets = "\n".join(
        f"- [{f['tier']}] {f['title']} ({f.get('cve') or 'no-cve'}) on {f['asset_name']} - composite {f['composite']}"
        for f in top_findings[:5]
    )
    prompt = dedent(f"""
        Write a 150-word executive summary for leadership covering this cycle's
        vulnerability posture. Use plain English, no jargon. Structure:
        1) One sentence on overall posture.
        2) Top-5 priorities (list).
        3) One sentence on trend vs. prior cycle (treat the KPIs as authoritative).
        4) One recommendation.

        KPIs:
        - Open findings: {kpis.get('open')}
        - KEV open: {kpis.get('kev_open')}
        - SLA compliance: {kpis.get('sla_compliance')}%
        - MTTR (days): {kpis.get('mttr_days')}

        Top 5 by composite:
        {bullets}
    """).strip()
    return client.generate(prompt, system=SYSTEM, temperature=0.3)


def analyst_chat(user_message: str, register_context: list[dict]) -> str:
    """Grounded Q&A using the register as context. Used by the Chat page."""
    context = "\n".join(
        f"- {f['finding_id']} [{f['tier']}] {f['title']} cve={f.get('cve') or '-'} "
        f"cvss={f['cvss']} epss={f['epss']} kev={bool(f['kev'])} asset={f['asset_name']} composite={f['composite']}"
        for f in register_context[:40]
    )
    system_msg = SYSTEM + "\nThe following is the current open register. Ground every answer in it; never invent findings not listed."
    messages = [
        {"role": "system", "content": system_msg + "\n\nRegister:\n" + context},
        {"role": "user", "content": user_message},
    ]
    return client.chat(messages, temperature=0.2)
