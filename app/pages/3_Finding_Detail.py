"""Per-finding drill-down: raw data + LLM triage, rerank, remediation, lifecycle."""
from __future__ import annotations
from datetime import datetime, timezone

import streamlit as st

from app.db.store import all_findings_df, update_finding_fields
from app.llm import prompts, client as llm_client


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

st.set_page_config(page_title="Finding Detail", layout="wide")
st.title("Finding Detail")

df = all_findings_df()
if df.empty:
    st.info("No findings yet. Run the pipeline from the home page.")
    st.stop()

options = df.apply(
    lambda r: f"{r['finding_id']}  -  [{r['tier']}]  {r['title'][:70]} ({r['asset_name']})",
    axis=1,
).tolist()
labels = dict(zip(df["finding_id"], options))

picked = st.selectbox("Pick a finding", list(labels.keys()),
                      format_func=lambda fid: labels.get(fid, fid))
row = df[df["finding_id"] == picked].iloc[0].to_dict()

c1, c2 = st.columns([2, 1])
with c1:
    st.subheader(row["title"])
    st.caption(f"{row['scanner']}  |  {row['cve'] or 'no CVE'}  |  asset: {row['asset_name']} ({row['asset_criticality']})")
    st.markdown(f"**Description**\n\n{row['description'] or '_(none)_'}")
    if row.get("remediation"):
        st.markdown(f"**Scanner-supplied remediation**\n\n{row['remediation']}")

with c2:
    st.metric("Composite", f"{row['composite']:.2f}")
    st.metric("CVSS", f"{row['cvss']:.1f}")
    st.metric("EPSS", f"{row['epss']:.3f}")
    st.metric("KEV", "Yes" if row["kev"] else "No")
    st.metric("Tier", row["tier"])
    st.metric("Status", row["status"])
    st.metric("SLA Due", row["sla_due"] or "-")

st.divider()
st.subheader("LLM analyst assistance")
if not llm_client.available():
    st.error("Ollama is not reachable; LLM actions disabled. Start it and reload.")
else:
    ca, cb, cc = st.columns(3)
    with ca:
        if st.button("Triage (real / likely FP / needs manual)", use_container_width=True):
            with st.spinner("Asking Llama..."):
                r = prompts.triage(row)
            summary = f"{r.get('verdict','?').upper()}: {r.get('reason','')}"
            update_finding_fields(row["finding_id"], llm_triage=summary)
            st.session_state["triage"] = summary
    with cb:
        if st.button("Justify prioritization", use_container_width=True):
            with st.spinner("Asking Llama..."):
                j = prompts.rerank(row)
            update_finding_fields(row["finding_id"], llm_justification=j)
            st.session_state["justification"] = j
    with cc:
        if st.button("Remediation advice", use_container_width=True):
            with st.spinner("Asking Llama..."):
                adv = prompts.remediation_advice(row)
            update_finding_fields(row["finding_id"], llm_remediation=adv)
            st.session_state["remediation"] = adv

    triage = st.session_state.get("triage") or row.get("llm_triage")
    if triage:
        st.markdown("**Triage**")
        st.info(triage)
    justification = st.session_state.get("justification") or row.get("llm_justification")
    if justification:
        st.markdown("**Prioritization justification**")
        st.info(justification)
    remediation = st.session_state.get("remediation") or row.get("llm_remediation")
    if remediation:
        st.markdown("**Remediation plan**")
        st.info(remediation)

    st.caption("All LLM output is advisory. Nothing here closes a finding; closures require a rescan and human sign-off.")

st.divider()
st.subheader("Lifecycle")

status = row["status"]
lc1, lc2 = st.columns([1, 2])
with lc1:
    st.metric("Current status", status)
    if row.get("remediation_applied_at"):
        st.caption(f"Patched: {row['remediation_applied_at']}")
    if row.get("last_rescan_at"):
        st.caption(f"Last rescan: {row['last_rescan_at']} ({row.get('last_rescan_result') or '-'})")
    if row.get("closed_at"):
        st.caption(f"Closed: {row['closed_at']} by {row.get('closed_by') or '-'}")

with lc2:
    if status in ("Open", "In Progress"):
        if st.button("Simulate patch + rescan", type="primary", use_container_width=True):
            now = _now_iso()
            update_finding_fields(
                row["finding_id"],
                status="Awaiting Rescan",
                remediation_applied_at=now,
                last_rescan_at=now,
                last_rescan_result="clean",
            )
            st.rerun()
        st.caption(
            "Simulates an engineer applying the fix and the scanner running again. "
            "In production this button is replaced by an actual rescan from OpenVAS or Nessus; "
            "the state machine that follows is identical."
        )
    elif status == "Awaiting Rescan":
        st.success(
            f"Rescan: {row.get('last_rescan_result') or 'clean'} at "
            f"{row.get('last_rescan_at') or '-'}. Ready for owner sign-off."
        )
        default_signer = row.get("asset_owner") or "owner"
        signer = st.text_input(
            "Sign-off name / email",
            value=default_signer,
            key=f"signer_{row['finding_id']}",
            help="The person accepting that the fix is verified. Pre-filled from the asset's owner.",
        )
        if st.button("Verify closure (sign-off)", type="primary", use_container_width=True):
            update_finding_fields(
                row["finding_id"],
                status="Closed",
                closed_at=_now_iso(),
                closed_by=(signer or default_signer).strip(),
            )
            st.rerun()
        st.caption("Human confirmation step. The app does not close a finding on its own.")
    elif status == "Closed":
        st.info("This finding is closed. Click below to reopen for demo purposes.")
        if st.button("Reopen (reset lifecycle)", use_container_width=True):
            update_finding_fields(
                row["finding_id"],
                status="Open",
                remediation_applied_at=None,
                last_rescan_at=None,
                last_rescan_result=None,
                closed_at=None,
                closed_by=None,
            )
            st.rerun()
    else:
        st.caption(f"No lifecycle action available for status '{status}'.")
