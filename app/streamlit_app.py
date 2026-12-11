"""SentinelRank - LLM-Assisted Risk-Based Vulnerability Management.

Entry page: project overview + ingest/enrich/score pipeline control.
"""
from __future__ import annotations
import streamlit as st

from app import ingest, enrich, score
from app.db.store import init_db, all_findings_df, all_assets_df, reset_all_lifecycle
from app.llm import client as llm_client
from app.config import FIXTURES_DIR, OLLAMA_MODEL

st.set_page_config(
    page_title="SentinelRank",
    page_icon="chart_with_upwards_trend",
    layout="wide",
)

init_db()

st.title("SentinelRank")
st.caption("LLM-assisted risk-based vulnerability management  -  CyberOps Capstone")

col1, col2, col3 = st.columns(3)

with col1:
    st.subheader("Pipeline")
    if st.button("Ingest fixtures", use_container_width=True):
        with st.spinner("Parsing fixtures..."):
            report = ingest.run()
        st.success(f"ingested {report['total_findings']} findings on {report['total_assets']} assets")
        with st.expander("per-file breakdown"):
            st.json(report["files"])
    if st.button("Enrich (EPSS + KEV)", use_container_width=True):
        with st.spinner("Fetching EPSS + CISA KEV..."):
            e = enrich.run()
        st.success(f"enriched {e['cves']} CVEs. KEV hits: {e['kev_hits']}, EPSS hits: {e['epss_hits']} (KEV catalog size: {e['kev_catalog_size']})")
    if st.button("Score (composite + tier + SLA)", use_container_width=True):
        with st.spinner("Scoring..."):
            s = score.run()
        st.success(f"scored {s['updated']} findings")
    if st.button("Run full pipeline", type="primary", use_container_width=True):
        with st.spinner("ingest -> enrich -> score ..."):
            r = ingest.run()
            e = enrich.run()
            s = score.run()
        df_post = all_findings_df()
        open_n = int((df_post["status"] == "Open").sum())
        await_n = int((df_post["status"] == "Awaiting Rescan").sum())
        closed_n = int((df_post["status"] == "Closed").sum())
        kev_open = int(((df_post["status"] == "Open") & (df_post["kev"].astype(int) == 1)).sum())
        st.success(
            f"parsed from scans: {r['total_findings']}  |  in register: {s['updated']}  |  "
            f"kev hits enriched: {e['kev_hits']}"
        )
        st.info(
            f"**Lifecycle after this run** — Open: {open_n}  |  "
            f"Awaiting rescan: {await_n}  |  Closed: {closed_n}  |  KEV open: {kev_open}"
        )

with col2:
    st.subheader("Data")
    df = all_findings_df()
    st.metric("Findings in register", len(df))
    st.metric("Assets", len(all_assets_df()))
    if not df.empty:
        tiers = df["tier"].value_counts().to_dict()
        for t in ("Critical", "High", "Medium", "Low", "Info"):
            st.metric(f"{t}", int(tiers.get(t, 0)))

with col3:
    st.subheader("LLM")
    if llm_client.available():
        st.success(f"Ollama up on {llm_client.OLLAMA_HOST.rsplit('/', 1)[-1] or llm_client.OLLAMA_HOST}")
        if llm_client.have_model():
            st.success(f"model present: {OLLAMA_MODEL}")
        else:
            st.warning(f"model not found: {OLLAMA_MODEL}  -  run 'ollama pull {OLLAMA_MODEL}'")
    else:
        st.error("Ollama not reachable at " + llm_client.OLLAMA_HOST)
        st.caption("Start it from the Ollama system tray or run 'ollama serve'.")

    st.markdown("**Fixtures folder**")
    st.code(str(FIXTURES_DIR), language=None)
    files = sorted(p.name for p in FIXTURES_DIR.iterdir() if not p.name.startswith("."))
    st.caption(" | ".join(files) if files else "(empty)")

st.divider()
st.markdown(
    "Use the **pages in the sidebar**: Overview (KPIs + charts), "
    "Risk Register (sortable table), Finding Detail (LLM triage + remediation), "
    "Executive Report (one-click leadership narrative), Chat (grounded Q&A)."
)

with st.expander("Demo utilities (rehearsal only)"):
    st.caption(
        "Use between demo runs to restore every finding to Open and wipe "
        "patch / rescan / closure timestamps and LLM notes. Does not re-ingest; "
        "run the pipeline again if you need fresh LLM output."
    )
    confirm = st.checkbox("I understand this wipes lifecycle state for every finding.")
    if st.button("Reset all findings to Open", disabled=not confirm):
        n = reset_all_lifecycle()
        st.success(f"Reset {n} findings to Open. Lifecycle cleared.")
