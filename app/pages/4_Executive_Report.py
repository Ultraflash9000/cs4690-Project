"""One-click executive narrative generation."""
from __future__ import annotations
from datetime import date, datetime

import pandas as pd
import streamlit as st

from app.db.store import all_findings_df
from app.llm import prompts, client as llm_client

st.set_page_config(page_title="Executive Report", layout="wide")
st.title("Executive Report")

df = all_findings_df()
if df.empty:
    st.info("No findings yet. Run the pipeline from the home page.")
    st.stop()

df["composite"] = pd.to_numeric(df["composite"], errors="coerce").fillna(0.0)
df["kev"] = df["kev"].astype(int)

open_df = df[df["status"].isin(["Open", "In Progress", "Awaiting Rescan"])].copy()
today = date.today()


def _parse(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


open_df["sla_due_d"] = open_df["sla_due"].apply(_parse)
overdue = open_df["sla_due_d"].apply(lambda d: bool(d and d < today)).sum()
sla_pct = 100 if open_df.empty else round(100 * (1 - overdue / len(open_df)), 1)
closed = df[df["status"] == "Closed"]
mttr_days = 0
if not closed.empty:
    # if we had close dates we'd compute properly; use median age as a stand-in
    closed["d"] = closed["discovered"].apply(_parse)
    ages = [(today - d).days for d in closed["d"] if d]
    if ages:
        mttr_days = round(sum(ages) / len(ages), 1)

kpis = {
    "open": int(len(open_df)),
    "kev_open": int(open_df["kev"].sum()),
    "sla_compliance": sla_pct,
    "mttr_days": mttr_days,
}

c1, c2, c3, c4 = st.columns(4)
c1.metric("Open", kpis["open"])
c2.metric("KEV open", kpis["kev_open"])
c3.metric("SLA compliance", f"{kpis['sla_compliance']}%")
c4.metric("MTTR (days)", kpis["mttr_days"])

top5 = open_df.sort_values("composite", ascending=False).head(5).to_dict(orient="records")
st.subheader("Top 5 priorities")
st.dataframe(
    pd.DataFrame(top5)[["finding_id", "tier", "composite", "cve", "title", "asset_name"]],
    hide_index=True,
    use_container_width=True,
)

st.divider()
if not llm_client.available():
    st.error("Ollama is not reachable; cannot generate narrative.")
else:
    if st.button("Generate executive narrative", type="primary"):
        with st.spinner("Asking Llama..."):
            text = prompts.executive_report(top5, kpis)
        st.session_state["exec_report"] = text
    rep = st.session_state.get("exec_report")
    if rep:
        st.markdown("### Narrative")
        st.markdown(rep)
        st.download_button(
            "Download as Markdown",
            data=f"# SentinelRank Executive Report\n\n_{date.today().isoformat()}_\n\n{rep}\n",
            file_name=f"sentinelrank_exec_{date.today().isoformat()}.md",
            mime="text/markdown",
        )
