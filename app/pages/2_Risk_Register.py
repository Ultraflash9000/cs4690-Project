"""Sortable, filterable register with drill-down to the detail page."""
from __future__ import annotations
import pandas as pd
import streamlit as st

from app.db.store import all_findings_df

st.set_page_config(page_title="Risk Register", layout="wide")
st.title("Risk Register")

df = all_findings_df()
if df.empty:
    st.info("No findings yet. Run the pipeline from the home page.")
    st.stop()

df["composite"] = pd.to_numeric(df["composite"], errors="coerce").fillna(0.0)
df["cvss"] = pd.to_numeric(df["cvss"], errors="coerce").fillna(0.0)
df["epss"] = pd.to_numeric(df["epss"], errors="coerce").fillna(0.0)
df["kev"] = df["kev"].astype(int).map({1: "Y", 0: ""})

# Sidebar filters
with st.sidebar:
    st.header("Filters")
    tier_sel = st.multiselect("Tier", ["Critical", "High", "Medium", "Low", "Info"],
                              default=["Critical", "High", "Medium"])
    status_sel = st.multiselect("Status", sorted(df["status"].unique()),
                                default=[s for s in sorted(df["status"].unique())
                                         if s not in {"Closed", "False Positive"}])
    scanner_sel = st.multiselect("Scanner", sorted(df["scanner"].unique()),
                                 default=sorted(df["scanner"].unique()))
    kev_only = st.checkbox("KEV only")
    min_comp = st.slider("Min composite", 0.0, 15.0, 0.0, 0.5)

mask = (
    df["tier"].isin(tier_sel)
    & df["status"].isin(status_sel)
    & df["scanner"].isin(scanner_sel)
    & (df["composite"] >= min_comp)
)
if kev_only:
    mask &= df["kev"] == "Y"

view = df[mask].copy()
st.caption(f"{len(view)} of {len(df)} findings shown")

columns = [
    "finding_id", "tier", "composite", "cvss", "epss", "kev",
    "scanner", "cve", "title", "asset_name", "asset_criticality",
    "status", "discovered", "sla_due",
]
st.dataframe(
    view[columns],
    use_container_width=True,
    hide_index=True,
    column_config={
        "composite": st.column_config.NumberColumn("Composite", format="%.2f"),
        "cvss": st.column_config.NumberColumn("CVSS", format="%.1f"),
        "epss": st.column_config.NumberColumn("EPSS", format="%.3f"),
        "title": st.column_config.TextColumn("Title", width="large"),
        "sla_due": st.column_config.TextColumn("SLA Due"),
    },
    height=620,
)

st.caption("Click a row to copy a finding_id, then paste it into Finding Detail.")
