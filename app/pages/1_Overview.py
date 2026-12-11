"""KPI dashboard: MTTR, SLA compliance, open risk per asset, KEV coverage."""
from __future__ import annotations
from datetime import date, datetime

import pandas as pd
import plotly.express as px
import streamlit as st

from app.db.store import all_findings_df

st.set_page_config(page_title="Overview", layout="wide")
st.title("Overview")

df = all_findings_df()
if df.empty:
    st.info("No findings yet. Run the pipeline from the home page.")
    st.stop()

# Normalize types
df["composite"] = pd.to_numeric(df["composite"], errors="coerce").fillna(0.0)
df["cvss"] = pd.to_numeric(df["cvss"], errors="coerce").fillna(0.0)
df["epss"] = pd.to_numeric(df["epss"], errors="coerce").fillna(0.0)
df["kev"] = df["kev"].astype(int)


def _parse_date(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


df["discovered_d"] = df["discovered"].apply(_parse_date)
df["sla_due_d"] = df["sla_due"].apply(_parse_date)
today = date.today()
open_mask = df["status"].isin(["Open", "In Progress", "Awaiting Rescan"])
open_df = df[open_mask].copy()

overdue_mask = open_df["sla_due_d"].apply(lambda d: bool(d and d < today))

# KPI row
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Open findings", int(open_mask.sum()))
c2.metric("Critical open", int((open_df["tier"] == "Critical").sum()))
c3.metric("KEV open", int(open_df["kev"].sum()))
sla_pct = 100 if open_df.empty else round(100 * (1 - overdue_mask.sum() / len(open_df)), 1)
c4.metric("SLA compliance", f"{sla_pct}%")
c5.metric("Total open risk", f"{open_df['composite'].sum():.0f}")

st.divider()

left, right = st.columns(2)

with left:
    st.subheader("Open findings by tier")
    tier_order = ["Critical", "High", "Medium", "Low", "Info"]
    tier_counts = (
        open_df["tier"].value_counts().reindex(tier_order).fillna(0).astype(int)
    )
    fig = px.bar(
        x=tier_counts.index, y=tier_counts.values,
        labels={"x": "Tier", "y": "Findings"},
        color=tier_counts.index,
        color_discrete_map={
            "Critical": "#C00000", "High": "#E88A1A", "Medium": "#EFB810",
            "Low": "#7FB069", "Info": "#B7B7B7",
        },
    )
    fig.update_layout(showlegend=False, height=360, margin=dict(l=10, r=10, t=10, b=10))
    st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("Open risk per asset (top 10)")
    per_asset = (
        open_df.groupby("asset_name")["composite"].sum().sort_values(ascending=False).head(10)
    )
    fig = px.bar(
        x=per_asset.values, y=per_asset.index, orientation="h",
        labels={"x": "Composite risk sum", "y": "Asset"},
    )
    fig.update_layout(height=360, margin=dict(l=10, r=10, t=10, b=10),
                      yaxis={"categoryorder": "total ascending"})
    st.plotly_chart(fig, use_container_width=True)

st.subheader("Scanner coverage")
sc = df["scanner"].value_counts()
fig = px.pie(values=sc.values, names=sc.index, hole=0.5)
fig.update_layout(height=320, margin=dict(l=10, r=10, t=10, b=10))
st.plotly_chart(fig, use_container_width=True)
