"""Grounded analyst chat (the 'if I fix 5 this week, which 5 and why' page)."""
from __future__ import annotations
import pandas as pd
import streamlit as st

from app.db.store import all_findings_df
from app.llm import prompts, client as llm_client

st.set_page_config(page_title="Analyst Chat", layout="wide")
st.title("Analyst Chat")
st.caption("Grounded in the current open register. The LLM cannot see findings not listed below.")

df = all_findings_df()
if df.empty:
    st.info("No findings yet. Run the pipeline from the home page.")
    st.stop()

df["composite"] = pd.to_numeric(df["composite"], errors="coerce").fillna(0.0)
df["kev"] = df["kev"].astype(int)
open_df = df[df["status"].isin(["Open", "In Progress", "Awaiting Rescan"])] \
            .sort_values("composite", ascending=False)

with st.expander(f"Register context sent to the LLM ({min(len(open_df), 40)} rows)"):
    st.dataframe(open_df.head(40)[["finding_id", "tier", "composite", "cve", "title", "asset_name", "kev"]],
                 hide_index=True, use_container_width=True)

if "chat" not in st.session_state:
    st.session_state["chat"] = []

for msg in st.session_state["chat"]:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

if not llm_client.available():
    st.error("Ollama is not reachable; chat disabled.")
else:
    suggestions = [
        "If I can fix only 5 findings this week, which 5 and why?",
        "Which open findings are KEV-listed and still overdue?",
        "Group the open register by owner and list the top risk per owner.",
    ]
    cols = st.columns(len(suggestions))
    for i, s in enumerate(suggestions):
        if cols[i].button(s, use_container_width=True):
            st.session_state["_pending"] = s

    user_msg = st.chat_input("Ask about the current register...")
    if st.session_state.get("_pending"):
        user_msg = st.session_state.pop("_pending")

    if user_msg:
        st.session_state["chat"].append({"role": "user", "content": user_msg})
        with st.chat_message("user"):
            st.markdown(user_msg)
        with st.chat_message("assistant"):
            with st.spinner("Llama..."):
                reply = prompts.analyst_chat(user_msg, open_df.to_dict(orient="records"))
            st.markdown(reply)
        st.session_state["chat"].append({"role": "assistant", "content": reply})
