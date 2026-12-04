import streamlit as st
import pandas as pd
from pathlib import Path
from sentinelx.engine import analyze_file, analyze_text
from sentinelx.storage import init_db, save_alerts, load_alerts
from sentinelx.reporting import export_csv, export_json

st.set_page_config(page_title="SentinelX SOC", page_icon="🛡️", layout="wide")
init_db()
st.title("🛡️ SentinelX — SOC Monitoring & Threat Detection")
st.caption("Defensive security analytics • Rule-based detection • MITRE ATT&CK mapping")

with st.sidebar:
    st.header("Log input")
    uploaded = st.file_uploader("Upload a .log or .txt file", type=["log", "txt"])
    st.info("Use only logs you own or are authorized to analyze.")
    run_demo = st.button("Analyze included demo logs", use_container_width=True)

alerts = []
if uploaded is not None:
    content = uploaded.getvalue().decode("utf-8", errors="replace")
    alerts = analyze_text(content, source=uploaded.name)
elif run_demo:
    demo = Path("data/sample_auth.log").read_text(encoding="utf-8")
    alerts = analyze_text(demo, source="sample_auth.log")

if alerts:
    save_alerts(alerts)
    st.success(f"Analysis complete: {len(alerts)} alert(s) generated.")

history = load_alerts()
if history:
    df = pd.DataFrame(history)
    c1, c2, c3 = st.columns(3)
    c1.metric("Total alerts stored", len(df))
    c2.metric("High severity", int((df["severity"] == "HIGH").sum()))
    c3.metric("Unique source IPs", int(df["src_ip"].nunique()))
    st.subheader("Recent security alerts")
    st.dataframe(df[["timestamp","severity","rule_id","title","src_ip","description","mitre_id"]].tail(100),
                 use_container_width=True, hide_index=True)
    st.download_button("Download CSV report", export_csv(history), "sentinelx_alerts.csv", "text/csv")
    st.download_button("Download JSON report", export_json(history), "sentinelx_alerts.json", "application/json")
else:
    st.info("Upload a log file or run the included demo to see detections.")

st.subheader("Detection coverage")
st.markdown("""
- **Brute force:** repeated authentication failures from one IP
- **Password spraying heuristic:** failures across multiple usernames from one IP
- **Successful login after failures:** possible account compromise signal
- **Suspicious privileged activity:** sudo / administrator activity indicators
- **IOC match:** exact match against the local indicator list
- **Port scan heuristic:** repeated distinct destination ports from one source
""")
st.caption("SentinelX is a learning and triage aid, not a replacement for an enterprise SIEM or incident-response process.")
