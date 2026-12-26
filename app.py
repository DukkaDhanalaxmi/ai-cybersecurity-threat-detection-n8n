import streamlit as st
import pandas as pd
import requests
from datetime import datetime, timezone
import plotly.express as px

st.set_page_config(
    page_title="AI Cybersecurity Threat Detection",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI Cybersecurity Threat Detection")
st.caption("Streamlit dashboard connected to your n8n + Gemini threat-analysis workflow.")

# Styling
st.markdown("""
<style>
.block-container {padding-top: 1.8rem;}
[data-testid="stMetric"] {
    background: rgba(120, 120, 120, 0.08);
    border: 1px solid rgba(120, 120, 120, 0.18);
    padding: 14px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

if "events" not in st.session_state:
    st.session_state.events = []

def get_webhook_url():
    try:
        return st.secrets.get("N8N_WEBHOOK_URL", "")
    except Exception:
        return ""

webhook_url = get_webhook_url()

with st.sidebar:
    st.header("Connection")
    if webhook_url:
        st.success("n8n webhook URL configured")
    else:
        st.warning("Add N8N_WEBHOOK_URL in Streamlit Secrets.")
    st.markdown("---")
    st.markdown("**Workflow**")
    st.write("Streamlit → n8n Webhook → Rules + Gemini → Google Sheets / Gmail")
    st.markdown("---")
    st.caption("Educational defensive prototype. Review alerts manually; this app does not block IPs or users.")

events_df = pd.DataFrame(st.session_state.events)
total = len(events_df)
suspicious = int(events_df["status"].isin(["Submitted", "Accepted", "Analyzed"]).sum()) if total else 0
critical = int((events_df["risk_level"] == "CRITICAL").sum()) if total and "risk_level" in events_df else 0

m1, m2, m3 = st.columns(3)
m1.metric("Events submitted this session", total)
m2.metric("Events sent to n8n", suspicious)
m3.metric("Critical results returned", critical)

tab_dashboard, tab_detect, tab_history, tab_about = st.tabs(
    ["📊 Dashboard", "🔎 Detect a Threat", "🧾 Event History", "ℹ️ About"]
)

with tab_detect:
    st.subheader("Submit a security event")
    st.write("Enter a simulated or authorized security log event. Do not submit real personal or confidential data.")
    with st.form("threat_event_form"):
        c1, c2 = st.columns(2)
        with c1:
            username = st.text_input("Username", placeholder="e.g. analyst01")
            source_ip = st.text_input("Source IPv4 address", placeholder="e.g. 198.51.100.23")
            event_type = st.selectbox(
                "Event type",
                ["login_failed", "login_success", "data_export", "privilege_escalation",
                 "admin_access", "bulk_download", "config_change", "mfa_disabled",
                 "api_key_created"]
            )
            failed_attempts = st.number_input("Failed login attempts", min_value=0, max_value=1000, value=0, step=1)
        with c2:
            device = st.text_input("Device / browser", value="Windows Chrome")
            country = st.selectbox("Country", ["India", "United States", "United Kingdom", "Russia", "Brazil", "Other"])
            event_time = st.datetime_input if False else None
            timestamp = st.text_input(
                "Event timestamp (ISO 8601)",
                value=datetime.now(timezone.utc).isoformat(timespec="seconds")
            )
        submitted = st.form_submit_button("Analyze security event", type="primary", use_container_width=True)

    if submitted:
        if not webhook_url:
            st.error("Webhook URL is missing. Configure N8N_WEBHOOK_URL in Streamlit Secrets first.")
        elif not username.strip() or not source_ip.strip() or not device.strip() or not country.strip():
            st.error("Please complete all required fields.")
        else:
            payload = {
                "username": username.strip(),
                "source_ip": source_ip.strip(),
                "event_type": event_type,
                "failed_login_attempts": int(failed_attempts),
                "device": device.strip(),
                "country": country,
                "timestamp": timestamp.strip()
            }
            try:
                with st.spinner("Sending event to n8n..."):
                    response = requests.post(webhook_url, json=payload, timeout=30)
                record = {
                    "submitted_at": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                    "username": username.strip(),
                    "source_ip": source_ip.strip(),
                    "event_type": event_type,
                    "country": country,
                    "status": "Accepted" if response.status_code in (200, 202) else "Rejected",
                    "risk_level": "Pending",
                    "risk_score": None,
                    "details": response.text[:1000]
                }
                try:
                    result = response.json()
                    if isinstance(result, dict):
                        record["risk_level"] = str(result.get("risk_level", result.get("riskLevel", "Pending"))).upper()
                        record["risk_score"] = result.get("risk_score", result.get("riskScore"))
                        record["details"] = result.get("ai_explanation", result.get("message", response.text[:1000]))
                except ValueError:
                    result = None

                st.session_state.events.insert(0, record)
                if response.status_code in (200, 202):
                    st.success(f"n8n accepted the event (HTTP {response.status_code}).")
                    if record["risk_level"] != "Pending":
                        st.subheader("Analysis result")
                        st.write(record["details"])
                        st.write(f"Risk level: **{record['risk_level']}**")
                        if record["risk_score"] is not None:
                            st.metric("Risk score", record["risk_score"])
                    else:
                        st.info(
                            "Your current n8n workflow responds with HTTP 202 before its Gemini analysis finishes. "
                            "This confirms receipt, not the final threat verdict. Check Google Sheets/Gmail for the completed result, "
                            "or update n8n to return the analysis after it finishes."
                        )
                else:
                    st.error(f"n8n returned HTTP {response.status_code}: {response.text[:500]}")
            except requests.RequestException as exc:
                st.error(f"Could not reach the n8n webhook: {exc}")

with tab_dashboard:
    st.subheader("Security activity overview")
    if events_df.empty:
        st.info("No events submitted in this browser session yet. Open **Detect a Threat** to send a test event.")
    else:
        left, right = st.columns(2)
        with left:
            by_type = events_df.groupby("event_type").size().reset_index(name="count")
            fig = px.bar(by_type, x="event_type", y="count", title="Events by type")
            st.plotly_chart(fig, use_container_width=True)
        with right:
            by_status = events_df.groupby("status").size().reset_index(name="count")
            fig = px.pie(by_status, names="status", values="count", title="Submission status")
            st.plotly_chart(fig, use_container_width=True)
        st.caption("These charts show events submitted during this Streamlit session only—not the complete Google Sheets history.")

with tab_history:
    st.subheader("Events submitted in this session")
    if events_df.empty:
        st.info("Your submitted events will appear here.")
    else:
        display_cols = ["submitted_at", "username", "source_ip", "event_type", "country", "status", "risk_level", "risk_score"]
        st.dataframe(events_df[display_cols], use_container_width=True, hide_index=True)
        csv = events_df.to_csv(index=False).encode("utf-8")
        st.download_button("Download session event history (CSV)", csv, "security_events.csv", "text/csv")

with tab_about:
    st.subheader("How the system works")
    st.markdown("""
    1. The dashboard sends a security event to your n8n webhook.
    2. n8n validates and normalizes the event.
    3. Rule-based checks calculate an initial risk score.
    4. Gemini analyzes events with suspicious signals.
    5. n8n logs events to Google Sheets and sends Gmail alerts according to risk.

    **Important:** This is an educational prototype, not a production SIEM or an automated incident-response system.
    """)

st.divider()
st.caption("Built with Streamlit • Connected to n8n • AI analysis by Google Gemini")
