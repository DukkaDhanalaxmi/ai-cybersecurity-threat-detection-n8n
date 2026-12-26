# AI Cybersecurity Threat Detection System (n8n)

Visual n8n workflow (no custom Code nodes) that receives security events by webhook, scores them with deterministic rules plus Google Gemini, logs them to Google Sheets and emails alerts through Gmail.

## Flow
1. Webhook POST `/security-threat-detection` receives: username, source_ip, event_type, failed_login_attempts, device, country, timestamp.
2. Validation: invalid events get a 400 response and are logged to the `Processing Failures` sheet tab.
3. Valid events get a 202 response, duplicates are skipped (event ID = username|ip|event_type|timestamp).
4. Deterministic rules score the event (repeated failed logins, sensitive action, off-hours, unexpected country, success after failures).
5. If any rule matches, Gemini returns JSON (threat type, risk level, score, confidence, explanation, recommended action). If Gemini fails or returns invalid JSON, the rules-only fallback is used.
6. The AI score is validated (0-100, never below the rule score, at most +30 above it) and mapped to LOW / MEDIUM / HIGH / CRITICAL.
7. Every event is appended to the `Security Events` sheet tab. If logging fails, an email is sent.
8. MEDIUM, HIGH and CRITICAL events send a Gmail alert. LOW is log-only. Nothing is blocked automatically.

## Setup
- Import or recreate the workflow in n8n and connect credentials: Google Gemini (PaLM) API, Google Sheets OAuth2, Gmail OAuth2.
- Create a Google Sheet with tabs `Security Events` and `Processing Failures`, with header columns matching the fields in `Prepare Log Row` and `Build Rejection Record`.
- Select that sheet in the two Google Sheets nodes and change the alert recipient email in the Gmail nodes.

## Status
Only verified with simulated Gemini, Sheets and Gmail output. Not yet run live.

Source: `workflows/main.workflow.ts` (n8n workflow SDK).
