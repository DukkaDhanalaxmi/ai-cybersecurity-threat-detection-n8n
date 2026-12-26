# AI Cybersecurity Threat Detection System (n8n)

A no-code n8n workflow (visual nodes only, no custom Code nodes) that receives security events by webhook, scores them with deterministic rules plus Google Gemini, logs every event to Google Sheets and emails Gmail alerts for suspicious activity.

> Educational prototype. It never blocks users or IPs automatically; all actions need human review. Status: verified only with simulated Gemini / Sheets / Gmail output, not yet run live.

## What is in this repo
- `workflows/main.workflow.ts` - the full workflow written with the n8n workflow SDK (25 nodes, 5 groups). It shows every node, expression and connection.
- This README - architecture, setup and build steps.

To get an importable n8n file, open the workflow in n8n, click the three dots menu and choose **Download**, then add that `.json` file here. Anyone can then import it with **Import from file**.

## Architecture

```
Webhook POST
  -> Validate Required Fields
       invalid -> Build Rejection Record -> Respond 400 -> Log Rejected Event (Sheet tab: Processing Failures)
       valid   -> Normalize Event -> Respond 202 -> Skip Duplicate Events
                  -> Detect Rule Patterns -> Score Rule Patterns -> Any Suspicious Signal?
                       no  -> Rules-Only Result (No AI)
                       yes -> Gemini Threat Analysis -> Parse AI JSON
                                  (error) -> AI Failed: Use Rules Fallback
                  -> Validate AI Score -> Assign Validated Risk Level
                       -> Prepare Log Row -> Log Security Event (Sheet tab: Security Events)
                                              (error) -> Notify Logging Failure (Gmail)
                       -> Route by Validated Risk Level (Switch)
                            LOW      -> log only
                            MEDIUM   -> Gmail alert
                            HIGH     -> Gmail alert
                            CRITICAL -> urgent Gmail alert
```

### Rules and scoring
| Signal | Points |
|---|---|
| 10+ failed attempts / 5-9 / 3-4 | 60 / 45 / 20 |
| Sensitive event type (data_export, privilege_escalation, admin_access, bulk_download, config_change, mfa_disabled, api_key_created) | +30 |
| Off-hours (before 06:00 in the timestamp) | +10 |
| Country not in India / United States / United Kingdom | +15 |
| login_success after 3+ failed attempts | +25 |

The rule score is capped at 100. Gemini is only called when the rule score is above 0. The AI score is accepted only if it is 0-100, it can never lower the rule score, and it can raise it by at most 30. Levels: 0-34 LOW, 35-64 MEDIUM, 65-84 HIGH, 85-100 CRITICAL.

The Gemini prompt forbids calling an IP malicious without evidence and only allows defensive, human-reviewed recommendations.

## Prerequisites
- An n8n instance (cloud or self-hosted)
- A Google account for Sheets and Gmail
- A Google Gemini API key from https://aistudio.google.com/apikey

## Setup steps

### 1. Credentials in n8n
Create these in **Credentials > Create credential**:
1. **Google Gemini (PaLM) API** - paste your Gemini API key.
2. **Google Sheets OAuth2 API** - sign in with Google and allow access.
3. **Gmail OAuth2 API** - sign in with Google and allow access.

Never commit keys or tokens to this repo.

### 2. Google Sheet
Create a spreadsheet named `Security Events Log` with two tabs.

Tab `Security Events` - header row (exact names):
`Timestamp, Username, Source IP, Event Type, Failed Login Attempts, Threat Type, Risk Level, Risk Score, AI Explanation, Recommended Action, Investigation Status, Event ID, Rule Patterns, Analysis Status, Score Validation`

Tab `Processing Failures` - header row:
`Logged At, Failure Stage, Error, Event ID, Raw Payload`

### 3. Configure the nodes
- In `Log Security Event` and `Log Rejected Event`, select your spreadsheet.
- In `Email MEDIUM/HIGH/CRITICAL ... Alert` and `Notify Logging Failure`, set the recipient to your own email.
- Check the credential on each Gemini, Sheets and Gmail node.

### 4. Test
POST a sample event to the webhook test URL (n8n shows it on the Webhook node while you click **Listen for test event**):

```bash
curl -X POST "<YOUR_N8N_TEST_WEBHOOK_URL>" \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","source_ip":"198.51.100.23","event_type":"login_failed","failed_login_attempts":12,"device":"Linux Firefox","country":"Russia","timestamp":"2026-12-26T03:12:00+00:00"}'
```

Five sample events to try (change the timestamp each time, because repeated events are skipped as duplicates):

| Case | Example | Expected |
|---|---|---|
| Normal | alice, India, login_success, 0 failures, daytime | LOW, logged, no email |
| Multiple failed logins | bob, Russia, login_failed, 12 failures, 03:12 | CRITICAL, urgent email |
| Suspicious login | carol, Brazil, login_success, 4 failures, 02:40 | HIGH, email |
| Unusual access | dave, India, data_export, 0 failures | MEDIUM, email |
| Invalid | empty username, bad IP | 400 response, logged as failure |

In n8n, check the execution view to confirm each branch, then check the sheet and your inbox.

### 5. Go live
Only after a successful test, publish the workflow and use the production webhook URL (`/webhook/security-threat-detection`). Consider adding authentication to the webhook before exposing it.

## How to build it yourself from scratch (visual nodes)
1. **Webhook** (POST, path `security-threat-detection`, respond using Respond to Webhook node).
2. **If** `Validate Required Fields` - conditions: username not empty, source_ip matches an IPv4 regex, event_type not empty, failed_login_attempts is a number, device and country not empty, timestamp starts with an ISO date.
3. False branch: **Edit Fields** (error record) -> **Respond to Webhook** (400) -> **Google Sheets** append to `Processing Failures`.
4. True branch: **Edit Fields** (normalize and build event ID) -> **Respond to Webhook** (202) -> **Remove Duplicates** (previous executions, key = event ID).
5. Two **Edit Fields** nodes to set rule flags and the rule score.
6. **If** `Any Suspicious Signal?` (rule score > 0). False: **Edit Fields** with default LOW result.
7. True: **Google Gemini** (message a model, JSON output, prompt with the event and rule signals) -> **Edit Fields** that parses the JSON. Set the node's On Error to continue with the error output and send errors to a fallback **Edit Fields**.
8. **Edit Fields** `Validate AI Score`, then **Edit Fields** `Assign Validated Risk Level`.
9. Branch out to **Edit Fields** (log row) -> **Google Sheets** append (On Error -> **Gmail** failure notice) and to a **Switch** on the risk level.
10. Switch outputs: LOW -> No Operation; MEDIUM, HIGH, CRITICAL -> **Gmail** send nodes with the event details in the body.

## Limits
- Duplicate detection uses username, IP, event type and timestamp.
- Expected countries are hardcoded in `Detect Rule Patterns`.
- IPv4 only.
- Not published, not live-tested.
