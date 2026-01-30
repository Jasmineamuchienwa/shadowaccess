# ShadowAccess — Access Anomaly Detector (MVP)

ShadowAccess is a lightweight security engineering project that detects suspicious access behaviour from log-style events.
It focuses on explainable, rule-based signals (not black-box scoring) to mirror how many real-world security teams build early detection pipelines.

## What it does
Reads a CSV of access events and generates alerts for:
- After-hours high-risk activity
- New country login for a user (baseline drift)
- Potential “impossible travel” (rapid country switching)
- Privileged (admin) actions executed by non-admin roles
- Sensitive resource access by low-privilege roles

## Why this matters
Insider threat and account takeover often show up as behavioural anomalies before they become incidents.
This MVP demonstrates detection logic, explainable alerts, and output formats security teams actually use.

## Run locally
```bash
python3 shadowaccess.py
