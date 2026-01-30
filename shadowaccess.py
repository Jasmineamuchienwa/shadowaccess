import csv
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

# -------- Config --------
AFTER_HOURS_START = 0   # 00:00
AFTER_HOURS_END = 5     # 05:59
IMPOSSIBLE_TRAVEL_HOURS = 3  # same user logs in from different countries within 3h

SENSITIVE_RESOURCES = {"customer_db", "iam"}
ADMIN_ACTION_PREFIXES = {"admin_"}  # any action that starts with admin_ is privileged

# Rough “distance” proxy for countries for MVP purposes (not real geo)
# This is simple: we only need a believable demo.
COUNTRY_BUCKET = {
    "GB": "EU",
    "NG": "AF",
    "US": "NA",
    "CA": "NA",
    "FR": "EU",
}

@dataclass
class Event:
    ts: datetime
    user_email: str
    role: str
    action: str
    resource: str
    ip: str
    country: str
    device_id: str

def parse_ts(s: str) -> datetime:
    # expects ISO-8601 like 2026-01-30T09:02:11Z
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).astimezone(timezone.utc)

def load_events(path: str) -> List[Event]:
    events: List[Event] = []
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        for row in r:
            events.append(
                Event(
                    ts=parse_ts(row["timestamp"]),
                    user_email=row["user_email"].strip().lower(),
                    role=row["role"].strip().lower(),
                    action=row["action"].strip().lower(),
                    resource=row["resource"].strip().lower(),
                    ip=row["ip"].strip(),
                    country=row["country"].strip().upper(),
                    device_id=row["device_id"].strip(),
                )
            )
    # sort by time
    events.sort(key=lambda e: e.ts)
    return events

def is_after_hours(ts: datetime) -> bool:
    hour = ts.hour
    return AFTER_HOURS_START <= hour <= AFTER_HOURS_END

def is_admin_action(action: str) -> bool:
    return any(action.startswith(pfx) for pfx in ADMIN_ACTION_PREFIXES)

def bucket(country: str) -> str:
    return COUNTRY_BUCKET.get(country, "OTHER")

def build_alert(
    event: Event,
    rule_id: str,
    severity: str,
    reason: str,
    evidence: Optional[Dict] = None,
) -> Dict:
    return {
        "timestamp": event.ts.isoformat().replace("+00:00", "Z"),
        "user_email": event.user_email,
        "role": event.role,
        "action": event.action,
        "resource": event.resource,
        "ip": event.ip,
        "country": event.country,
        "rule_id": rule_id,
        "severity": severity,
        "reason": reason,
        "evidence": evidence or {},
    }

def detect(events: List[Event]) -> List[Dict]:
    alerts: List[Dict] = []

    # baselines per user
    seen_countries: Dict[str, set] = {}
    last_login_by_user: Dict[str, Event] = {}

    for e in events:
        seen_countries.setdefault(e.user_email, set())

        # RULE 1: after-hours access
        if is_after_hours(e.ts) and e.action in {"login", "download", "export"}:
            alerts.append(
                build_alert(
                    e,
                    rule_id="SA-R001",
                    severity="medium",
                    reason="After-hours activity for high-risk action",
                    evidence={"window": f"{AFTER_HOURS_START:02d}:00–{AFTER_HOURS_END:02d}:59"},
                )
            )

        # RULE 2: new country for user
        if e.country not in seen_countries[e.user_email]:
            # Don’t alert on the first ever country; set baseline
            if len(seen_countries[e.user_email]) > 0:
                alerts.append(
                    build_alert(
                        e,
                        rule_id="SA-R002",
                        severity="medium",
                        reason="Login/access from a new country for this user",
                        evidence={"previous_countries": sorted(list(seen_countries[e.user_email]))},
                    )
                )
            seen_countries[e.user_email].add(e.country)

        # RULE 3: impossible travel (country hop too fast)
        if e.action == "login":
            prev = last_login_by_user.get(e.user_email)
            if prev and prev.country != e.country:
                hours = (e.ts - prev.ts).total_seconds() / 3600.0
                if hours <= IMPOSSIBLE_TRAVEL_HOURS and bucket(prev.country) != bucket(e.country):
                    alerts.append(
                        build_alert(
                            e,
                            rule_id="SA-R003",
                            severity="high",
                            reason="Potential impossible travel between login locations",
                            evidence={
                                "prev_login_time": prev.ts.isoformat().replace("+00:00", "Z"),
                                "prev_country": prev.country,
                                "hours_between": round(hours, 2),
                            },
                        )
                    )
            last_login_by_user[e.user_email] = e

        # RULE 4: admin action by non-admin
        if is_admin_action(e.action) and e.role != "admin":
            alerts.append(
                build_alert(
                    e,
                    rule_id="SA-R004",
                    severity="high",
                    reason="Privileged admin action performed by non-admin role",
                    evidence={"expected_role": "admin"},
                )
            )

        # RULE 5: sensitive resource access by unexpected role (simple)
        if e.resource in SENSITIVE_RESOURCES and e.role in {"user"} and e.action in {"download", "export", "view"}:
            alerts.append(
                build_alert(
                    e,
                    rule_id="SA-R005",
                    severity="medium",
                    reason="Sensitive resource accessed by low-privilege role",
                    evidence={"resource": e.resource},
                )
            )

    return alerts

def write_outputs(alerts: List[Dict]) -> None:
    os.makedirs("output", exist_ok=True)

    # JSON
    with open("output/alerts.json", "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)

    # CSV (flattened)
    csv_path = "output/alerts.csv"
    fields = ["timestamp", "user_email", "role", "action", "resource", "ip", "country", "rule_id", "severity", "reason"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for a in alerts:
            w.writerow({k: a.get(k, "") for k in fields})

def main():
    events = load_events("data/access_logs.csv")
    alerts = detect(events)
    write_outputs(alerts)

    print(f"Processed {len(events)} events")
    print(f"Generated {len(alerts)} alerts")
    if alerts:
        print("Top alerts:")
        for a in alerts[:5]:
            print(f"- [{a['severity']}] {a['rule_id']} {a['user_email']}: {a['reason']}")

if __name__ == "__main__":
    main()
