import re
from datetime import datetime


REPEATED_ACTIVITY_WINDOW_SECONDS = 1800
OFF_HOURS_START_UTC = 0
OFF_HOURS_END_UTC = 6


def detect(events: list[dict]) -> list[dict]:
    findings = []
    failures_by_user_ip = {}
    denied_by_user_ip = {}
    successful_logins_by_user = {}
    for event in events:
        text = " ".join(str(event.get(k, "")) for k in ("event_type", "description", "status")).lower()
        key = (event.get("username", "") or "unknown", event.get("source_ip", "") or "unknown")
        normalized_text = re.sub(r"[^a-z0-9]+", "_", text)
        if any(term in text for term in ("failed login", "login failed", "authentication failure", "auth failed")) or any(term in normalized_text for term in ("login_failure", "failed_login", "authentication_failure", "auth_failure")):
            failures_by_user_ip.setdefault(key, []).append(event)
            findings.append(_finding(event, "authentication_failure", "Medium", 30, "Authentication failure recorded in the event text."))
        if any(term in text for term in ("access denied", "permission denied", "unauthorized")):
            denied_by_user_ip.setdefault(key, []).append(event)
            findings.append(_finding(event, "access_denied", "Low", 15, "Access-denied activity recorded in the event text."))
        if any(term in text for term in ("privilege escalation", "admin granted", "elevated privilege", "role changed")) or re.search(r"\bsudo\b", text):
            findings.append(_finding(event, "privilege_related", "High", 45, "Privilege-related activity requires review; this rule does not prove misuse."))
        if _is_successful_login(text, normalized_text):
            _check_unusual_login_time(findings, event)
            username = event.get("username", "") or ""
            source_ip = event.get("source_ip", "") or ""
            if username and source_ip:
                successful_logins_by_user.setdefault(username, []).append(event)
    for key, group in failures_by_user_ip.items():
        _add_repeated_findings(findings, key, group, "repeated_login_failures", "High", 50,
                               "authentication failures")
    for key, group in denied_by_user_ip.items():
        _add_repeated_findings(findings, key, group, "repeated_access_denied", "Medium", 30,
                               "access-denied events")
    _add_multiple_source_ip_findings(findings, successful_logins_by_user)
    return findings


def _is_successful_login(text: str, normalized_text: str) -> bool:
    return (
        any(term in text for term in ("login success", "successful login", "logged in", "auth success"))
        or any(term in normalized_text for term in ("login_success", "successful_login", "auth_success"))
    )


def _check_unusual_login_time(findings: list[dict], event: dict) -> None:
    raw_ts = event.get("timestamp", "")
    try:
        parsed = datetime.fromisoformat(raw_ts)
    except (TypeError, ValueError):
        return
    if OFF_HOURS_START_UTC <= parsed.hour < OFF_HOURS_END_UTC:
        findings.append(
            _finding(
                event,
                "unusual_login_time",
                "Low",
                20,
                f"Successful login occurred during off-hours UTC window (00:00–05:59 UTC; observed {parsed.strftime('%H:%M')} UTC). Confirm against the user's local timezone.",
            )
        )


def _add_multiple_source_ip_findings(findings: list[dict], logins_by_user: dict[str, list[dict]]) -> None:
    for username, events in logins_by_user.items():
        distinct_ips = sorted({item.get("source_ip", "") for item in events if item.get("source_ip")})
        if len(distinct_ips) >= 2:
            latest = sorted(events, key=lambda item: item["timestamp"])[-1]
            ip_list = ", ".join(distinct_ips[:5])
            findings.append(
                _finding(
                    latest,
                    "multiple_source_ips",
                    "Medium",
                    25,
                    f"User {username} logged in successfully from {len(distinct_ips)} distinct source IPs ({ip_list}). Verify whether VPN or travel explains this pattern.",
                )
            )


def _add_repeated_findings(findings, key, events, rule, severity, score, label):
    ordered = sorted(events, key=lambda event: event["timestamp"])
    start = 0
    while start < len(ordered):
        window = [ordered[start]]
        end = start + 1
        first_time = datetime.fromisoformat(ordered[start]["timestamp"])
        while end < len(ordered) and (datetime.fromisoformat(ordered[end]["timestamp"]) - first_time).total_seconds() <= REPEATED_ACTIVITY_WINDOW_SECONDS:
            window.append(ordered[end])
            end += 1
        if len(window) >= 3:
            event = window[-1]
            findings.append(_finding(event, rule, severity, score,
                f"At least three {label} occurred within 30 minutes for user {key[0]} and source {key[1]} (observed: {len(window)})."))
            start = end
        else:
            start += 1


def _finding(event, rule, severity, score, explanation):
    return {"source_ref": event["source_ref"], "rule": rule, "severity": severity, "score": score, "explanation": explanation}
