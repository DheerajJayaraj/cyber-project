from datetime import datetime

from detection.risk_scoring import score_incident

CORRELATION_WINDOW_SECONDS = 1800


def correlate(events: list[dict], findings: list[dict]) -> list[dict]:
    flagged = {finding["source_ref"] for finding in findings}
    candidates = [event for event in events if event["source_ref"] in flagged]
    groups = []
    for event in sorted(candidates, key=lambda x: x["timestamp"]):
        identity = (event.get("username", "") or "unknown", event.get("source_ip", "") or "unknown")
        match = next((group for group in groups if group["identity"] == identity and
                      (datetime.fromisoformat(event["timestamp"]) - datetime.fromisoformat(group["start"])).total_seconds() <= CORRELATION_WINDOW_SECONDS), None)
        if match:
            match["events"].append(event)
        else:
            groups.append({"identity": identity, "start": event["timestamp"], "events": [event]})
    result = []
    for number, group in enumerate(groups, 1):
        related = group["events"]
        event_refs = {item["source_ref"] for item in related}
        group_findings = [f for f in findings if f["source_ref"] in event_refs]
        assessment = score_incident(group_findings)
        result.append({
            "id": f"INC-{number:04d}",
            "username": group["identity"][0],
            "source_ip": group["identity"][1],
            "events": related,
            "findings": group_findings,
            "score": assessment["score"],
            "raw_score": assessment["raw_score"],
            "severity": assessment["severity"],
            "score_breakdown": assessment["score_breakdown"],
            "score_explanation": assessment["score_explanation"],
            "recommendations": assessment["recommendations"],
            "start": related[0]["timestamp"],
            "end": related[-1]["timestamp"],
            "inference": "Flagged events are grouped when username and source IP match and each event is within 30 minutes of the group start. This relationship is inferred from the supplied logs.",
        })
    return result
