from collections import Counter


SEVERITY_THRESHOLDS = (
    (90, "Critical"),
    (60, "High"),
    (30, "Medium"),
    (0, "Low"),
)

RECOMMENDATIONS_BY_RULE = {
    "authentication_failure": (
        "Verify whether the failed login attempts came from the expected user or device, "
        "and consider enforcing rate limiting or multi-factor authentication."
    ),
    "repeated_login_failures": (
        "Investigate for possible password-guessing or credential-stuffing activity; "
        "review account lockout policies and rotate compromised credentials if needed."
    ),
    "access_denied": (
        "Confirm whether the user requires access to the requested resource and review "
        "role-based access control permissions."
    ),
    "repeated_access_denied": (
        "Review repeated authorization failures for misconfigured permissions or "
        "unauthorized resource probing."
    ),
    "privilege_related": (
        "Validate that the privilege change or elevated command was authorized through "
        "change management and review audit logs on the affected host."
    ),
    "unusual_login_time": (
        "Check with the account owner whether the off-hours UTC login aligns with their "
        "local timezone, travel, or scheduled maintenance."
    ),
    "multiple_source_ips": (
        "Confirm whether the user legitimately connected from multiple IP addresses "
        "(e.g., VPN, mobile roaming, or proxy) during the observed timeframe."
    ),
}


def severity_for_score(score: int) -> str:
    for minimum, label in SEVERITY_THRESHOLDS:
        if score >= minimum:
            return label
    return "Low"


def score_incident(findings: list[dict]) -> dict:
    raw_total = sum(int(item.get("score", 0)) for item in findings)
    score = min(100, raw_total)
    severity = severity_for_score(score)

    counts = Counter()
    points = Counter()
    for item in findings:
        rule = item.get("rule", "other")
        counts[rule] += 1
        points[rule] += int(item.get("score", 0))

    breakdown = [
        {"rule": rule, "count": counts[rule], "points": points[rule]}
        for rule in sorted(points, key=lambda r: (-points[r], r))
    ]
    terms = " + ".join(
        f"{entry['points']} ({entry['rule'].replace('_', ' ')})"
        for entry in breakdown
    )
    if not terms:
        explanation = "Score 0/100 (Low): no detection rules matched this group."
    elif raw_total > 100:
        explanation = f"Score capped at 100/100 ({severity}) from raw sum {raw_total}: {terms}."
    else:
        explanation = f"Score {score}/100 ({severity}): {terms}."

    recommendations = []
    seen = set()
    for rule in sorted(points, key=lambda r: (-points[r], r)):
        text = RECOMMENDATIONS_BY_RULE.get(rule)
        if text and text not in seen:
            recommendations.append(text)
            seen.add(text)
    if not recommendations:
        recommendations.append(
            "Verify the flagged activity against the original source system and preserve the raw log evidence."
        )

    return {
        "score": score,
        "raw_score": raw_total,
        "severity": severity,
        "score_breakdown": breakdown,
        "score_explanation": explanation,
        "recommendations": recommendations,
    }
