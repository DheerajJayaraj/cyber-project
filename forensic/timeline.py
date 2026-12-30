from collections import Counter


SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")


def build_timeline(events: list[dict], findings: list[dict]) -> list[dict]:
    findings_by_ref: dict[str, list[dict]] = {}
    for finding in findings:
        findings_by_ref.setdefault(finding["source_ref"], []).append(finding)

    ordered = sorted(events, key=lambda item: (item.get("timestamp", ""), item.get("source_ref", "")))
    timeline = []
    for event in ordered:
        matched = findings_by_ref.get(event["source_ref"], [])
        timeline.append(
            {
                **event,
                "is_flagged": bool(matched),
                "matched_rules": [item["rule"] for item in matched],
                "highest_severity": _highest_severity(matched),
            }
        )
    return timeline


def build_summary(events: list[dict], findings: list[dict], incidents: list[dict]) -> dict:
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    for incident in incidents:
        level = incident.get("severity", "Low")
        if level in severity_counts:
            severity_counts[level] += 1

    rule_counts = Counter(item.get("rule", "unknown") for item in findings)
    unique_users = sorted({item.get("username", "") for item in events if item.get("username")})
    unique_ips = sorted({item.get("source_ip", "") for item in events if item.get("source_ip")})
    timestamps = sorted(item.get("timestamp", "") for item in events if item.get("timestamp"))

    return {
        "event_count": len(events),
        "flagged_event_count": len({item["source_ref"] for item in findings}),
        "finding_count": len(findings),
        "incident_count": len(incidents),
        "severity_counts": severity_counts,
        "rule_counts": [
            {"rule": rule, "count": count}
            for rule, count in rule_counts.most_common()
        ],
        "unique_users": unique_users,
        "unique_ips": unique_ips,
        "time_start": timestamps[0] if timestamps else "",
        "time_end": timestamps[-1] if timestamps else "",
    }


def _highest_severity(findings: list[dict]) -> str:
    if not findings:
        return "Info"
    ranks = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
    best = min(findings, key=lambda item: ranks.get(item.get("severity", "Low"), len(SEVERITY_ORDER)))
    return best.get("severity", "Low")


def _health_label(score: int) -> str:
    if score >= 85:
        return "Healthy"
    if score >= 65:
        return "Guarded"
    if score >= 40:
        return "Elevated"
    return "Critical"


def build_correlation_graph(events: list[dict], findings: list[dict], max_nodes_per_col: int = 5) -> dict:
    """Build a 3-tier observed/flagged correlation graph: Source IP -> User -> Event Type."""
    flagged_refs = {item.get("source_ref") for item in findings if item.get("source_ref")}
    ip_counts = Counter()
    user_counts = Counter()
    type_counts = Counter()
    edges_map: dict[tuple[str, str], dict] = {}

    for event in events:
        src_ip = (event.get("source_ip") or "unknown").strip()
        user = (event.get("username") or "unknown").strip()
        ev_type = (event.get("event_type") or "event").strip()
        is_flagged = event.get("source_ref") in flagged_refs

        ip_counts[src_ip] += 1
        user_counts[user] += 1
        type_counts[ev_type] += 1

        for pair in ((f"ip:{src_ip}", f"u:{user}"), (f"u:{user}", f"t:{ev_type}")):
            entry = edges_map.setdefault(pair, {"from": pair[0], "to": pair[1], "count": 0, "flagged": False})
            entry["count"] += 1
            if is_flagged:
                entry["flagged"] = True

    top_ips = [name for name, _ in ip_counts.most_common(max_nodes_per_col)]
    top_users = [name for name, _ in user_counts.most_common(max_nodes_per_col)]
    top_types = [name for name, _ in type_counts.most_common(max_nodes_per_col)]

    nodes = []
    allowed_ids = set()
    for col, group, prefix, kind in (
        (0, top_ips, "ip", "source"),
        (1, top_users, "u", "user"),
        (2, top_types, "t", "event"),
    ):
        for idx, label in enumerate(group):
            node_id = f"{prefix}:{label}"
            allowed_ids.add(node_id)
            node_flagged = any(
                e["flagged"] and (e["from"] == node_id or e["to"] == node_id)
                for e in edges_map.values()
            )
            nodes.append(
                {
                    "id": node_id,
                    "label": label[:18],
                    "full_label": label,
                    "col": col,
                    "index": idx,
                    "total": len(group),
                    "kind": kind,
                    "flagged": node_flagged,
                }
            )

    edges = [
        edge for edge in edges_map.values()
        if edge["from"] in allowed_ids and edge["to"] in allowed_ids
    ]
    return {"nodes": nodes, "edges": edges}


def build_volume_trend(events: list[dict], findings: list[dict], max_buckets: int = 8) -> list[dict]:
    """Bucket timestamped events chronologically into observed vs flagged counts."""
    if not events:
        return []
    flagged_refs = {item.get("source_ref") for item in findings if item.get("source_ref")}
    buckets: dict[str, dict] = {}
    for event in sorted(events, key=lambda item: item.get("timestamp", "")):
        ts = str(event.get("timestamp", ""))
        key = ts[:16].replace("T", " ") if len(ts) >= 16 else ts or "unknown"
        short_label = ts[11:16] if len(ts) >= 16 else key
        bucket = buckets.setdefault(key, {"label": short_label, "full": key, "total": 0, "flagged": 0})
        bucket["total"] += 1
        if event.get("source_ref") in flagged_refs:
            bucket["flagged"] += 1

    ordered = list(buckets.values())
    if len(ordered) <= max_buckets:
        return ordered

    # Downsample cleanly by merging adjacent slices into max_buckets groups.
    chunk_size = max(1, (len(ordered) + max_buckets - 1) // max_buckets)
    merged = []
    for idx in range(0, len(ordered), chunk_size):
        slice_items = ordered[idx: idx + chunk_size]
        merged.append(
            {
                "label": slice_items[0]["label"],
                "full": f"{slice_items[0]['full']} – {slice_items[-1]['full']}",
                "total": sum(item["total"] for item in slice_items),
                "flagged": sum(item["flagged"] for item in slice_items),
            }
        )
    return merged


def build_soc_overview(full_records: list[dict]) -> dict:
    """Aggregate real metrics, graph, timeline, trend, and rule-based summary across saved cases."""
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    rule_counter = Counter()
    all_events = []
    all_findings = []
    all_incidents = []
    risk_scores = []

    for rec in full_records:
        data = rec.get("data") or {}
        events = data.get("events") or []
        findings = data.get("findings") or []
        incidents = data.get("incidents") or []
        for idx, ev in enumerate(events):
            scoped_ref = f"IR-{rec['id']:04d}:{ev.get('source_ref', f'row-{idx+1}')}"
            all_events.append({**ev, "source_ref": scoped_ref, "_case_id": rec["id"]})
        for f in findings:
            scoped_ref = f"IR-{rec['id']:04d}:{f.get('source_ref', '')}"
            all_findings.append({**f, "source_ref": scoped_ref, "_case_id": rec["id"]})
            rule_counter[f.get("rule", "unknown")] += 1
        for inc in incidents:
            sev = inc.get("severity", "Low")
            if sev in severity_counts:
                severity_counts[sev] += 1
            risk_scores.append(int(inc.get("score", 0)))
            all_incidents.append({**inc, "_case_id": rec["id"], "_filename": rec["filename"]})

    penalty = (
        severity_counts["Critical"] * 22
        + severity_counts["High"] * 12
        + severity_counts["Medium"] * 5
        + severity_counts["Low"] * 2
    )
    if full_records:
        if penalty == 0:
            health_score = 100
        else:
            # Normalize severity penalty per investigation using a smooth rational curve
            # so posture degrades monotonically without flat-lining at 0 after 5 Critical cases.
            penalty_per_case = penalty / len(full_records)
            health_score = max(1, min(100, round(100 / (1 + penalty_per_case / 12))))
        health_label = _health_label(health_score)
    else:
        health_score = None
        health_label = "No Data"
    avg_risk = round(sum(risk_scores) / len(risk_scores)) if risk_scores else 0

    rule_counts = [{"rule": r, "count": c} for r, c in rule_counter.most_common()]
    top_rule = rule_counts[0]["rule"].replace("_", " ") if rule_counts else None

    if not full_records:
        forensic_summary = (
            "No investigations have been uploaded yet. Upload a CSV or JSON event log "
            "to generate normalized timelines, rule-based detections, and risk assessments."
        )
    elif not all_incidents:
        forensic_summary = (
            f"Analyzed {len(all_events)} event(s) across {len(full_records)} investigation(s). "
            "No correlation rules triggered; all records are retained as observed log evidence."
        )
    else:
        forensic_summary = (
            f"Across {len(full_records)} investigation(s) and {len(all_events)} parsed event(s), "
            f"rules flagged {len(all_findings)} indicator(s) grouped into {len(all_incidents)} inferred "
            f"incident(s) ({severity_counts['Critical']} Critical, {severity_counts['High']} High). "
            f"Most frequent rule: {top_rule}."
        )

    flagged_refs = {f["source_ref"] for f in all_findings}
    recent_timeline = []
    for ev in sorted(all_events, key=lambda item: item.get("timestamp", ""), reverse=True)[:7]:
        matched_rules = [
            f.get("rule", "").replace("_", " ")
            for f in all_findings
            if f["source_ref"] == ev["source_ref"]
        ]
        ts = str(ev.get("timestamp", ""))
        recent_timeline.append(
            {
                "case_id": ev["_case_id"],
                "time": ts[11:16] if len(ts) >= 16 else ts,
                "timestamp": ts,
                "title": (ev.get("event_type") or "Event").replace("_", " "),
                "subtitle": ev.get("description") or ev.get("username") or "Observed record",
                "status": "Flagged" if ev["source_ref"] in flagged_refs else "Observed",
                "rule": matched_rules[0] if matched_rules else "",
            }
        )

    return {
        "investigation_count": len(full_records),
        "total_events": len(all_events),
        "total_findings": len(all_findings),
        "total_incidents": len(all_incidents),
        "severity_counts": severity_counts,
        "health_score": health_score,
        "health_label": health_label,
        "avg_risk_score": avg_risk,
        "rule_counts": rule_counts,
        "available_rules": sorted(rule_counter.keys()),
        "forensic_summary": forensic_summary,
        "topology_graph": build_correlation_graph(all_events, all_findings),
        "volume_trend": build_volume_trend(all_events, all_findings),
        "recent_timeline": recent_timeline,
        "unique_users": sorted({e.get("username", "") for e in all_events if e.get("username")}),
        "unique_ips": sorted({e.get("source_ip", "") for e in all_events if e.get("source_ip")}),
    }
