from datetime import datetime, timezone


ALIASES = {
    "timestamp": ("timestamp", "time", "datetime", "date", "event_time"),
    "event_type": ("event_type", "event", "type", "action", "activity"),
    "username": ("username", "user", "account", "actor"),
    "source_ip": ("source_ip", "src_ip", "ip", "ip_address", "remote_ip"),
    "description": ("description", "message", "details", "reason"),
    "status": ("status", "result", "outcome"),
}


def normalize(rows: list[dict]) -> tuple[list[dict], list[str]]:
    events, errors = [], []
    for index, row in enumerate(rows, start=1):
        lower = {str(key).strip().lower(): value for key, value in row.items()}
        item = {field: next((lower[a] for a in names if a in lower), "") for field, names in ALIASES.items()}
        raw_time = str(item["timestamp"]).strip()
        try:
            parsed = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            item["timestamp"] = parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
        except (ValueError, TypeError):
            errors.append(f"Row {index}: missing or invalid timestamp; skipped.")
            continue
        if not str(item["event_type"]).strip() and not str(item["description"]).strip():
            errors.append(f"Row {index}: missing event type and description; skipped.")
            continue
        item = {key: ("" if value is None else str(value).strip()[:1000]) for key, value in item.items()}
        item["source_ref"] = f"row-{index}"
        events.append(item)
    return events, errors
