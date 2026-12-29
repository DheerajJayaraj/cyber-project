import csv
import json
from pathlib import Path

from config import MAX_RECORDS


class LogParseError(ValueError):
    pass


def parse_log(path: Path) -> list[dict]:
    try:
        if path.suffix.lower() == ".csv":
            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
        elif path.suffix.lower() == ".json":
            with path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            rows = payload if isinstance(payload, list) else payload.get("events") if isinstance(payload, dict) else None
        else:
            raise LogParseError("Only CSV and JSON files are supported.")
    except (UnicodeDecodeError, json.JSONDecodeError, csv.Error) as exc:
        raise LogParseError(f"Could not read the file: {exc}") from exc
    if not isinstance(rows, list):
        raise LogParseError("JSON must contain an array of event objects or an object with an 'events' array.")
    if not rows:
        raise LogParseError("The file contains no events.")
    if any(not isinstance(row, dict) for row in rows):
        raise LogParseError("Each event must be an object or CSV row.")
    if len(rows) > MAX_RECORDS:
        raise LogParseError(f"The file exceeds the {MAX_RECORDS:,} event limit.")
    return rows
