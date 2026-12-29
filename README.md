# Tracepoint — Cybersecurity Incident Reconstruction

A local, lightweight academic forensic analysis framework. It accepts structured CSV and JSON event logs, normalizes records, applies explainable detection rules, groups related findings into potential incidents, and stores investigation results in SQLite.

## Run locally (PowerShell)

```powershell
cd "C:\Users\jayar\Documents\ChatGPT\Cybersecurity Incident Reconstruction"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. Upload `sample_logs\authentication_logs.csv` or `sample_logs\system_events.json` to see a synthetic demonstration. The first run creates `instance\investigations.sqlite3` and `instance\evidence\`. Original uploads are retained there and can be downloaded from their investigation page. Each investigation records a SHA-256 digest and any skipped-row explanations.

## Pipeline

```text
CSV / JSON upload → validation and normalization → rule-based detections
                 → correlation by user/IP within 30 minutes → risk scoring & recommendations
                 → incident timeline, offline SVG charts, search/filtering
                 → local SQLite history, preserved source evidence, PDF / JSON / print-ready report
```

## Input fields

Timestamp is required and should be ISO 8601 (for example `2026-12-20T09:00:00Z`). Field aliases are accepted for event type, username, source IP, description, and status. CSV uses the first row as headers. JSON accepts either an array of event objects or `{ "events": [...] }`. The application accepts up to 10 MB and 20,000 records per upload.

## Detection and risk rules

- Authentication failure text creates a Medium finding (30 points).
- Access-denied text creates a Low finding (15 points).
- Privilege-related text (with word-boundary matching for `sudo`) creates a High finding (45 points).
- Three or more failures or denied events for the same username and source IP within 30 minutes add one repeated-activity finding for that window (`repeated_login_failures`: High, 50 pts; `repeated_access_denied`: Medium, 30 pts).
- Successful logins during off-hours UTC (`00:00–05:59 UTC`) create a Low finding (20 points) with a timezone review note.
- Successful logins for the same username from two or more distinct source IPs create a Medium finding (25 points).
- Flagged events are grouped when username and source IP match and each event is within 30 minutes of the group start. Incident scores sum finding points up to 100; severity is Low (under 30), Medium (30–59), High (60–89), or Critical (90+), with transparent score breakdown formulas and tailored recommendations.

All thresholds are transparent heuristics for investigation prioritization. A matching log line is not proof of an attack, and a correlation is an inference. The original normalized events and row references remain in each report.

## Project structure

```text
app.py                 Flask routes, upload workflow, PDF/JSON/evidence endpoints
config.py              Local paths and input limits
forensic/              Parsing, normalization, timeline/summary, and SOC analytics/charts data
detection/             Rules, correlation, and transparent risk scoring/recommendations
database/              SQLite persistence, migrations, summary listing, deletion
reports/               Pure-Python PDF 1.4 report generator (no external dependencies)
templates/             SOC dashboard, investigation, and print-ready report views
static/css/            Dark obsidian SOC dashboard styling
static/js/             Offline vanilla JS SVG charts (gauge, topology, trend, donut, bars), tabs, and filters
sample_logs/           Synthetic example records
docs/                  Phase 9 validation notes and Phase 10 documentation & diagrams
instance/              Created at runtime; local database and preserved evidence
```

## Current scope

This version is designed for local analysis of supplied CSV/JSON logs. Investigations can be exported as a downloadable **PDF** (generated in pure Python via `reports/report_generator.py`), **JSON**, or opened in the **print-ready view**. The app binds to `127.0.0.1`, has debug mode off, and creates a random session key at startup unless `TRACEPOINT_SECRET_KEY` is set. Original evidence is stored locally without encryption; use only a trusted machine and protect the `instance` directory. Do not expose the built-in development server to a network.

## Automated validation

Run the built-in unit and integration suite from PowerShell:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

Latest verified result: **27 tests passed** (`OK`).

Documentation, architecture/ER diagrams, SOC analytics details, and test-case matrix are recorded in `docs\phase10-documentation.md`. Validation notes and limitations are recorded in `docs\phase9-validation.md`.
