# Project instructions

Project: **An Automated Cybersecurity Incident Reconstruction and Forensic Timeline Generation Framework** (S6 B.Tech CSE academic project).

## Scope and architecture

- Defensive forensic analysis of user-provided CSV and JSON logs. Do not add offensive actions or live collection without a clear project requirement.
- Keep the current lightweight stack: Python, Flask, SQLite, HTML, and CSS. Avoid new dependencies without a clear need.
- Preserve modular responsibilities: `forensic/` parses, normalizes, and builds timelines; `detection/` applies explainable rules, correlation, and risk scoring; `reports/` generates downloadable PDF reports; `database/` persists case data; `app.py` provides routes; `templates/` and `static/` render the dashboard, charts, and filters.
- Preserve original source evidence, record its SHA-256 digest, and keep observed log events distinct from inferred relationships.
- Do not present synthetic events as real attacks or synthetic fixture metrics as real-world detection performance.

## Development rules

- Inspect existing files before changes and preserve working behavior.
- Make focused, maintainable changes with input validation and error handling.
- Give exact PowerShell setup and verification commands when documenting workflows.
- Run the automated suite after meaningful changes: `\.venv\Scripts\python.exe -m unittest discover -v`.
- Record modified files and report test results and remaining coverage gaps honestly.
- Work phase by phase. Phases 1–10 are implemented.

## Current status

Phases 1–10 are implemented, including offline SVG charts, search/filtering, unusual login detection rules, modular `risk_scoring.py` and `timeline.py`, pure-Python PDF report generation (`reports/report_generator.py`), case deletion, automated tests, and Phase 10 documentation/diagrams in `docs/phase10-documentation.md`.
