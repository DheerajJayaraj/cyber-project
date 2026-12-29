# Phase 10 — Finalisation and Documentation

Project: **An Automated Cybersecurity Incident Reconstruction and Forensic Timeline Generation Framework (Tracepoint)**  
Program: S6 B.Tech Computer Science Engineering

---

## 1. System Architecture

```mermaid
flowchart LR
    U[Analyst Browser] -->|Upload CSV / JSON + CSRF| A[app.py - Flask Routes]
    A -->|Save original + SHA-256| E[(instance/evidence/)]
    A --> P[forensic/log_parser.py]
    P --> N[forensic/normalizer.py]
    N --> D[detection/rules.py]
    D --> C[detection/correlation.py]
    C --> R[detection/risk_scoring.py]
    N --> T[forensic/timeline.py]
    D --> T
    C --> T
    C --> DB[(database/models.py - SQLite)]
    A --> PDF[reports/report_generator.py]
    DB --> V[templates/ + static/css + static/js]
    V --> U
    PDF --> U
```

### Module responsibilities

| Path | Responsibility |
| :--- | :--- |
| `app.py` | Flask routes, CSRF validation, security headers, upload handling, PDF/JSON/print/evidence downloads, case deletion. |
| `config.py` | Paths (`instance/investigations.sqlite3`, `instance/evidence/`), allowed extensions (`.csv`, `.json`), size (`10 MB`) and record (`20,000`) limits. |
| `forensic/log_parser.py` | Reads CSV (`csv.DictReader`, UTF-8-BOM safe) and JSON (array or `{"events": [...]}`), validates structure and record limit. |
| `forensic/normalizer.py` | Maps field aliases, parses timestamps to UTC ISO 8601, skips malformed rows with human-readable error strings, attaches `source_ref` (`row-N`). |
| `forensic/timeline.py` | Orders all parsed events chronologically, marks observed vs flagged status, aggregates severity/rule/actor/IP summaries, and builds SOC overview analytics (`build_soc_overview()`), correlation topology (`build_correlation_graph()`), and event-volume trends (`build_volume_trend()`). |
| `detection/rules.py` | Applies explainable keyword, regex word-boundary, 30-minute sliding-start repeated-activity, off-hours UTC login, and multi-IP login rules. |
| `detection/risk_scoring.py` | Sums finding points (capped at 100), assigns severity label, builds transparent `score_explanation` breakdown, maps rule-specific recommendations. |
| `detection/correlation.py` | Groups flagged events by `(username, source_ip)` within 30 minutes of group start; records explicit *inferred* relationship statement. |
| `database/models.py` | SQLite persistence with automatic connection cleanup, idempotent schema migrations, summary listing, and case deletion. |
| `reports/report_generator.py` | Pure-Python PDF 1.4 multi-page report generator with zero external dependencies. |
| `templates/` | Dark obsidian SOC-themed Jinja2 views (`base.html`, `dashboard.html`, `investigation.html`, `print_report.html`). |
| `static/css/app.css` | Responsive dark SOC workspace styling (compact navigation rail, 3-column bento grid, teal accent). |
| `static/js/dashboard.js` | Offline vanilla JS for SVG posture health gauge, correlation topology graph, event-volume trend chart, severity donut chart, detection rule bar chart, live search/filtering, clickable radar rows, tabs, and upload drawer/filename preview. |

---

## 2. Database Schema (ER Diagram)

```mermaid
erDiagram
    INVESTIGATIONS {
        INTEGER id PK "AUTOINCREMENT"
        TEXT filename "Sanitized original filename"
        TEXT created_at "UTC ISO 8601 timestamp"
        INTEGER event_count "Valid normalized events"
        INTEGER incident_count "Correlated incident groups"
        TEXT data_json "JSON: events, findings, incidents"
        TEXT evidence_name "Stored filename under instance/evidence/"
        TEXT evidence_sha256 "SHA-256 hex digest of raw upload"
        TEXT validation_errors_json "JSON array of skipped-row notes"
    }
```

The schema is intentionally single-table and self-contained for local academic portability. `evidence_name` links each database record to the unmodified original file preserved on disk under `instance/evidence/`.

---

## 3. Data Flow

```mermaid
sequenceDiagram
    participant User as Analyst (Browser)
    participant App as Flask (app.py)
    participant FS as Forensic Pipeline
    participant Det as Detection & Scoring
    participant DB as SQLite
    participant Rep as PDF / JSON Report

    User->>App: POST /analyze (CSV/JSON + CSRF token)
    App->>App: Validate CSRF, extension, size
    App->>App: Store raw file + compute SHA-256
    App->>FS: parse_log() -> normalize()
    FS-->>App: UTC events + skipped-row errors
    App->>Det: detect(events) -> correlate(events, findings) -> score_incident()
    Det-->>App: Findings + correlated incidents with explanations
    App->>DB: save(...)
    DB-->>App: investigation_id
    App-->>User: Redirect /investigations/<id>
    User->>Rep: GET /pdf, /report, /print, or /evidence
    Rep-->>User: Downloadable report or raw evidence
```

---

## 4. Algorithms & Heuristic Rules

### 4.1 Detection Rules (`detection/rules.py`)

| Rule ID | Condition | Severity | Points |
| :--- | :--- | :--- | ---: |
| `authentication_failure` | Failure keywords/normalized tokens in `event_type`, `description`, or `status` | Medium | 30 |
| `repeated_login_failures` | `>= 3` authentication failures for the same `(username, source_ip)` within `1800s` of window start | High | 50 |
| `access_denied` | Access/permission denied or unauthorized keywords | Low | 15 |
| `repeated_access_denied` | `>= 3` access-denied events for the same `(username, source_ip)` within `1800s` of window start | Medium | 30 |
| `privilege_related` | Privilege escalation / admin granted / elevated privilege / role changed / `\bsudo\b` word-boundary regex | High | 45 |
| `unusual_login_time` | Successful login with UTC hour in `00:00–05:59` (with timezone caveat) | Low | 20 |
| `multiple_source_ips` | Same username has successful logins from `>= 2` distinct source IPs in the dataset | Medium | 25 |

### 4.2 Correlation (`detection/correlation.py`)

1. Filter events whose `source_ref` appears in at least one finding.
2. Sort chronologically by UTC timestamp.
3. For each event, attach it to the first existing group with matching `(username, source_ip)` where `event.timestamp - group.start <= 1800 seconds`; otherwise start a new group.
4. Keep the window anchored to `group.start` so unrelated events cannot chain past 30 minutes.
5. Attach an explicit inference note explaining that the grouping is inferred from the supplied logs.

### 4.3 Risk Scoring (`detection/risk_scoring.py`)

$$\text{score} = \min\left(100,\ \sum_{f \in \text{group\_findings}} f.\text{score}\right)$$

| Score Range | Severity |
| :--- | :--- |
| `90 – 100` | Critical |
| `60 – 89` | High |
| `30 – 59` | Medium |
| `0 – 29` | Low |

Each incident stores `score_breakdown`, a human-readable `score_explanation` formula, and deduplicated rule-specific `recommendations`.

### 4.4 SOC Overview & Analytics (`forensic/timeline.py`)

- **Posture Health Score** (`build_soc_overview()`): Starts at `100` and subtracts weighted penalties across saved incidents (`Critical: 22`, `High: 12`, `Medium: 5`, `Low: 2`), clamped to `[0, 100]` and labeled `Healthy` (85+), `Guarded` (65–84), `Elevated` (40–64), or `Critical` (<40).
- **Correlation Topology** (`build_correlation_graph()`): Builds a 3-tier `Source IP → User → Event Type` graph (up to 5 top nodes per tier) marking observed vs flagged paths from real event/finding references.
- **Event Volume Trend** (`build_volume_trend()`): Buckets UTC-normalized events chronologically into up to 8 intervals tracking total vs flagged event counts.

---

## 5. Test Cases & Validation Matrix

Run the automated suite in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

Latest verified result: **27 tests passed** (`Ran 27 tests in 0.640s — OK`), including 10 isolated functional integrity audit tests in `tests/test_functional_audit.py`.

| Area | What is verified |
| :--- | :--- |
| Parsing | Valid CSV & JSON inputs, malformed JSON rejected with `LogParseError` |
| Normalization | Timezone conversion to UTC, missing optional fields defaulted, invalid rows skipped & recorded |
| Rule detection | Auth failures, repeated failures, privilege keyword + `\bsudo\b` boundary (`pseudo` ignored), 30-min repeated window, off-hours login, multi-IP login |
| Correlation & scoring | No chaining past 30 min, score capping at 100, transparent score breakdown & tailored recommendations |
| Timeline, summary & SOC analytics | Chronological ordering, `is_flagged` marker, severity counts, rule counts, unique users/IPs, `build_soc_overview()`, `build_correlation_graph()`, `build_volume_trend()` |
| PDF generation | Valid `%PDF-1.4` header, `%%EOF` trailer, multi-page content generation |
| Persistence | SQLite initialization, migration, save, retrieve, summary listing, delete |
| Flask routes & error handling | Dashboard KPIs/charts, upload + SHA-256 + evidence retention, `/pdf`, `/report`, `/summary`, `/print`, `/delete`, `/favicon.ico`, CSRF & extension rejection, empty/malformed CSV & JSON uploads rejected cleanly, missing case 404 responses, security headers |
| Synthetic evaluation | `sample_logs/validation_labeled.csv` (7 hand-authored rows: TP=5, TN=2, FP=0, FN=0). Not a real-world accuracy estimate. |

---

## 6. Known Limitations

- Designed for **offline academic analysis** of supplied CSV/JSON logs; no live agent or network collection.
- The built-in Flask server is for **localhost demonstration**, not production hosting.
- Synthetic fixtures verify rule logic and regressions; they do **not** estimate real-world precision/recall.
- Evidence files are preserved unencrypted locally under `instance/evidence/`; restrict access on shared machines.
- Automated tests cover backend routes, parsing, detection, correlation, scoring, analytics, and PDF structure; visual rendering in a browser should be checked manually when changing CSS or SVG layout.

---

## 7. Future Enhancements

- Optional parsers for additional local log formats (e.g., syslog, Windows Event Log exports).
- Evaluation against larger, independently labelled public security datasets.
- Optional production WSGI deployment and encrypted evidence storage for non-academic use.

---

## 8. Conclusion

Tracepoint demonstrates how raw CSV and JSON security logs can be ingested locally, normalized to UTC, analyzed with explainable rule-based detections, correlated within bounded 30-minute windows, scored transparently, visualized through an offline SOC dashboard, preserved with SHA-256 integrity digests, and exported as JSON, print-ready HTML, and PDF 1.4 reports — without external APIs or unnecessary cloud dependencies.
