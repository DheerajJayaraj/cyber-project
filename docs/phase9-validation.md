# Phase 9 — Testing and validation

## Code review and corrections

Inspection found a hardcoded Flask session key, removal of uploaded source files after analysis, unbounded repeated-activity counting, sliding correlation groups that could exceed the stated window, broad `sudo` substring matching, skipped-row details that were not persisted, and SQLite connections that were not closed.

Corrections now:

- Read `TRACEPOINT_SECRET_KEY` from the environment or generate a random key on app startup.
- Require a session-bound CSRF token for upload submissions and add basic response security headers.
- Retain original uploaded evidence under `instance/evidence/`, record its SHA-256 digest, and offer an evidence download.
- Store normalization errors with each investigation and include evidence metadata in the JSON and print-ready report.
- Bound repeated activity and incident correlation to 30-minute windows from the relevant group start.
- Use a word boundary for the `sudo` privilege indicator.
- Close every SQLite connection after its transaction or query.

## Automated checks

Command:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

Result: **10 tests passed**.

Coverage includes:

- CSV and JSON parsing, malformed JSON, timestamp normalization, and invalid-row reporting.
- Authentication failure, repeated failures, privilege-related detection, and a non-match case.
- Repeated-activity and incident-correlation time boundaries.
- Labeled synthetic event classification.
- SQLite schema initialization/migration, save, retrieve, and list operations.
- Flask upload flow, original-file retention, SHA-256 digest, JSON report, print view, CSRF rejection, extension validation, and response headers.

## Synthetic fixture results

`sample_logs/validation_labeled.csv` contains seven hand-authored records: five labelled suspicious and two labelled normal. At the event-reference level, the implemented rules produced:

| Measure | Count |
| --- | ---: |
| True positives | 5 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 2 |
| Precision | 1.00 |
| Recall | 1.00 |

These numbers only confirm that the chosen demonstration rows exercise the expected rules. The data was written to match those rules, is very small, and is not an independent or representative sample. No real-world accuracy or operational detection claim follows from it.

## Remaining validation limits

- No broad public or independently labelled dataset was used; false-positive and false-negative behavior on real logs is unknown.
- Upload size-limit behavior, malformed CSV edge cases, concurrent requests, database failure recovery, and visual browser/PDF rendering were not exercised by the automated suite.
- No performance benchmark or security penetration test was performed.
- Original evidence is retained locally but is not encrypted, signed, or protected by a full chain-of-custody workflow.
- The Flask development server is intended for localhost demonstration, not production deployment.
