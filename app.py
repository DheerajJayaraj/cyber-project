import hashlib
import json
import os
import secrets
import uuid
from io import BytesIO
from pathlib import Path

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.utils import secure_filename

from config import ALLOWED_EXTENSIONS, MAX_CONTENT_LENGTH, UPLOAD_DIR
from database.models import delete as delete_investigation, get, initialize, list_all_with_summary, save
from detection.correlation import correlate
from detection.risk_scoring import score_incident
from detection.rules import detect
from forensic.log_parser import LogParseError, parse_log
from forensic.normalizer import normalize
from forensic.timeline import (
    SEVERITY_ORDER,
    build_correlation_graph,
    build_soc_overview,
    build_summary,
    build_timeline,
    build_volume_trend,
)
from reports.report_generator import generate_pdf_report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
app.secret_key = os.environ.get("TRACEPOINT_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
initialize()


def _valid_csrf() -> bool:
    submitted_token = request.form.get("csrf_token", "")
    expected_token = session.get("csrf_token", "")
    return bool(submitted_token and expected_token and secrets.compare_digest(submitted_token, expected_token))


def _enrich_incidents(incidents: list[dict]) -> list[dict]:
    enriched = []
    for incident in incidents:
        if "score_explanation" not in incident or "recommendations" not in incident:
            assessment = score_incident(incident.get("findings") or [])
            enriched.append({**incident, **assessment})
        else:
            enriched.append(incident)
    return enriched


@app.get("/favicon.ico")
def favicon():
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="7" fill="#153d42" stroke="#1c6765"/>'
        '<text x="16" y="22" font-family="monospace" font-size="18" '
        'text-anchor="middle" fill="#54d6cb">T</text></svg>'
    )
    return Response(svg, mimetype="image/svg+xml")


@app.get("/")
def dashboard():
    session.setdefault("csrf_token", secrets.token_urlsafe(32))
    investigations = list_all_with_summary()
    overview = build_soc_overview(investigations)
    return render_template("dashboard.html", investigations=investigations, overview=overview)


@app.post("/analyze")
def analyze_upload():
    if not _valid_csrf():
        abort(400, description="Invalid form token. Reload the page and try again.")
    uploaded = request.files.get("log_file")
    if not uploaded or not uploaded.filename:
        flash("Choose a CSV or JSON log file first.", "error")
        return redirect(url_for("dashboard"))
    filename = secure_filename(uploaded.filename)
    if not filename or Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        flash("Only .csv and .json files are supported.", "error")
        return redirect(url_for("dashboard"))
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    stored = UPLOAD_DIR / f"{uuid.uuid4().hex}_{filename}"
    saved = False
    try:
        uploaded.save(stored)
        digest = hashlib.sha256(stored.read_bytes()).hexdigest()
        raw = parse_log(stored)
        events, errors = normalize(raw)
        if not events:
            raise LogParseError("No valid timestamped events were found.")
        findings = detect(events)
        incidents = correlate(events, findings)
        investigation_id = save(filename, events, findings, incidents, stored.name, digest, errors)
        saved = True
    except LogParseError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))
    except Exception:
        app.logger.exception("Investigation upload failed")
        flash("The upload could not be analyzed. Check the application log for details.", "error")
        return redirect(url_for("dashboard"))
    finally:
        if not saved:
            stored.unlink(missing_ok=True)
    return redirect(url_for("investigation", investigation_id=investigation_id, skipped=len(errors)))


@app.get("/investigations/<int:investigation_id>")
def investigation(investigation_id):
    session.setdefault("csrf_token", secrets.token_urlsafe(32))
    record = get(investigation_id)
    if not record:
        abort(404)
    data = json.loads(record["data_json"])
    events = data["events"]
    findings = data["findings"]
    incidents = _enrich_incidents(data["incidents"])
    timeline = build_timeline(events, findings)
    summary = build_summary(events, findings, incidents)
    topology_graph = build_correlation_graph(events, findings)
    volume_trend = build_volume_trend(events, findings)
    return render_template(
        "investigation.html",
        record=record,
        events=events,
        findings=findings,
        incidents=incidents,
        timeline=timeline,
        summary=summary,
        topology_graph=topology_graph,
        volume_trend=volume_trend,
        validation_errors=json.loads(record.get("validation_errors_json") or "[]"),
    )


@app.get("/investigations/<int:investigation_id>/summary")
def investigation_summary(investigation_id):
    record = get(investigation_id)
    if not record:
        abort(404)
    data = json.loads(record["data_json"])
    incidents = _enrich_incidents(data["incidents"])
    return jsonify(
        {
            "case_id": f"IR-{investigation_id:04d}",
            "filename": record["filename"],
            "created_at": record["created_at"],
            "evidence_sha256": record.get("evidence_sha256"),
            **build_summary(data["events"], data["findings"], incidents),
        }
    )


@app.get("/investigations/<int:investigation_id>/report")
def report(investigation_id):
    record = get(investigation_id)
    if not record:
        abort(404)
    data = json.loads(record["data_json"])
    incidents = _enrich_incidents(data["incidents"])
    summary = build_summary(data["events"], data["findings"], incidents)
    payload = {
        "case_id": f"IR-{investigation_id:04d}",
        "filename": record["filename"],
        "created_at": record["created_at"],
        "evidence_sha256": record.get("evidence_sha256"),
        "validation_errors": json.loads(record.get("validation_errors_json") or "[]"),
        "summary": summary,
        **{**data, "incidents": incidents},
    }
    return send_file(
        BytesIO(json.dumps(payload, indent=2).encode("utf-8")),
        mimetype="application/json",
        as_attachment=True,
        download_name=f"investigation-{investigation_id}.json",
    )


@app.get("/investigations/<int:investigation_id>/pdf")
def pdf_report(investigation_id):
    record = get(investigation_id)
    if not record:
        abort(404)
    data = json.loads(record["data_json"])
    incidents = _enrich_incidents(data["incidents"])
    validation_errors = json.loads(record.get("validation_errors_json") or "[]")
    pdf_bytes = generate_pdf_report(record, data["events"], data["findings"], incidents, validation_errors)
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"investigation-{investigation_id}.pdf",
    )


@app.get("/investigations/<int:investigation_id>/evidence")
def evidence(investigation_id):
    record = get(investigation_id)
    if not record:
        abort(404)
    evidence_name = record.get("evidence_name")
    if not evidence_name:
        abort(404)
    evidence_path = UPLOAD_DIR / Path(evidence_name).name
    if not evidence_path.is_file():
        abort(404)
    return send_file(evidence_path, as_attachment=True, download_name=record["filename"])


@app.get("/investigations/<int:investigation_id>/print")
def printable_report(investigation_id):
    record = get(investigation_id)
    if not record:
        abort(404)
    data = json.loads(record["data_json"])
    incidents = _enrich_incidents(data["incidents"])
    validation_errors = json.loads(record.get("validation_errors_json") or "[]")
    return render_template(
        "print_report.html",
        record=record,
        events=data["events"],
        findings=data["findings"],
        incidents=incidents,
        validation_errors=validation_errors,
    )


@app.post("/investigations/<int:investigation_id>/delete")
def delete_case(investigation_id):
    if not _valid_csrf():
        abort(400, description="Invalid form token. Reload the page and try again.")
    evidence_name = delete_investigation(investigation_id)
    if evidence_name is None:
        abort(404)
    if evidence_name:
        (UPLOAD_DIR / Path(evidence_name).name).unlink(missing_ok=True)
    flash(f"Investigation IR-{investigation_id:04d} was deleted.", "info")
    return redirect(url_for("dashboard"))


@app.errorhandler(413)
def too_large(_error):
    flash("Upload is larger than the 10 MB limit.", "error")
    return redirect(url_for("dashboard"))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
