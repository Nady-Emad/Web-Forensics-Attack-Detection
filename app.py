from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_from_directory, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename

from config import Config
from core.storage import StateStore
from core.utils import allowed_file, build_dashboard_metrics, get_unique_ips, parse_date_filter
from detectors.engine import DetectionEngine
from integrations.elastic_exporter import ElasticExporter
from integrations.goaccess_runner import GoAccessRunner
from parsers.apache_parser import ApacheParser
from parsers.modsecurity_parser import ModSecurityParser
from parsers.nginx_parser import NginxParser
from parsers.ossec_parser import OSSECParser
from scripts.run_pipeline import run_pipeline

app = Flask(__name__)
app.config.from_object(Config)
Config.ensure_directories()
csrf = CSRFProtect(app)
store = StateStore(Config.STATE_FOLDER)

PARSERS = {
    "apache": ApacheParser(),
    "nginx": NginxParser(),
    "modsecurity": ModSecurityParser(),
    "ossec": OSSECParser(),
}


def _load_current_state() -> dict:
    events = store.load_events()
    detections = store.load_detections()
    incidents = store.load_incidents()
    settings = store.load_settings()
    return {
        "events": events,
        "detections": detections,
        "incidents": incidents,
        "settings": settings,
    }


@app.context_processor
def inject_globals():
    state = _load_current_state()
    return {
        "app_title": Config.APP_TITLE,
        "current_year": datetime.utcnow().year,
        "stats": build_dashboard_metrics(state["events"], state["detections"], state["incidents"]),
    }


@app.route("/")
def dashboard():
    state = _load_current_state()
    metrics = build_dashboard_metrics(state["events"], state["detections"], state["incidents"])
    return render_template("dashboard.html", metrics=metrics)


@app.route("/ingest", methods=["GET", "POST"])
def ingest():
    if request.method == "POST":
        source_type = request.form.get("source_type", "").strip().lower()
        uploaded = request.files.get("log_file")
        if not source_type or source_type not in PARSERS:
            flash("Invalid source type selected.", "danger")
            return redirect(url_for("ingest"))
        if uploaded is None or not uploaded.filename:
            flash("No file uploaded.", "danger")
            return redirect(url_for("ingest"))
        if not allowed_file(uploaded.filename, Config.ALLOWED_EXTENSIONS):
            flash("Unsupported file type.", "danger")
            return redirect(url_for("ingest"))

        filename = f"{source_type}_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{secure_filename(uploaded.filename)}"
        source_dir = Config.DATA_FOLDER / "raw" / source_type
        source_dir.mkdir(parents=True, exist_ok=True)
        target = source_dir / filename
        uploaded.save(target)

        parser = PARSERS[source_type]
        events = parser.parse_file(target)
        current_events = store.load_events()
        current_events.extend(events)
        store.save_events(current_events)
        flash(f"Ingested {len(events)} events from {filename}.", "success")
        return redirect(url_for("ingest"))

    state = _load_current_state()
    return render_template("ingest.html", state=state)


@app.route("/ingest/run-detection", methods=["POST"])
def ingest_run_detection():
    events = store.load_events()
    engine = DetectionEngine(Config)
    detections = engine.run(events)
    store.save_detections(detections)
    flash(f"Detection completed. {len(detections)} suspicious events identified.", "success")
    return redirect(url_for("detections"))


@app.route("/ingest/run-correlation", methods=["POST"])
def ingest_run_correlation():
    from correlation.engine import CorrelationEngine

    detections = store.load_detections()
    incidents = CorrelationEngine().run(detections)
    store.save_incidents(incidents)
    flash(f"Correlation completed. {len(incidents)} incidents generated.", "success")
    return redirect(url_for("correlation_view"))


@app.route("/ingest/use-samples", methods=["POST"])
def ingest_use_samples():
    run_pipeline(use_samples=True, export_elastic=False, generate_reports=True)
    flash("Sample logs processed successfully.", "success")
    return redirect(url_for("dashboard"))


@app.route("/detections")
def detections():
    detections_data = store.load_detections()
    attack_type = request.args.get("attack_type", "").strip().lower()
    severity = request.args.get("severity", "").strip().lower()
    src_ip = request.args.get("src_ip", "").strip()
    date_value = request.args.get("date", "").strip()

    def match(item: dict) -> bool:
        if attack_type and item.get("attack_type", "").lower() != attack_type:
            return False
        if severity and item.get("severity", "").lower() != severity:
            return False
        if src_ip and item.get("src_ip") != src_ip:
            return False
        if date_value:
            target_date = parse_date_filter(date_value)
            if target_date is None:
                return False
            ts = parse_date_filter(item.get("timestamp", "")[:10])
            if ts != target_date:
                return False
        return True

    filtered = [item for item in detections_data if match(item)]
    return render_template("detections.html", detections=filtered, unique_ips=get_unique_ips(detections_data))


@app.route("/ip-forensics")
def ip_forensics():
    events = store.load_events()
    detections = store.load_detections()
    target_ip = request.args.get("ip", "").strip()
    ip_events = [e for e in events if e.get("src_ip") == target_ip] if target_ip else []
    ip_detections = [d for d in detections if d.get("src_ip") == target_ip] if target_ip else []
    request_counts = {}
    for event in ip_events:
        path = event.get("path") or event.get("uri") or "unknown"
        request_counts[path] = request_counts.get(path, 0) + 1
    return render_template(
        "ip_forensics.html",
        target_ip=target_ip,
        ip_events=ip_events,
        ip_detections=ip_detections,
        request_counts=request_counts,
        known_ips=get_unique_ips(events),
    )


@app.route("/correlation")
def correlation_view():
    incidents = store.load_incidents()
    return render_template("correlation.html", incidents=incidents)


@app.route("/reports", methods=["GET", "POST"])
def reports():
    from reporting.report_generator import ReportGenerator

    state = _load_current_state()
    generator = ReportGenerator(Config.BASE_DIR, Config.REPORT_FOLDER)
    generated_files = []
    if request.method == "POST":
        outputs = generator.generate_all(state["events"], state["detections"], state["incidents"])
        generated_files = [Path(value).name for value in outputs.values() if value]
        flash("Reports generated successfully.", "success")
    existing_reports = sorted([p.name for p in Config.REPORT_FOLDER.glob("*") if p.is_file()])
    return render_template("reports.html", reports=existing_reports, generated_files=generated_files)


@app.route("/reports/download/<path:filename>")
def download_report(filename: str):
    safe_path = Path(filename).name
    candidate = Config.REPORT_FOLDER / safe_path
    if not candidate.exists():
        abort(404)
    return send_from_directory(Config.REPORT_FOLDER, safe_path, as_attachment=True)


@app.route("/settings", methods=["GET", "POST"])
def settings():
    current = store.load_settings()
    if request.method == "POST":
        current.update(
            {
                "elasticsearch_url": request.form.get("elasticsearch_url", Config.ELASTICSEARCH_URL),
                "event_index": request.form.get("event_index", Config.ELASTICSEARCH_EVENT_INDEX),
                "incident_index": request.form.get("incident_index", Config.ELASTICSEARCH_INCIDENT_INDEX),
                "goaccess_binary": request.form.get("goaccess_binary", Config.GOACCESS_BINARY),
            }
        )
        store.save_settings(current)
        flash("Settings updated.", "success")
        return redirect(url_for("settings"))
    return render_template("settings.html", settings=current)


@app.route("/integrations/export-elastic", methods=["POST"])
def export_elastic():
    state = _load_current_state()
    settings = store.load_settings()
    exporter = ElasticExporter(
        url=settings.get("elasticsearch_url", Config.ELASTICSEARCH_URL),
        username=Config.ELASTICSEARCH_USERNAME,
        password=Config.ELASTICSEARCH_PASSWORD,
        verify_certs=Config.ELASTICSEARCH_VERIFY_CERTS,
        event_index=settings.get("event_index", Config.ELASTICSEARCH_EVENT_INDEX),
        incident_index=settings.get("incident_index", Config.ELASTICSEARCH_INCIDENT_INDEX),
    )
    result = exporter.export_all(state["events"], state["incidents"])
    flash(f"Elasticsearch export result: {result['status']}.", "success" if result["status"] == "ok" else "warning")
    return redirect(url_for("settings"))


@app.route("/integrations/run-goaccess", methods=["POST"])
def run_goaccess():
    runner = GoAccessRunner(Config.GOACCESS_BINARY, Config.GOACCESS_OUTPUT_DIR)
    access_log = Config.SAMPLE_LOGS_FOLDER / "apache_access.log"
    report = runner.run(access_log)
    flash(report["message"], "success" if report["status"] == "ok" else "warning")
    return redirect(url_for("reports"))


@app.route("/api/summary")
def api_summary():
    state = _load_current_state()
    metrics = build_dashboard_metrics(state["events"], state["detections"], state["incidents"])
    return jsonify(metrics)


if __name__ == "__main__":
    app.run(debug=True)
