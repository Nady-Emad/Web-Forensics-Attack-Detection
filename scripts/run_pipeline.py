from __future__ import annotations

import argparse
import sys
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CURRENT_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import Config
from core.normalizer import normalize_events
from core.storage import StateStore
from correlation.engine import CorrelationEngine
from detectors.engine import DetectionEngine
from integrations.goaccess_runner import GoAccessRunner
from parsers.apache_parser import ApacheParser
from parsers.modsecurity_parser import ModSecurityParser
from parsers.nginx_parser import NginxParser
from parsers.ossec_parser import OSSECParser
from reporting.report_generator import ReportGenerator


def collect_events(
    apache_access: str | None = None,
    apache_error: str | None = None,
    nginx_access: str | None = None,
    modsecurity: str | None = None,
    ossec: str | None = None,
) -> list[dict]:
    events = []
    parser_map = [
        (apache_access, ApacheParser()),
        (apache_error, ApacheParser()),
        (nginx_access, NginxParser()),
        (modsecurity, ModSecurityParser()),
        (ossec, OSSECParser()),
    ]
    for file_path, parser in parser_map:
        if file_path:
            events.extend(parser.parse_file(file_path))
    return normalize_events(events)


def run_pipeline(
    use_samples: bool = False,
    export_elastic: bool = False,
    generate_reports: bool = True,
    apache_access: str | None = None,
    apache_error: str | None = None,
    nginx_access: str | None = None,
    modsecurity: str | None = None,
    ossec: str | None = None,
) -> dict:
    Config.ensure_directories()
    store = StateStore(Config.STATE_FOLDER)

    if use_samples:
        apache_access = str(Config.SAMPLE_LOGS_FOLDER / "apache_access.log")
        apache_error = str(Config.SAMPLE_LOGS_FOLDER / "apache_error.log")
        nginx_access = str(Config.SAMPLE_LOGS_FOLDER / "nginx_access.log")
        modsecurity = str(Config.SAMPLE_LOGS_FOLDER / "modsecurity_audit.jsonl")
        ossec = str(Config.SAMPLE_LOGS_FOLDER / "ossec_alerts.jsonl")

    events = collect_events(apache_access, apache_error, nginx_access, modsecurity, ossec)
    store.save_events(events)

    detections = DetectionEngine(Config).run(events)
    store.save_detections(detections)

    incidents = CorrelationEngine().run(detections)
    store.save_incidents(incidents)

    report_paths = {}
    if generate_reports:
        generator = ReportGenerator(Config.BASE_DIR, Config.REPORT_FOLDER)
        report_paths = generator.generate_all(events, detections, incidents)

    goaccess_result = GoAccessRunner(Config.GOACCESS_BINARY, Config.GOACCESS_OUTPUT_DIR).run(apache_access) if apache_access else None

    elastic_result = None
    if export_elastic:
        from integrations.elastic_exporter import ElasticExporter

        exporter = ElasticExporter(
            url=Config.ELASTICSEARCH_URL,
            username=Config.ELASTICSEARCH_USERNAME,
            password=Config.ELASTICSEARCH_PASSWORD,
            verify_certs=Config.ELASTICSEARCH_VERIFY_CERTS,
            event_index=Config.ELASTICSEARCH_EVENT_INDEX,
            incident_index=Config.ELASTICSEARCH_INCIDENT_INDEX,
        )
        elastic_result = exporter.export_all(events, incidents)

    return {
        "events": len(events),
        "detections": len(detections),
        "incidents": len(incidents),
        "reports": report_paths,
        "goaccess": goaccess_result,
        "elastic": elastic_result,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the web forensics pipeline.")
    parser.add_argument("--use-samples", action="store_true", help="Use bundled sample logs.")
    parser.add_argument("--export-elastic", action="store_true", help="Export results to Elasticsearch.")
    parser.add_argument("--generate-reports", action="store_true", help="Generate reports after processing.")
    parser.add_argument("--apache-access")
    parser.add_argument("--apache-error")
    parser.add_argument("--nginx-access")
    parser.add_argument("--modsecurity")
    parser.add_argument("--ossec")
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    result = run_pipeline(
        use_samples=args.use_samples,
        export_elastic=args.export_elastic,
        generate_reports=args.generate_reports or args.use_samples,
        apache_access=args.apache_access,
        apache_error=args.apache_error,
        nginx_access=args.nginx_access,
        modsecurity=args.modsecurity,
        ossec=args.ossec,
    )
    print(result)
