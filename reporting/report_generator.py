from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader


class ReportGenerator:
    def __init__(self, base_dir: str | Path, output_dir: str | Path):
        self.base_dir = Path(base_dir)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.env = Environment(loader=FileSystemLoader(self.base_dir / "reporting" / "templates"))

    def _build_context(self, events: list[dict], detections: list[dict], incidents: list[dict]) -> dict:
        top_ips = Counter(item.get("src_ip", "unknown") for item in detections if item.get("src_ip")).most_common(10)
        attack_types = Counter(item.get("attack_type", "unknown") for item in detections).most_common()
        time_range = {
            "start": min((item.get("timestamp") for item in events), default="N/A"),
            "end": max((item.get("timestamp") for item in events), default="N/A"),
        }
        return {
            "generated_at": datetime.utcnow().isoformat(),
            "events": events,
            "detections": detections,
            "incidents": incidents,
            "time_range": time_range,
            "summary": {
                "total_events": len(events),
                "total_suspicious_events": len(detections),
                "total_incidents": len(incidents),
                "top_ips": top_ips,
                "attack_types": attack_types,
                "affected_assets": sorted({item.get("host", "") for item in events if item.get("host")}),
            },
        }

    def generate_html(self, events: list[dict], detections: list[dict], incidents: list[dict]) -> str:
        template = self.env.get_template("report_template.html")
        context = self._build_context(events, detections, incidents)
        html = template.render(**context)
        path = self.output_dir / "forensic_report.html"
        path.write_text(html, encoding="utf-8")
        return str(path)

    def generate_pdf(self, html_path: str | Path) -> str:
        try:
            from weasyprint import HTML
        except ImportError:
            raise ImportError(
                "WeasyPrint is not available. PDF generation is disabled. "
                "Install required system libraries: https://doc.courtbouillon.org/weasyprint/stable/first_steps.html"
            )
        html_path = Path(html_path)
        pdf_path = self.output_dir / "forensic_report.pdf"
        HTML(filename=str(html_path)).write_pdf(str(pdf_path))
        return str(pdf_path)

    def generate_json(self, incidents: list[dict]) -> str:
        path = self.output_dir / "incidents.json"
        path.write_text(json.dumps(incidents, indent=2, ensure_ascii=False), encoding="utf-8")
        return str(path)

    def generate_csv(self, incidents: list[dict]) -> str:
        path = self.output_dir / "incidents.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            fieldnames = [
                "incident_id",
                "first_seen",
                "last_seen",
                "attack_type",
                "severity",
                "risk_score",
                "event_count",
                "source_ips",
                "affected_paths",
                "involved_log_sources",
                "recommendations",
            ]
            writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for incident in incidents:
                row = dict(incident)
                row["source_ips"] = ", ".join(incident.get("source_ips", []))
                row["affected_paths"] = ", ".join(incident.get("affected_paths", []))
                row["involved_log_sources"] = ", ".join(incident.get("involved_log_sources", []))
                writer.writerow(row)
        return str(path)

    def generate_all(self, events: list[dict], detections: list[dict], incidents: list[dict]) -> dict:
        html_path = self.generate_html(events, detections, incidents)
        pdf_path = None
        try:
            pdf_path = self.generate_pdf(html_path)
        except ImportError as e:
            print(f"Warning: {e}")
        json_path = self.generate_json(incidents)
        csv_path = self.generate_csv(incidents)
        return {
            "html": html_path,
            "pdf": pdf_path,
            "json": json_path,
            "csv": csv_path,
        }
