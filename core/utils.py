from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from dateutil import parser as date_parser


def allowed_file(filename: str, allowed_extensions: set[str]) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_extensions


def parse_timestamp(value: str) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat()
    try:
        parsed = date_parser.parse(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            parsed = parsed.astimezone(timezone.utc)
        return parsed.isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def parse_request_target(target: str) -> tuple[str, str]:
    if not target:
        return "", ""
    parsed = urlparse(target)
    if parsed.scheme and parsed.netloc:
        query = parsed.query
        path = parsed.path
    else:
        if "?" in target:
            path, query = target.split("?", 1)
        else:
            path, query = target, ""
    return path or "/", query


def parse_date_filter(value: str):
    try:
        return date_parser.parse(value).date()
    except Exception:
        return None


def safe_json_dump(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def safe_json_load(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def get_unique_ips(items: list[dict]) -> list[str]:
    values = sorted({item.get("src_ip", "") for item in items if item.get("src_ip")})
    return values


def build_dashboard_metrics(events: list[dict], detections: list[dict], incidents: list[dict]) -> dict:
    attack_counter = Counter(item.get("attack_type", "unknown") for item in detections)
    ip_counter = Counter(item.get("src_ip", "unknown") for item in detections if item.get("src_ip"))
    severity_counter = Counter(item.get("severity", "unknown") for item in detections)
    source_counter = Counter(item.get("source_type", "unknown") for item in events)
    timeline = Counter((item.get("timestamp", "") or "")[:13] for item in detections if item.get("timestamp"))
    high_risk = sorted(detections, key=lambda x: x.get("risk_score", 0), reverse=True)[:10]
    recent_alerts = sorted(detections, key=lambda x: x.get("timestamp", ""), reverse=True)[:10]

    return {
        "total_logs_ingested": len(events),
        "total_suspicious_events": len(detections),
        "total_incidents": len(incidents),
        "top_malicious_ips": ip_counter.most_common(10),
        "attack_distribution": dict(attack_counter),
        "severity_distribution": dict(severity_counter),
        "source_distribution": dict(source_counter),
        "timeline": dict(sorted(timeline.items())),
        "high_risk_requests": high_risk,
        "recent_alerts": recent_alerts,
    }
