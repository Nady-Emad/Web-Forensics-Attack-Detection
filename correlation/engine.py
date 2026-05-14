from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import timedelta

from dateutil import parser as date_parser


SEVERITY_ORDER = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


class CorrelationEngine:
    def __init__(self, window_minutes: int = 15):
        self.window_minutes = window_minutes

    def _severity_from_score(self, score: int) -> str:
        if score >= 95:
            return "critical"
        if score >= 85:
            return "high"
        if score >= 70:
            return "medium"
        return "low"

    def _recommendation(self, attack_type: str) -> str:
        mapping = {
            "sql_injection": "Block the source IP, review vulnerable input handling, and inspect affected database queries.",
            "xss": "Sanitize user-supplied input, add output encoding, and inspect application templates.",
            "brute_force": "Rate-limit authentication endpoints, enable MFA, and review compromised accounts.",
            "ddos_abuse": "Apply rate limits, CDN/WAF protections, and temporary blocks for the source subnet.",
            "directory_traversal": "Review file path handling, restrict filesystem access, and confirm no sensitive files were exposed.",
            "recon_scanner": "Block scanning IPs, harden exposed routes, and reduce information disclosure.",
        }
        return mapping.get(attack_type, "Review the source IP and affected application paths for abnormal behavior.")

    def run(self, detections: list[dict]) -> list[dict]:
        buckets = defaultdict(list)
        for item in detections:
            try:
                ts = date_parser.parse(item["timestamp"])
            except Exception:
                continue
            key = (
                item.get("src_ip", "unknown"),
                item.get("attack_type", "unknown"),
                ts.replace(minute=(ts.minute // self.window_minutes) * self.window_minutes, second=0, microsecond=0).isoformat(),
            )
            buckets[key].append(item)

        incidents = []
        for (_, attack_type, _), bucket in buckets.items():
            ordered = sorted(bucket, key=lambda item: item.get("timestamp", ""))
            source_ips = sorted({item.get("src_ip", "") for item in ordered if item.get("src_ip")})
            affected_paths = sorted({item.get("path", "") for item in ordered if item.get("path")})
            evidence = [item.get("evidence", item.get("normalized_message", "")) for item in ordered[:10]]
            involved_sources = sorted({item.get("source_type", "") for item in ordered if item.get("source_type")})
            scores = [int(item.get("risk_score", 0)) for item in ordered]
            risk_score = max(scores) if scores else 0
            if len(ordered) >= 3:
                risk_score = min(100, risk_score + 5)
            severity = self._severity_from_score(risk_score)

            incidents.append(
                {
                    "incident_id": str(uuid.uuid4()),
                    "first_seen": ordered[0].get("timestamp"),
                    "last_seen": ordered[-1].get("timestamp"),
                    "source_ips": source_ips,
                    "attack_type": attack_type,
                    "affected_paths": affected_paths,
                    "evidence": evidence,
                    "involved_log_sources": involved_sources,
                    "risk_score": risk_score,
                    "severity": severity,
                    "recommendations": self._recommendation(attack_type),
                    "event_count": len(ordered),
                }
            )
        return sorted(incidents, key=lambda item: item.get("risk_score", 0), reverse=True)
