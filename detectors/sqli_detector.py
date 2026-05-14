from __future__ import annotations

import re
from urllib.parse import unquote_plus

from detectors.base import build_detection


SQLI_PATTERNS = [
    r"union\s+select",
    r"or\s+1=1",
    r"select\s+.*from",
    r"information_schema",
    r"sleep\s*\(",
    r"benchmark\s*\(",
    r"load_file\s*\(",
    r"into\s+outfile",
    r"waitfor\s+delay",
]


class SQLiDetector:
    name = "sqli"

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        compiled = [re.compile(pattern, re.IGNORECASE) for pattern in SQLI_PATTERNS]
        for event in events:
            text = " ".join(
                [
                    str(event.get("path", "")),
                    str(event.get("query_string", "")),
                    str(event.get("normalized_message", "")),
                    str(event.get("raw_event", "")),
                ]
            )
            decoded = unquote_plus(text)
            for pattern in compiled:
                match = pattern.search(decoded)
                if match:
                    detections.append(
                        build_detection(
                            event,
                            attack_type="sql_injection",
                            matched_pattern=match.group(0),
                            severity="critical" if "modsecurity" in event.get("source_type", "") else "high",
                            evidence=f"SQLi signature matched: {match.group(0)}",
                            risk_score=95,
                        )
                    )
                    break
            else:
                if event.get("status_code") == 500 and any(keyword in decoded.lower() for keyword in ["sql syntax", "database error", "mysql", "odbc"]):
                    detections.append(
                        build_detection(
                            event,
                            attack_type="sql_injection",
                            matched_pattern="database_error_after_crafted_request",
                            severity="high",
                            evidence="Database error response followed suspicious request content.",
                            risk_score=85,
                        )
                    )
        return detections
