from __future__ import annotations

import re
from urllib.parse import unquote_plus

from detectors.base import build_detection


XSS_PATTERNS = [
    r"<script\b",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
    r"<iframe\b",
    r"%3cscript",
]


class XSSDetector:
    name = "xss"

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        compiled = [re.compile(pattern, re.IGNORECASE) for pattern in XSS_PATTERNS]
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
                            attack_type="xss",
                            matched_pattern=match.group(0),
                            severity="high",
                            evidence=f"XSS signature matched: {match.group(0)}",
                            risk_score=88,
                        )
                    )
                    break
        return detections
