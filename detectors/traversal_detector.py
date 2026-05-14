from __future__ import annotations

import re
from urllib.parse import unquote_plus

from detectors.base import build_detection


TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.%2f",
    r"/etc/passwd",
    r"win\.ini",
    r"\.\.\\",
    r"%2e%2e%2f",
]


class TraversalDetector:
    name = "directory_traversal"

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        compiled = [re.compile(pattern, re.IGNORECASE) for pattern in TRAVERSAL_PATTERNS]
        for event in events:
            text = " ".join([str(event.get("path", "")), str(event.get("query_string", "")), str(event.get("raw_event", ""))])
            decoded = unquote_plus(text)
            for pattern in compiled:
                match = pattern.search(decoded)
                if match:
                    detections.append(
                        build_detection(
                            event,
                            attack_type="directory_traversal",
                            matched_pattern=match.group(0),
                            severity="high",
                            evidence=f"Traversal signature matched: {match.group(0)}",
                            risk_score=86,
                        )
                    )
                    break
        return detections
