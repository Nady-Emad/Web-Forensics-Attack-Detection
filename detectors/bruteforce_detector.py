from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from dateutil import parser as date_parser

from detectors.base import build_detection


LOGIN_KEYWORDS = ["/login", "/signin", "/admin/login", "/wp-login.php"]


class BruteForceDetector:
    name = "bruteforce"

    def __init__(self, threshold: int = 5, window_minutes: int = 10):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        failed_attempts = defaultdict(list)
        for event in events:
            path = str(event.get("path", "")).lower()
            status = int(event.get("status_code") or 0)
            if any(keyword in path for keyword in LOGIN_KEYWORDS) and status in {401, 403} and event.get("src_ip"):
                try:
                    ts = date_parser.parse(event["timestamp"])
                except Exception:
                    continue
                failed_attempts[event["src_ip"]].append((ts, event))

        for src_ip, attempts in failed_attempts.items():
            attempts.sort(key=lambda item: item[0])
            for index, (ts, event) in enumerate(attempts):
                window_end = ts + timedelta(minutes=self.window_minutes)
                count = sum(1 for candidate_ts, _ in attempts[index:] if candidate_ts <= window_end)
                if count >= self.threshold:
                    detections.append(
                        build_detection(
                            event,
                            attack_type="brute_force",
                            matched_pattern=f"{count}_failed_logins_in_{self.window_minutes}m",
                            severity="high",
                            evidence=f"Detected {count} failed login attempts from {src_ip} within {self.window_minutes} minutes.",
                            risk_score=90,
                        )
                    )
                    break
        return detections
