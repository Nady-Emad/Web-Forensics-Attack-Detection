from __future__ import annotations

from collections import defaultdict

from dateutil import parser as date_parser

from detectors.base import build_detection


class DDoSDetector:
    name = "ddos"

    def __init__(self, threshold_per_minute: int = 30, same_path_threshold: int = 15):
        self.threshold_per_minute = threshold_per_minute
        self.same_path_threshold = same_path_threshold

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        minute_buckets = defaultdict(list)
        path_buckets = defaultdict(int)

        for event in events:
            src_ip = event.get("src_ip")
            if not src_ip:
                continue
            try:
                ts = date_parser.parse(event["timestamp"])
            except Exception:
                continue
            minute_key = (src_ip, ts.strftime("%Y-%m-%dT%H:%M"))
            minute_buckets[minute_key].append(event)
            path_key = (src_ip, event.get("path", ""))
            path_buckets[path_key] += 1

        flagged_ips = set()
        for (src_ip, minute), bucket in minute_buckets.items():
            if len(bucket) >= self.threshold_per_minute:
                flagged_ips.add(src_ip)
                detections.append(
                    build_detection(
                        bucket[0],
                        attack_type="ddos_abuse",
                        matched_pattern=f"{len(bucket)}_requests_in_1m",
                        severity="critical",
                        evidence=f"Detected {len(bucket)} requests in one minute from {src_ip}.",
                        risk_score=98,
                    )
                )

        for (src_ip, path), count in path_buckets.items():
            if count >= self.same_path_threshold:
                sample = next((event for event in events if event.get("src_ip") == src_ip and event.get("path") == path), None)
                if sample:
                    detections.append(
                        build_detection(
                            sample,
                            attack_type="ddos_abuse",
                            matched_pattern=f"{count}_repeated_requests_same_path",
                            severity="high" if src_ip not in flagged_ips else "critical",
                            evidence=f"Detected {count} repeated requests to {path} from {src_ip}.",
                            risk_score=92 if src_ip not in flagged_ips else 99,
                        )
                    )
        return detections
