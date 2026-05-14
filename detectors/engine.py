from __future__ import annotations

from core.normalizer import normalize_events
from detectors.bruteforce_detector import BruteForceDetector
from detectors.ddos_detector import DDoSDetector
from detectors.recon_detector import ReconDetector
from detectors.sqli_detector import SQLiDetector
from detectors.traversal_detector import TraversalDetector
from detectors.xss_detector import XSSDetector


class DetectionEngine:
    def __init__(self, config):
        self.detectors = [
            SQLiDetector(),
            XSSDetector(),
            TraversalDetector(),
            ReconDetector(),
            BruteForceDetector(
                threshold=getattr(config, "BRUTE_FORCE_THRESHOLD", 5),
                window_minutes=getattr(config, "BRUTE_FORCE_WINDOW_MINUTES", 10),
            ),
            DDoSDetector(
                threshold_per_minute=getattr(config, "DDOS_THRESHOLD_PER_MINUTE", 30),
                same_path_threshold=getattr(config, "DDOS_SAME_PATH_THRESHOLD", 15),
            ),
        ]

    def run(self, events: list[dict]) -> list[dict]:
        normalized = normalize_events(events)
        detections = []
        seen = set()
        for detector in self.detectors:
            for item in detector.run(normalized):
                signature = (
                    item.get("timestamp"),
                    item.get("src_ip"),
                    item.get("attack_type"),
                    item.get("matched_pattern"),
                    item.get("path"),
                )
                if signature in seen:
                    continue
                seen.add(signature)
                detections.append(item)
        return sorted(detections, key=lambda item: item.get("risk_score", 0), reverse=True)
