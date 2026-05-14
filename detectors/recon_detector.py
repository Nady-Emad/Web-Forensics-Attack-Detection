from __future__ import annotations

from collections import defaultdict

from detectors.base import build_detection


SCANNER_UA_KEYWORDS = ["sqlmap", "nikto", "dirbuster", "gobuster", "nmap", "masscan", "acunetix"]


class ReconDetector:
    name = "recon"

    def run(self, events: list[dict]) -> list[dict]:
        detections = []
        not_found_by_ip = defaultdict(set)

        for event in events:
            user_agent = str(event.get("user_agent", "")).lower()
            if any(keyword in user_agent for keyword in SCANNER_UA_KEYWORDS):
                detections.append(
                    build_detection(
                        event,
                        attack_type="recon_scanner",
                        matched_pattern=user_agent,
                        severity="medium",
                        evidence="Known scanner user-agent detected.",
                        risk_score=70,
                    )
                )
            if event.get("status_code") == 404 and event.get("src_ip"):
                not_found_by_ip[event["src_ip"]].add(event.get("path", ""))

        for event in events:
            src_ip = event.get("src_ip")
            if src_ip and len(not_found_by_ip.get(src_ip, set())) >= 5:
                detections.append(
                    build_detection(
                        event,
                        attack_type="recon_scanner",
                        matched_pattern="multi_path_404_enumeration",
                        severity="medium",
                        evidence="Single IP triggered repeated 404s across many paths.",
                        risk_score=65,
                    )
                )
        return detections
