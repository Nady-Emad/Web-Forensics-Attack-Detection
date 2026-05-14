from __future__ import annotations

from copy import deepcopy


def build_detection(event: dict, attack_type: str, matched_pattern: str, severity: str, evidence: str, risk_score: int) -> dict:
    item = deepcopy(event)
    item["attack_type"] = attack_type
    item["matched_pattern"] = matched_pattern
    item["severity"] = severity
    item["evidence"] = evidence
    item["risk_score"] = risk_score
    return item
