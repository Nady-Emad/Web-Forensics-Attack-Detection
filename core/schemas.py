from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone


def base_event() -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_type": "",
        "web_server": "",
        "log_file": "",
        "src_ip": "",
        "method": "",
        "path": "",
        "query_string": "",
        "status_code": None,
        "user_agent": "",
        "referer": "",
        "response_size": None,
        "modsec_rule_id": "",
        "ossec_rule_id": "",
        "attack_type": "",
        "matched_pattern": "",
        "severity": "info",
        "raw_event": "",
        "normalized_message": "",
        "tags": [],
        "host": "",
        "transaction_id": "",
        "uri": "",
    }


def merge_event(data: dict) -> dict:
    event = base_event()
    event.update(deepcopy(data))
    return event
