from __future__ import annotations

import json
from pathlib import Path

from core.schemas import merge_event
from core.utils import parse_request_target, parse_timestamp


class OSSECParser:
    source_type = "ossec"

    def parse_object(self, payload: dict, log_file: str = "") -> dict:
        request_uri = payload.get("url", "")
        path, query = parse_request_target(request_uri)
        rule = payload.get("rule", {})
        agent = payload.get("agent", {})
        return merge_event(
            {
                "timestamp": parse_timestamp(str(payload.get("timestamp", ""))),
                "source_type": self.source_type,
                "log_file": log_file,
                "src_ip": payload.get("src_ip", ""),
                "host": agent.get("name", payload.get("host", "")),
                "ossec_rule_id": str(rule.get("id", "")),
                "method": payload.get("method", ""),
                "path": path,
                "query_string": query,
                "uri": request_uri,
                "status_code": payload.get("status_code"),
                "raw_event": json.dumps(payload),
                "normalized_message": payload.get("full_log", payload.get("message", "")),
                "severity": str(rule.get("level", payload.get("severity", "medium"))).lower(),
                "user_agent": payload.get("user_agent", ""),
                "tags": payload.get("groups", []),
            }
        )

    def parse_file(self, path: str | Path) -> list[dict]:
        path = Path(path)
        events = []
        for line in path.read_text(encoding="utf-8").splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                continue
            events.append(self.parse_object(payload, log_file=path.name))
        return events
