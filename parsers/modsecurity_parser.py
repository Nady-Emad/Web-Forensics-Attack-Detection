from __future__ import annotations

import json
from pathlib import Path

from core.schemas import merge_event
from core.utils import parse_request_target, parse_timestamp


class ModSecurityParser:
    source_type = "modsecurity"

    def parse_object(self, payload: dict, log_file: str = "") -> dict:
        request_uri = payload.get("uri") or payload.get("request", {}).get("uri", "")
        path, query = parse_request_target(request_uri)
        return merge_event(
            {
                "timestamp": parse_timestamp(str(payload.get("timestamp", ""))),
                "source_type": self.source_type,
                "web_server": payload.get("web_server", ""),
                "log_file": log_file,
                "src_ip": payload.get("src_ip") or payload.get("transaction", {}).get("client_ip", ""),
                "method": payload.get("method") or payload.get("request", {}).get("method", ""),
                "path": path,
                "query_string": query,
                "status_code": payload.get("status_code") or payload.get("response", {}).get("status"),
                "user_agent": payload.get("user_agent", ""),
                "modsec_rule_id": str(payload.get("rule_id", "")),
                "transaction_id": payload.get("transaction_id", ""),
                "uri": request_uri,
                "raw_event": json.dumps(payload),
                "normalized_message": payload.get("message", ""),
                "matched_pattern": payload.get("message", ""),
                "severity": str(payload.get("severity", "high")).lower(),
                "tags": payload.get("tags", []),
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
