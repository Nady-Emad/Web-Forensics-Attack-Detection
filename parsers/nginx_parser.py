from __future__ import annotations

import re
from pathlib import Path

from core.schemas import merge_event
from core.utils import parse_request_target, parse_timestamp


ACCESS_RE = re.compile(
    r'(?P<src_ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>[^"]+) HTTP/[0-9.]+" '
    r'(?P<status_code>\d{3}) (?P<response_size>\S+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
)

ERROR_RE = re.compile(
    r"(?P<timestamp>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>[^\]]+)\] \d+#\d+: "
    r"\*(?P<conn>\d+) (?P<message>.*?), client: (?P<src_ip>[^,]+), server: (?P<server>[^,]+), request: \"(?P<request>[^\"]*)\""
)


class NginxParser:
    source_type = "nginx"

    def parse_line(self, line: str, log_file: str = "") -> dict | None:
        text = line.strip()
        if not text:
            return None

        access_match = ACCESS_RE.match(text)
        if access_match:
            data = access_match.groupdict()
            path, query = parse_request_target(data["target"])
            return merge_event(
                {
                    "timestamp": parse_timestamp(data["timestamp"]),
                    "source_type": self.source_type,
                    "web_server": "nginx",
                    "log_file": log_file,
                    "src_ip": data["src_ip"],
                    "method": data["method"],
                    "path": path,
                    "query_string": query,
                    "status_code": int(data["status_code"]),
                    "referer": data["referer"] if data["referer"] != "-" else "",
                    "user_agent": data["user_agent"],
                    "response_size": None if data["response_size"] == "-" else int(data["response_size"]),
                    "raw_event": text,
                    "normalized_message": f"Nginx access from {data['src_ip']} to {path}",
                }
            )

        error_match = ERROR_RE.match(text)
        if error_match:
            data = error_match.groupdict()
            request = data.get("request", "")
            method = request.split(" ", 1)[0] if request else ""
            path, query = parse_request_target(request.split(" ", 2)[1] if len(request.split(" ")) >= 2 else "")
            return merge_event(
                {
                    "timestamp": parse_timestamp(data["timestamp"]),
                    "source_type": self.source_type,
                    "web_server": "nginx",
                    "log_file": log_file,
                    "src_ip": data["src_ip"],
                    "method": method,
                    "path": path,
                    "query_string": query,
                    "raw_event": text,
                    "normalized_message": data["message"],
                    "status_code": 500 if "error" in (data.get("level") or "").lower() else None,
                    "tags": ["error_log", (data.get("level") or "").lower()],
                }
            )

        return None

    def parse_file(self, path: str | Path) -> list[dict]:
        path = Path(path)
        events = []
        for line in path.read_text(encoding="utf-8").splitlines():
            event = self.parse_line(line, log_file=path.name)
            if event:
                events.append(event)
        return events
