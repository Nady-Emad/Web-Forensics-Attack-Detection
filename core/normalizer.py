from __future__ import annotations

from core.schemas import merge_event
from core.utils import parse_timestamp


def normalize_events(events: list[dict]) -> list[dict]:
    normalized = []
    for item in events:
        event = merge_event(item)
        event["timestamp"] = parse_timestamp(str(event.get("timestamp", "")))
        if event.get("path") and not event.get("uri"):
            event["uri"] = event["path"]
        event["normalized_message"] = (
            event.get("normalized_message")
            or f"{event.get('source_type', 'unknown')} request from {event.get('src_ip', 'unknown')} to {event.get('path', '')}"
        )
        normalized.append(event)
    return normalized
