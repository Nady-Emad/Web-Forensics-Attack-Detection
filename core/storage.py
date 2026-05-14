from __future__ import annotations

from pathlib import Path

from core.utils import safe_json_dump, safe_json_load


class StateStore:
    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.events_file = self.state_dir / "events.json"
        self.detections_file = self.state_dir / "detections.json"
        self.incidents_file = self.state_dir / "incidents.json"
        self.settings_file = self.state_dir / "settings.json"

    def load_events(self) -> list[dict]:
        return safe_json_load(self.events_file, [])

    def save_events(self, payload: list[dict]) -> None:
        safe_json_dump(self.events_file, payload)

    def load_detections(self) -> list[dict]:
        return safe_json_load(self.detections_file, [])

    def save_detections(self, payload: list[dict]) -> None:
        safe_json_dump(self.detections_file, payload)

    def load_incidents(self) -> list[dict]:
        return safe_json_load(self.incidents_file, [])

    def save_incidents(self, payload: list[dict]) -> None:
        safe_json_dump(self.incidents_file, payload)

    def load_settings(self) -> dict:
        return safe_json_load(
            self.settings_file,
            {
                "elasticsearch_url": "http://localhost:9200",
                "event_index": "web-forensics-events",
                "incident_index": "web-forensics-incidents",
                "goaccess_binary": "goaccess",
            },
        )

    def save_settings(self, payload: dict) -> None:
        safe_json_dump(self.settings_file, payload)
