from __future__ import annotations

from elasticsearch import Elasticsearch, helpers


class ElasticExporter:
    def __init__(self, url: str, username: str | None, password: str | None, verify_certs: bool, event_index: str, incident_index: str):
        self.url = url
        self.username = username or None
        self.password = password or None
        self.verify_certs = verify_certs
        self.event_index = event_index
        self.incident_index = incident_index

    def _client(self) -> Elasticsearch:
        auth = (self.username, self.password) if self.username and self.password else None
        return Elasticsearch(self.url, basic_auth=auth, verify_certs=self.verify_certs)

    def _bulk(self, client: Elasticsearch, index: str, documents: list[dict]) -> int:
        if not documents:
            return 0
        actions = [{"_index": index, "_source": doc} for doc in documents]
        success, _ = helpers.bulk(client, actions, refresh=True)
        return success

    def export_all(self, events: list[dict], incidents: list[dict]) -> dict:
        try:
            client = self._client()
            if not client.ping():
                return {"status": "unreachable", "events_indexed": 0, "incidents_indexed": 0}
            events_indexed = self._bulk(client, self.event_index, events)
            incidents_indexed = self._bulk(client, self.incident_index, incidents)
            return {"status": "ok", "events_indexed": events_indexed, "incidents_indexed": incidents_indexed}
        except Exception as exc:
            return {"status": f"error: {exc}", "events_indexed": 0, "incidents_indexed": 0}
