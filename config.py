from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "development-secret-key")
    BASE_DIR = BASE_DIR
    UPLOAD_FOLDER = BASE_DIR / os.getenv("UPLOAD_FOLDER", "uploads")
    DATA_FOLDER = BASE_DIR / os.getenv("DATA_FOLDER", "data")
    REPORT_FOLDER = BASE_DIR / os.getenv("REPORT_FOLDER", "outputs/reports")
    GOACCESS_OUTPUT_DIR = BASE_DIR / os.getenv("GOACCESS_OUTPUT_DIR", "outputs/goaccess")
    SAMPLE_LOGS_FOLDER = BASE_DIR / "sample_logs"
    STATE_FOLDER = DATA_FOLDER / "state"

    ELASTICSEARCH_URL = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")
    ELASTICSEARCH_USERNAME = os.getenv("ELASTICSEARCH_USERNAME", "elastic")
    ELASTICSEARCH_PASSWORD = os.getenv("ELASTICSEARCH_PASSWORD", "changeme")
    ELASTICSEARCH_VERIFY_CERTS = _bool("ELASTICSEARCH_VERIFY_CERTS", False)
    ELASTICSEARCH_EVENT_INDEX = os.getenv("ELASTICSEARCH_EVENT_INDEX", "web-forensics-events")
    ELASTICSEARCH_INCIDENT_INDEX = os.getenv("ELASTICSEARCH_INCIDENT_INDEX", "web-forensics-incidents")

    GOACCESS_BINARY = os.getenv("GOACCESS_BINARY", "goaccess")

    BRUTE_FORCE_THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))
    BRUTE_FORCE_WINDOW_MINUTES = int(os.getenv("BRUTE_FORCE_WINDOW_MINUTES", "10"))
    DDOS_THRESHOLD_PER_MINUTE = int(os.getenv("DDOS_THRESHOLD_PER_MINUTE", "30"))
    DDOS_SAME_PATH_THRESHOLD = int(os.getenv("DDOS_SAME_PATH_THRESHOLD", "15"))

    MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", "10485760"))
    ALLOWED_EXTENSIONS = {"log", "txt", "json", "ndjson"}
    APP_TITLE = "Web Forensics and Attack Detection"

    @classmethod
    def ensure_directories(cls) -> None:
        for path in [
            cls.UPLOAD_FOLDER,
            cls.DATA_FOLDER,
            cls.STATE_FOLDER,
            cls.REPORT_FOLDER,
            cls.GOACCESS_OUTPUT_DIR,
            cls.DATA_FOLDER / "normalized",
            cls.DATA_FOLDER / "parsed",
            cls.DATA_FOLDER / "raw",
            cls.DATA_FOLDER / "raw/apache",
            cls.DATA_FOLDER / "raw/nginx",
            cls.DATA_FOLDER / "raw/modsecurity",
            cls.DATA_FOLDER / "raw/ossec",
        ]:
            path.mkdir(parents=True, exist_ok=True)
