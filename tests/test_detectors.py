from config import Config
from detectors.bruteforce_detector import BruteForceDetector
from detectors.ddos_detector import DDoSDetector
from detectors.engine import DetectionEngine
from detectors.sqli_detector import SQLiDetector
from detectors.traversal_detector import TraversalDetector
from detectors.xss_detector import XSSDetector


def test_sqli_detector_finds_union_select():
    events = [
        {
            "timestamp": "2026-01-01T10:00:00",
            "path": "/search",
            "query_string": "q=' UNION SELECT username,password FROM users--",
            "raw_event": "",
            "normalized_message": "",
            "source_type": "apache",
            "src_ip": "1.1.1.1",
        }
    ]
    detections = SQLiDetector().run(events)
    assert detections
    assert detections[0]["attack_type"] == "sql_injection"


def test_xss_detector_finds_script_payload():
    events = [
        {
            "timestamp": "2026-01-01T10:00:00",
            "path": "/comment",
            "query_string": "message=<script>alert(1)</script>",
            "raw_event": "",
            "normalized_message": "",
            "source_type": "apache",
            "src_ip": "2.2.2.2",
        }
    ]
    detections = XSSDetector().run(events)
    assert detections
    assert detections[0]["attack_type"] == "xss"


def test_traversal_detector_finds_passwd_access():
    events = [
        {
            "timestamp": "2026-01-01T10:00:00",
            "path": "/download",
            "query_string": "file=../../../../etc/passwd",
            "raw_event": "",
            "normalized_message": "",
            "source_type": "nginx",
            "src_ip": "3.3.3.3",
        }
    ]
    detections = TraversalDetector().run(events)
    assert detections
    assert detections[0]["attack_type"] == "directory_traversal"


def test_bruteforce_detector_counts_failed_logins():
    events = []
    for minute in range(5):
        events.append(
            {
                "timestamp": f"2026-01-01T10:0{minute}:00",
                "path": "/login",
                "status_code": 401,
                "source_type": "apache",
                "src_ip": "4.4.4.4",
            }
        )
    detections = BruteForceDetector(threshold=5, window_minutes=10).run(events)
    assert detections
    assert detections[0]["attack_type"] == "brute_force"


def test_ddos_detector_counts_request_rate():
    events = []
    for second in range(30):
        events.append(
            {
                "timestamp": f"2026-01-01T10:00:{second:02d}",
                "path": "/api/search",
                "status_code": 200,
                "source_type": "nginx",
                "src_ip": "5.5.5.5",
            }
        )
    detections = DDoSDetector(threshold_per_minute=30, same_path_threshold=15).run(events)
    assert detections
    assert detections[0]["attack_type"] == "ddos_abuse"


def test_detection_engine_runs_multiple_detectors():
    events = [
        {
            "timestamp": "2026-01-01T10:00:00",
            "path": "/search",
            "query_string": "q=' UNION SELECT user FROM admins--",
            "raw_event": "",
            "normalized_message": "",
            "source_type": "apache",
            "src_ip": "7.7.7.7",
        },
        {
            "timestamp": "2026-01-01T10:00:10",
            "path": "/comment",
            "query_string": "message=<script>alert(1)</script>",
            "raw_event": "",
            "normalized_message": "",
            "source_type": "apache",
            "src_ip": "7.7.7.7",
        },
    ]
    detections = DetectionEngine(Config).run(events)
    assert len(detections) >= 2
