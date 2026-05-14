from pathlib import Path

from parsers.apache_parser import ApacheParser
from parsers.modsecurity_parser import ModSecurityParser
from parsers.nginx_parser import NginxParser
from parsers.ossec_parser import OSSECParser


BASE = Path(__file__).resolve().parents[1] / "sample_logs"


def test_apache_parser_reads_access_log():
    events = ApacheParser().parse_file(BASE / "apache_access.log")
    assert events
    assert events[0]["source_type"] == "apache"
    assert events[0]["src_ip"]


def test_nginx_parser_reads_access_log():
    events = NginxParser().parse_file(BASE / "nginx_access.log")
    assert events
    assert events[0]["source_type"] == "nginx"


def test_modsecurity_parser_reads_jsonl():
    events = ModSecurityParser().parse_file(BASE / "modsecurity_audit.jsonl")
    assert events
    assert events[0]["source_type"] == "modsecurity"
    assert events[0]["modsec_rule_id"]


def test_ossec_parser_reads_jsonl():
    events = OSSECParser().parse_file(BASE / "ossec_alerts.jsonl")
    assert events
    assert events[0]["source_type"] == "ossec"
    assert events[0]["ossec_rule_id"]
