# Web Server Log Forensics and Attack Detection

A professional Python-based forensic analysis platform for Apache, Nginx, ModSecurity, and OSSEC logs. The project combines a Flask web interface, automated attack detection, incident correlation, Elasticsearch ingestion, GoAccess reporting, and multi-format forensic reporting.

## Core Capabilities

- Parse Apache and Nginx access and error logs
- Parse ModSecurity audit events
- Parse OSSEC alerts
- Detect SQL injection, XSS, brute-force logins, DDoS abuse, directory traversal, and scanners
- Correlate multi-source detections into incidents with risk scoring
- Export events and incidents to Elasticsearch for ELK visualization
- Generate GoAccess analytics reports for web traffic analysis
- Browse results in a Flask dashboard
- Generate forensic reports in HTML, PDF, CSV, and JSON
- Run tests locally with pytest

## Project Workflow

1. Ingest raw logs from Apache, Nginx, ModSecurity, and OSSEC.
2. Normalize events into a common structure.
3. Run detection engines to identify suspicious activity.
4. Correlate related detections into incidents.
5. Export events and incidents to Elasticsearch.
6. Visualize the data in Kibana through the ELK stack.
7. Generate GoAccess reports for fast access-log analytics.
8. Produce HTML, PDF, CSV, and JSON forensic reports for review and sharing.

## Project Steps

### 1. GoAccess - Log Analysis

GoAccess analyzes Apache access logs and produces an HTML report in `outputs/goaccess/`.

### 2. ELK Stack - Log Ingestion and Visualization

Elasticsearch stores events and incidents, while Kibana provides dashboards and visual exploration.

### 3. OSSEC - Host-Based Intrusion Detection

OSSEC alerts are parsed, normalized, and included in the same analysis pipeline as the web logs.

### 4. ModSecurity - Web Application Firewall Logs

ModSecurity audit logs are ingested, normalized, and used to enrich detection and correlation results.

## Project Tree

```text
web-forensics-attack-detection/
├── app.py
├── config.py
├── requirements.txt
├── .env.example
├── docker-compose.yml
├── README.md
├── app/
├── core/
├── parsers/
├── detectors/
├── correlation/
├── integrations/
├── reporting/
├── templates/
├── static/
├── sample_logs/
├── scripts/
├── tests/
├── docs/
├── docker/
├── uploads/
├── outputs/
└── data/
```

## Installation

### Linux / macOS

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python scripts/run_pipeline.py --use-samples
python app.py
```

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python scripts\run_pipeline.py --use-samples
python app.py
```

Open:
- Flask UI: http://127.0.0.1:5000
- Kibana: http://127.0.0.1:5601
- Elasticsearch: http://127.0.0.1:9200

## Running ELK

```bash
docker compose up -d
```

## Running the Pipeline

Use bundled sample logs:

```bash
python scripts/run_pipeline.py --use-samples
```

Use your own files:

```bash
python scripts/run_pipeline.py   --apache-access sample_logs/apache_access.log   --apache-error sample_logs/apache_error.log   --nginx-access sample_logs/nginx_access.log   --modsecurity sample_logs/modsecurity_audit.jsonl   --ossec sample_logs/ossec_alerts.jsonl
```

Export current results to Elasticsearch:

```bash
python scripts/run_pipeline.py --use-samples --export-elastic
```

Generate reports only:

```bash
python scripts/run_pipeline.py --generate-reports
```

## Tests

```bash
pytest -q
```

## Sample Workflow

1. Upload logs in the web UI or run the pipeline script
2. Parse logs and normalize events
3. Run detection modules
4. Correlate detections into incidents
5. Export to Elasticsearch
6. Visualize in Kibana and GoAccess
7. Generate HTML, PDF, JSON, and CSV reports

## GoAccess

Install GoAccess on the host system and ensure `goaccess` is in your PATH. The application will generate HTML analytics in `outputs/goaccess/`.

## Security Notes

- Uploaded files are validated by extension and saved with `secure_filename`
- Path traversal is blocked in report download routes
- Flask-WTF CSRF protection is enabled for forms
- The app handles malformed lines gracefully and logs parser errors

## Kibana Setup

See `docs/kibana_setup.md`.

## Default Credentials

No web authentication is bundled in this local-first release. Protect the service behind your reverse proxy if exposed beyond localhost.
