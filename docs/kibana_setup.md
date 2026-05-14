# Kibana Setup

1. Start Elasticsearch and Kibana with `docker compose up -d`
2. Export events and incidents with `python scripts/run_pipeline.py --use-samples --export-elastic`
3. Open Kibana and create data views:
   - `web-forensics-events*`
   - `web-forensics-incidents*`
4. Suggested visuals:
   - Bar chart by `attack_type.keyword`
   - Pie chart by `severity.keyword`
   - Data table by `src_ip.keyword`
   - Timeline by `@timestamp` or `timestamp`
