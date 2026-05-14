# ELK Setup

The project supports direct ingestion into Elasticsearch using the official Python client.

## Start services

```bash
docker compose up -d
```

## Verify Elasticsearch

```bash
curl http://localhost:9200
```

## Export data

```bash
python scripts/run_pipeline.py --use-samples --export-elastic
```
