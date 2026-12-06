# Offline SIEM exports

Run from the repository root. The export emits one record per behavioral finding (not IOC-only matches); no external network calls, credentials or automated response. Do not ingest sensitive captures or reports into third-party services without authorization.

```bash
python -m tools.export_siem reports/case.json reports/ecs.ndjson --format ecs
python -m tools.export_siem reports/case.json reports/elastic.ndjson --format elastic-bulk
python -m tools.export_siem reports/case.json reports/wazuh.ndjson --format wazuh
python -m tools.export_siem reports/case.json reports/sentinel.ndjson --format sentinel
```

**Elastic:** ECS-inspired JSON with custom `pcap` fields. Bulk NDJSON has action/document pairs and deterministic IDs. Create an index with appropriate mappings and ingest using your approved authenticated Bulk API client; check item-level errors. This is not an official ECS conformance certification.

**Wazuh:** Place NDJSON in an agent-accessible location and merge `wazuh-localfile.xml` in its configuration; install `wazuh-rules.xml` on the manager after checking local rule-ID conflicts. Use `wazuh-logtest` against a sample line and validate before restarting services. Avoid repeatedly re-importing identical lines.

**Sentinel:** Define a custom Log Analytics table `PcapTriage_CL` with appropriate columns and a DCR stream mapping, including `timestamp` to `TimeGenerated` (datetime), `source_ip`/`destination_ip`/`rule`/`severity` as strings, `metrics`/`intel_matches` as dynamic, and other fields as applicable. Convert lines to an array for the Logs Ingestion API; use an approved identity/client. `sentinel.kql` is a query template assuming these names, not a deployed connector.

No live Elastic, Wazuh or Sentinel endpoint was available for validation. These are file-format adapters and deployment examples, not verified end-to-end integrations.
