## V4: HTTP malware triage

**Anonymous web edition (deployment candidate):** Upload a PCAP/PCAPNG, investigate network behavior or CTF flags, download results, and let temporary cases expire. No accounts or persistent evidence database. See [web deployment guide](PUBLIC_WEB.md). Physical monitoring remains local-only; do not publicly expose the local console.
**Browser edition (static deployment candidate):** Analyze PCAP/PCAPNG files privately in a Web Worker with no backend or registration. See [browser deployment guide](BROWSER_WEB.md). Native live monitoring remains in the local edition.


Adds a generic cross-flow HTTP/1.0 POST heuristic and optional exact-domain IOC matching, plus explicit limited-coverage warnings. See [MALWARE_DETECTION.md](MALWARE_DETECTION.md) for evidence and limitations. No remote endpoints are contacted.

## Complete standalone release

This distribution includes the animated GUI, the CTF header-channel fix, and the results-display correction: recovered flag candidates appear independently of question-answer status. Start with [APPLY_UPGRADE.md](APPLY_UPGRADE.md) for current Windows/Linux instructions; no earlier patches or Git clone are required. The documentation below includes historical development instructions and results. The included `sample_data/sample_capture.pcap` is the synthetic GUI demo, not the original repository capture.

# PacketOracle | Network Security Console

A local-first hybrid PCAP/PCAPNG forensics, passive network monitoring and CTF investigation toolkit. Originally developed as an MSc Digital Forensics and Information Security minor project. Evidence-backed heuristic findings require analyst review.

## Launch the unified GUI

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-gui.txt -r requirements-ctf.txt -r requirements.txt
python main.py --gui
```

Open **http://127.0.0.1:8765** in your browser. All three modes are connected to real analysis engines. Use drag-and-drop to upload a capture, explore the results, or select an authorized network interface for passive live capture. For a no-Scapy demonstration, install only GUI and CTF requirements and select the native DFIR parser or live replay.

See [GUI_GUIDE.md](GUI_GUIDE.md) for screenshots-independent setup, feature coverage, permissions, testing and limitations. The console is a single-user localhost research tool; do not expose it to other hosts or run the web server as root. The original CLI remains available.


## Architecture

```mermaid
flowchart TD
    A[PCAP or PCAPNG] --> B[SHA-256 and resource checks]
    B --> C[Streaming packet parser]
    C --> D[IPv4 and IPv6 directional flows]
    D --> E[Reverse-flow context and timing features]
    E --> F[Per-flow detection]
    F --> G[Time-window correlation]
    C --> S[Optional transport session reconstruction]
    G --> T[Offline IOC matching]
    T --> H[Evidence recheck and optional GeoIP]
    S --> I[Versioned JSON forensic report]
    H --> I
    I --> J[Offline SOC dashboard]
    I --> K[SIEM JSONL export]
```

## Quick start

Python 3.10+; use a virtual environment. Install the existing repository's requirements:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py sample_data/sample_capture.pcap --no-geoip -o reports/triage.json
python -m unittest discover -s tests -v
```

Windows PowerShell activation: `.venv\Scripts\Activate.ps1`.

Optional GeoIP enrichment uses the existing `core/geo_ip.py`. Obtain GeoLite2-City from MaxMind under its license and place `GeoLite2-City.mmdb` in the project root or set `GEOIP_DB_PATH` to its location. Use `--no-geoip` to avoid database lookups. Locations are approximate and are not evidence of a person's location.

```bash
python main.py capture.pcapng --config detection_config.example.json --max-packets 1000000 --max-flows 100000 --max-file-mib 1024 -o reports/case-001.json
```

Existing output is protected by default. To deliberately replace a report, add `--overwrite`. The evidence file must never be used as the output path. Resource-limit failures produce a nonzero exit status without publishing a new report. Use trusted local directories and avoid processing untrusted captures as root.

## Detection catalog

| Rule | Evidence used | Candidate ATT&CK mapping |
|---|---|---|
| C2_BEACON | Repeated small, evenly spaced packets | T1071 (application protocol unverified) |
| DNS_TUNNELING | Repeated long DNS query names; payload/name not saved | T1071.004 |
| POSSIBLE_EXFIL | Large local-to-public asymmetric transfer | T1041 (channel unverified) |
| FLOOD | High single-flow packet rate | None assigned |
| DDOS | Multiple sources, same target/port and high window-normalized rate | T1498 |
| ICMP_FLOOD | High ICMP/ICMPv6 rate | None assigned |
| PORT_SCAN | Short TCP starts across many destinations or ports | T1046 |
| BRUTE_FORCE | Repeated short TCP starts on likely authentication ports | T1110 (failed authentication unverified) |

All mappings are hypotheses for analyst investigation. Scores are heuristic triage weights, not statistical probabilities. Multiple rules can be recorded for one flow. The first matching rule remains the legacy `behavior`; `findings` contains all rule matches. The previous `C2_SESSION` category is intentionally removed because traffic volume alone does not establish a C2 channel. The previous `DDOS` single-source classification is replaced with `FLOOD` unless a distributed pattern is observed. These changes can alter classifications in the original sample captures and dashboards.

## Report and evidence

Schema 2.1 preserves `summary` and `timeline`, and adds capture SHA-256, file size, observed packet counts, detection configuration, UTC timestamps, source/destination ports, per-flow statistics, stable evidence-linked finding IDs and rule-specific severity/reasons/metrics. Report publication uses a temporary file and atomic replacement or no-clobber publication. SHA-256 is computed before and after parsing; it is not a complete chain-of-custody mechanism or proof against concurrent adversarial changes. Preserve original evidence read-only and record acquisition, access and custody separately.

## Validation and limitations

- Tests cover synthetic flow features, benign short traffic, detection rules, output integrity and limits. A Scapy integration test constructs an actual packet capture in CI.
- No labeled-corpus precision, recall, false-positive rate or throughput claims have been established. Validate against representative benign and malicious PCAPs before operational use.
- Detection keys are still capture-wide five-tuples; optional session reconstruction is a separate evidence sidecar and does not change detection decisions. Reverse-flow context can conflate reused tuples. Cross-flow windows group by flow start using two offsets; boundaries and long-running flows can cause missed detections. DDoS rates are approximate window-normalized values, not exact per-packet window counts.
- Capture truncation and packet loss cannot be inferred reliably. Fragments are not reassembled; encrypted DNS, encrypted application data, tunneled inner IP and TCP DNS stream reassembly are not covered. IPv6 support is basic and requires integration testing.
- Full timestamp and packet-size lists remain in memory under configured caps. Resource caps are not a sandbox. Malformed input can still stress parsing; use an isolated, unprivileged environment for untrusted files.
- No machine learning, live threat-intelligence calls or automatic blocking is claimed. Passive live capture is implemented separately and has been replay-tested, but physical interface capture and live SIEM delivery are not verified. GeoIP is contextual and optional.
- Synthetic example PCAP and legacy report in `sample_data` are retained from the original repo; the legacy JSON is not a schema 2.0 golden fixture.

## Analyst workflow: sessions, local intelligence, dashboard and SIEM

```bash
python main.py sample_data/sample_capture.pcap --no-geoip --sessions --intel intel.example.json -o reports/case.json
python -m tools.dashboard reports/case.json reports/case.html
python -m tools.export_siem reports/case.json reports/ecs.ndjson --format ecs
```

Open the HTML file in a modern browser. Search findings by IP or rule, filter by severity and inspect evidence-linked details. The report is embedded locally; no external scripts, network calls or server uploads. The HTML contains evidence-derived metadata, so share it only with authorized analysts. The included `validation/demo-dashboard.html` and `demo-report.json` were generated from synthetic **parsed packet records**, not a PCAP or real incident.

### Transport sessions

Enable `--sessions` to group bidirectional TCP/UDP endpoints, split reused TCP tuples on new initial SYNs and separate idle sessions (`--session-idle 120`). For TCP, observed payload segments are reordered using sequence numbers, overlapping bytes deduplicated, and a SHA-256 digest is produced for contiguous observed bytes only. Earlier sequence offsets take precedence in overlaps; conflicting data is not resolved using target OS policies. Packet counts, gaps, overlaps, omitted bytes and closure indicators are reported. UDP has datagrams, not a continuous stream; the tool records bidirectional datagram and payload-byte totals. No raw payloads are written to disk. `--max-sessions 10000` and `--session-buffer-mib 16` cap retained sessions and payload bytes; the main packet cap bounds segment metadata. Session timing assumes capture order, and sequence arithmetic assumes spans below 2 GiB. Missing start/end bytes, IP fragments, encrypted data, packet loss and application messages are not reconstructed. The digest is not proof of a complete connection. This feature is optional and not a substitute for Wireshark/Zeek protocol analysis.

### Offline threat intelligence

Supply `--intel path/to/iocs.json` with a list of `indicator` (IP or CIDR by default; exact HTTP Host domain with `"type":"domain"`), `source`, and `label`. Both IPv4 and IPv6 endpoints are matched locally. The example uses documentation-only ranges and is not a malicious-IP list. IP matches are shown separately even on otherwise normal flows; exact HTTP domain matches also generate an IOC_DOMAIN_MATCH finding. Neither proves compromise. Feed provenance/freshness and licensing are operator responsibilities. Limit: 10,000 entries / 2 MiB; at most 20 matches per endpoint. No online enrichment or credentials are used.

### SIEM adapters

See [integrations/README.md](integrations/README.md) for Elastic ECS-inspired and bulk NDJSON, Wazuh agent/manager examples, and Sentinel custom-table/DCR guidance plus KQL. These are offline file-format exports, not live deployed connectors. IOC-only matches stay in the original report. Validate your schema, auth, retention and alert routing in a staging tenant.

## Container deployment

```bash
docker build -t pcap-triage:local .
mkdir -p reports
# Grant container UID 10001 write permission ONLY to this output directory,
# for example using setfacl where available; do not change evidence permissions.
setfacl -m u:10001:rwx reports
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 1g --cpus 2 --pids-limit 128 \
  --mount type=bind,src="$(pwd)/sample_data",dst=/evidence,readonly \
  --mount type=bind,src="$(pwd)/reports",dst=/out \
  pcap-triage:local /evidence/sample_capture.pcap --sessions --no-geoip -o /out/case.json
```

The image runs as a non-root user. Host evidence must be readable by that UID; output directory must be writable. Build requires dependency download; runtime example is network-disabled. Docker is defense-in-depth, not a guarantee against parser vulnerabilities. The container has not been built or run in the authoring environment.

## Detection validation and performance

Generate labeled synthetic PCAPs (requires Scapy), then run the capture-level validation harness:

```bash
python -m tools.generate_fixtures validation/generated
python -m tools.benchmark --manifest validation/generated/manifest.json -o validation/fixture-results.json
python -m tools.benchmark --synthetic 100000 -o validation/local-performance.json
```

For real datasets, prepare a JSON list of objects such as `{"pcap":"captures/benign.pcap","labels":[]}` and `{"pcap":"captures/scanning.pcap","labels":["PORT_SCAN"]}`. Paths are relative to the manifest. Labels must be exhaustive for the supported rules and independently verified; do not treat all unsupported attacks as benign. Evaluate on held-out captures, avoid tuning on test labels, and report per-rule precision, recall, F1 and false-positive rate with counts. Metrics are capture-level multilabel, not flow-level or packet-level; undefined denominators are null. The harness does not download datasets or fabricate ground truth. CI runs generated fixtures and checks exact capture-label agreement.

For the CTU-13 development benchmark, download the botnet PCAP and matching labeled Binetflow for each scenario. The Binetflow files are in each scenario's `detailed-bidirectional-flow-labels` directory. Use scenarios 2, 4, 5, 6, and 7, with the scenario 4 ICMP PCAP. The paths below are example local names for those files. The normal control is the separately published scenario 9 normal PCAP.

```bash
python -m tools.ctu_benchmark \
  --case data/02.pcap data/02.binetflow \
  --case data/04.pcap data/04.binetflow \
  --case data/05.pcap data/05.binetflow \
  --case data/06.pcap data/06.binetflow \
  --case data/07.pcap data/07.binetflow \
  --normal data/09-normal.pcap \
  --expected-observable 712 --target 710 -o validation/ctu-c2-results.json
```

The command runs the native offline engine with the operator IOC feed disabled. The JSON includes the input hashes, counted rules, per-scenario misses and normal-control alerts. The command still writes the report when the score falls short, then exits with status 1. Flow matching uses bidirectional endpoints and a two-second tolerance for overlapping timestamps. The result measures coverage on the listed development captures. Contextual findings from endpoint and HTTP referrer links are reported separately from the C2 score gate. Referrer links use a hash of the exact HTTP URL and require an earlier C2-marked request from the same client.

To reproduce CTU endpoint-label agreement, add one `--reference-filter` per case, in case order. Use the published `ralabel-flowfilter.conf.generic` from captures 43, 45, 46, 47 and 48. Use `--reference-target 710` for the reference gate and `--target 710` for the detector gate. The reference comparison uses published C2 IP pairs, transport protocols and destination ports. It omits the original connection-state predicates and shares a source with the answer key.

`validation/synthetic-10000.json` and `synthetic-100000.json` contain measured results for synthetic parsed packets on the authoring runtime. These exclude PCAP parsing, disk I/O, optional enrichment, and sessions, and include Python tracemalloc overhead. Peak memory is traced Python allocations, not process RSS. `TEST_RESULTS.txt` records local unit tests. Scapy, GeoIP and Docker were unavailable locally; full packet integration, container and real-world corpus validation remain outstanding. CI is configured but not yet executed on GitHub.

## Remaining production gates

Complete dependency locking and vulnerability review, verify real PCAP and SIEM integrations, test large representative captures under realistic resource limits, tune/validate using independently labeled data, validate custody procedures and operational monitoring. This is an industry-oriented offline triage prototype, not certified forensic software or a production IDS.

## PacketOracle: CTF Packet Forensics Mode

An offline, evidence-backed CTF mode is included alongside the DFIR analyzer:

```bash
python main.py --ctf challenge.pcap --question "Find the flag"
python -m ctf challenge.pcapng --flag-prefix HQ -o reports/ctf.json
```

It includes bounded flag decoding, basic TCP/ICMP/DNS reconstruction, HTTP body recovery, and deterministic question answering. See [CTF_MODE.md](CTF_MODE.md) for coverage, safety limits, examples, and the 45 generated + 5 independent training-capture benchmark. Not a universal solver or live monitor.

## Advanced modes (experimental)

See [ADVANCED_MODES.md](ADVANCED_MODES.md) for passive live NIDS and replay, Wi-Fi metadata analysis, optional TShark TLS analysis with supplied keys, optional PNG steganography, and two-stage holdout evaluation. New prospective synthetic split: 18/18; this is not independent blind accuracy. The 50-entry external sourcing inventory is untested. See TEST_RESULTS.txt for this release's actual local checks.

## Signal Room frontend theme

See [CYBER_THEME.md](CYBER_THEME.md) for the cyber-themed redesign, launch details and validation notes.

## Signal Room motion update

See [MOTION_UPDATE.md](MOTION_UPDATE.md) for animation controls, UTF-8 fixes, telemetry and test details.

### Windows live-interface selection fix

The console lists Scapy capture adapters (friendly name, description and IP) rather than Windows socket aliases. Select the adapter matching your IP, and use Refresh adapters to re-read the current list. If no capture adapters are available, check Npcap and permissions or use PCAP replay. The worker resolves the selected Scapy capture identifier before sniffing. Windows interface selection was regression-tested with simulated adapters; physical capture requires local validation.

## Expanded behavioral rules

See [BEHAVIOR_RULES.md](BEHAVIOR_RULES.md) for the 12 additional rules, default thresholds, validation and caveats. Existing CLI and GUI usage is unchanged.
