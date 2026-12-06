# Expanded behavioral detection

This cumulative upgrade retains V4's nine behavioral categories and one domain-IOC category, and adds twelve configurable behavioral categories (21 behavioral rules plus one IOC rule in the registry). The registry is not a claim of malware-family coverage. Findings are hypotheses and multiple rules may match one directional flow.

| Rule | Default trigger / scope |
|---|---|
| TCP_SYN_FLOOD | >=100 SYN observations in one flow, >=50/s, >=90% of packets, no observed reverse SYN-ACK or payload |
| TCP_RESET_BURST | >=30 RST observations, >=10/s, >=80% of packets in one flow |
| HORIZONTAL_SCAN | >=20 distinct destination hosts on the same TCP port from one source, short starts without observed reverse SYN-ACK or payload |
| INTERNAL_SERVICE_FANOUT | >=10 internal destination hosts from an internal source on selected remote service ports, with TCP SYN observations |
| DISTRIBUTED_AUTH_ATTEMPTS | >=8 source hosts on the same likely authentication service, short TCP starts without observed reverse SYN-ACK or payload; authentication result unknown |
| UDP_PROBE_FANOUT | >=25 distinct public destination IP/port pairs with <=3 packets per directional flow, no observed reply, excluding common DNS/DHCP/NTP/discovery/QUIC ports |
| CROSS_FLOW_BEACON | >=8 short, small flows from internal to public endpoint, regular start intervals (median >=2s, <=60s; interval CV <=0.2); likely authentication and common UDP service ports excluded |
| DNS_NXDOMAIN_BURST | >=30 NXDOMAIN response observations, >=80% of observed DNS responses from server to client |
| DNS_TXT_BURST | >=20 TXT query observations and >=80% TXT share |
| DNS_LONG_QUERY_FANOUT | >=10 distinct query flows containing DNS names at least 60 bytes long |
| HTTP_AUTH_REJECTION_BURST | >=15 distinct cleartext HTTP response flows with status 401, 403 or 407, grouped by client/server/service port |
| POSSIBLE_AGGREGATE_EXFIL | >=5 outbound directional flows (each >=100KB), aggregate >=20MB and >=90% directional byte ratio |

Cross-flow rules use overlapping capture-time buckets of 60 seconds by default (flow-start time); flows longer than the window are excluded by these new cross-flow rules. Live mode applies the same engine to each capture/replay window, so correlation cannot span separate live windows. A 60-second live window is preferable to 10 seconds for these defaults, though even 60 seconds does not guarantee sufficient coverage.

## Configuration

The GUI's Advanced detection thresholds JSON overrides are optional. All new count and rate threshold fields are in `detection_config.example.json`. The CLI accepts `--config detection_config.example.json`. Rule ratio/size gates documented above remain fixed. No threshold should be relaxed blindly without validation on representative normal traffic.

## Evidence and limitations

Metadata collection is shared across the native parser, Scapy and live replay. TCP flags are observations, not deduplicated connection events; response absence can be caused by capture asymmetry. DNS response metadata and TXT type are parsed from bounded complete question records; HTTP status parsing requires complete cleartext headers in one payload. No new TLS decryption, signature engine, or malware-family classification is included. Some fields may be missing from truncated or encrypted traffic. Multi-source auth and rejection rules do not prove password attacks. Legitimate backups, inventory tools, periodic clients and DNS services may match. Rule scores are not calibrated probabilities.

The GUI charts all matching rules, not merely the primary label; totals may exceed unique suspicious flows. The CTF renderer also no longer references an undefined DFIR summary variable.

## Validation

`python -m unittest discover -s tests -v`: 80 tests discovered; 79 passed, one dependency-gated Scapy test skipped. 15 new test methods cover all twelve new categories, negative controls, threshold/time scope, parsing and native/replay PCAP integration. The normal examples are constructed regression controls, not an independent benign dataset. Existing synthetic CTF benchmark: 45/45. Both previously supplied private CTF files still returned one candidate each; they are not bundled. DarkGate: 3,839 suspicious flows, including 3,619 overlapping CROSS_FLOW_BEACON findings, native parser, no IOC feed. This is a regression capture used during development, not a blind accuracy measurement. Physical live capture, Scapy-path execution and full GUI browser interaction were not re-tested here.
