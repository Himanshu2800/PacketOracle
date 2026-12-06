# PacketOracle — selected advanced modes

## Install and operate

Overlay this archive onto the original repository on a new branch. Existing offline mode remains the default. Python 3.10+; install `requirements.txt` for offline DFIR and live capture, `requirements-ctf.txt` for optional PNG pixel analysis. For TLS, install TShark through your OS package manager. Work with captures and networks you own or have permission to inspect. Use a nonprivileged analysis sandbox for untrusted captures and avoid committing session secrets, capture payloads or reports.

### TLS with supplied session secrets

```
python -m ctf capture.pcapng --tls-keylog /private/lab.keylog -o reports/tls.json
```

This is an optional offline TShark adapter for HTTP body and generic decoded data fields. It does not recover keys, crack encryption, or support every application protocol. It returns frame-linked candidates; missing TShark, failure or empty decrypted fields produce an incomplete warning. TShark is unavailable here, so real TLS decryption was NOT tested. The frame/hex-field parser was tested. Keep keys local, and sandbox TShark separately for hostile captures. The command does not transmit the capture; decrypted content may appear in local reports. Supplying a key is explicit consent to local analysis.

### Wireless packet forensics

```
python -m ctf wifi.pcap --question 'Which SSID?'
python -m ctf wifi.pcapng --question 'Which BSSID?'
python -m ctf wifi.pcap --question 'Wi-Fi channel?'
```

Native 802.11 and Radiotap beacon/probe-response parsing; SSID, BSSID, advertised channel and privacy/RSN/WPA metadata. Supported cleartext data frames can be passed to the IP/CTF parser. Encrypted/protected frames are counted, not decrypted. No deauthentication, active probing or password cracking. Not a full 802.11 dissector (e.g. FCS handling, fragmentation, aggregation, extensions and uncommon headers may limit results).

### Image steganography

```
python -m ctf challenge.pcap --stego --artifacts reports/recovered -o reports/stego.json
```

Bounded PNG text, trailing data, RGB and individual-channel LSB in both bit orders; optional Pillow metadata inspection, including JPEG metadata. Only recognized complete image payloads or HTTP bodies are inspected. Not arbitrary steganography, audio spectrograms, password-protected stego, or a guarantee against adversarial images. The optional Pillow dependency was installed in the validation environment already.

### Passive live mode and offline replay

```
python main.py --live --replay validation/ctf/synthetic/01-plain.pcap --window 30
# Use an authorized interface, appropriate capture permissions, and a dedicated test network:
python main.py --live --interface eth0 --window 30 --duration 300 -o reports/live.ndjson
```

Non-promiscuous Scapy sniffing, bounded metadata-only windows, existing threat rules, NDJSON alerts, application drop counters, Ctrl+C handling. No retained raw packet payloads, packet injection, persistent service, or live dashboard. Fixed disjoint windows reset detector state and can miss cross-window attacks; sniff pauses during analysis and kernel capture losses are not measured. Replay was tested, but physical interface capture could not be verified without Scapy and suitable interface privileges. The program does not claim line-rate throughput.

## Evaluation

- Existing development corpus: 45 generated cases; rerun the supplied `ctf.benchmark` manifest.
- Five independently authored public training PCAPs: prior version 5/5 results included from previous package; external binaries are not bundled. Fetch using `ctf.fetch_external` on an internet-enabled machine. Not a new blind test.
- 18 new prospective synthetic holdout cases: code fingerprint recorded before generation, predictions written separately from labels, exact candidate/status and required frame checks. Same developer generated the corpus; not an independent blind evaluation. Included captures, prediction file, label file and results. `provenance.json` records the seed and code digest. The fixture generation script is included for inspection; don't use this known corpus as a new blind test.
- External candidate inventory: 50 catalog entries (24 competition challenges and 26 ICS guided CTF archive entries). Candidate entries may share datasets, require other artifacts, or be out of scope. This is a sourcing list, **not a verified 50-capture dataset or executed evaluation**. DNS/downloads were unavailable in this environment. No claims about results on those 50 are made.

### Independent blind evaluation workflow

An independent curator should acquire permitted captures, record their SHA-256, supply a question and optional prefix/stego/keylog setting, and keep labels in a separate location. Use distinct captures (deduplicate hashes and related challenge families), and include unsupported cases. The analyst must not read the ground truth or tune the frozen code on the holdout. Do not count multiple questions on one capture as independent challenges. Example manifest and labels are the ones in `validation/ctf/holdout`.

```
python -m ctf.holdout predict validation/ctf/holdout/unlabeled.json -o /tmp/predictions.json
# Only AFTER predictions are committed, the curator releases labels:
python -m ctf.holdout grade /tmp/predictions.json validation/ctf/holdout/labels.json -o /tmp/grade.json
```

Prediction stage rejects label fields and checks capture hashes; grading requires exact sets of answers, status and required frame references. The hash records are audit aids, not cryptographic proof that a curator kept answers secret. Report actual unsupported, failed and inaccessible cases separately. Validate any answer evidence independently.

## External corpus sources

- https://ctf42.online/techniques/pcap/ — 24 indexed PCAP challenges.
- https://github.com/SackOfHacks/ICS-PCAP-Challenges — guided industrial-network challenges; consult dataset licenses and ground truth before acquisition.
- https://github.com/joshbrunty/CTF-training/tree/main/05-Networking-and-Packet-Analysis — five previously benchmarked training captures.

## Remaining limitations

TShark/Scapy/GeoIP unavailable in this runtime. Live capture, end-to-end TLS decryption, live SIEM and Docker builds remain unverified. Independent 40–50-challenge execution and independent blind assessment require licensed capture acquisition and ground truth. Existing standalone CTF mode does not solve all protocols, arbitrary encryption or custom challenge logic.
