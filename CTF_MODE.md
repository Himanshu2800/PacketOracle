## Flag recovery and question answering

The GUI always displays recovered flag candidates, their evidence and a copy control independently of the question answer. Leave the question blank to search for flags, or enter a supported question. Unsupported questions are explicitly marked; they do not invalidate recovered flags. IPv4 fragments with inspected noninitial headers are counted separately from unparsed frames; transport payloads are not reassembled.

# PacketOracle — CTF Packet Forensics Mode

## Status

Offline CTF analyzer integrated into the existing DFIR CLI. The CTF module uses the Python standard library and does not require Scapy, TShark, an LLM, cloud APIs or internet access. It does not add live capture. Intended for authorized challenge captures and lab evidence.

## Quickstart

```bash
python -m ctf challenge.pcap
python main.py --ctf challenge.pcap --question "Find the hidden flag" -o reports/ctf.json
python -m ctf challenge.pcapng --flag-prefix HQ --artifacts reports/recovered
python -m ctf challenge.pcap --question "What file was downloaded?"
```

`--flag-prefix HQ` means literal `HQ{...}`, not a regular expression. The default matches common brace-delimited flag formats, including academy and numbered HQ prefixes such as HQ11. If a challenge uses an unrecognized prefix, enter it explicitly. A candidate is not guaranteed to be the challenge's accepted answer. Multiple candidates are reported as ambiguous. `not_found` does not prove absence; `unsupported` means there is no matching question template. Any reported incompleteness warning should be investigated before relying on a result.

The JSON contains input SHA-256, total record count, parsed protocol counts, IP endpoints, HTTP requests, DNS names, artifact hashes and flags with 1-based frame numbers, source and transformation chain. Evidence frames may refer to a whole reassembled chunk, not the exact byte offset. Recovered HTTP bodies are named by SHA-256 and written only if `--artifacts` is specified. They are never executed or extracted into filenames supplied by archives. Use a dedicated private output directory, and treat recovered files as untrusted.

## Implemented coverage

- Classic PCAP (both byte orders; microsecond/nanosecond timestamps); basic PCAPNG enhanced packet blocks with interface timestamp resolution. Ethernet/VLAN, raw IP and Linux cooked captures; IPv4 and simple IPv6, TCP, UDP and ICMP echo.
- Directional TCP sequence reconstruction, out-of-order data and overlapping retransmissions; gaps kept separate. ICMP echo chunk reconstruction grouped by source/destination/identifier; DNS query label inspection and basic first-label concatenation.
- HTTP/1.x request paths, Content-Length bodies and response artifact recovery; explicit key-plus-ciphertext XOR and split Base64 POST heuristics.
- Flag scanning across packet payloads, reconstructed streams, HTTP bodies and DNS/ICMP candidate data. Bounded nested Base64, Base32, hex, binary, URL percent decoding, UTF-16, ROT13, reversed ASCII, gzip/zlib and ZIP member inspection.
- Deterministic question templates: flags, DNS names, HTTP paths and requested filenames, packet counts, distinct parsed IP endpoint counts, dominant transport protocol, and candidate scan source. No model guesses or automated actions against hosts.
- Resource limits (128 MiB file, 200k frames, 32 MiB retained payloads, 64 MiB blob pool, 2 MiB per candidate, bounded transform depth and global decode budget). Reports include warnings when selected limits are hit. Limits are not a substitute for running untrusted inputs in an isolated process with OS CPU/memory limits.

## Benchmark

The 50 cases comprise **45 original generated regression captures** and **5 independently authored training captures**, not 50 independent competition challenges. The generated cases include 39 positive flag cases, three question-answer cases and three negative/unsupported cases. External training files are from Josh Brunty's [Networking & Packet Analysis lab](https://github.com/joshbrunty/CTF-training/tree/main/05-Networking-and-Packet-Analysis). Their Git blob hashes were verified and expected flags manually reconstructed using the author's disclosed methods; no submissions to a scoring platform were made. They are development/validation examples, not a blind holdout. External capture binaries are not redistributed here.

```bash
# Generated cases are included. Regenerate in a fresh directory if desired.
python -m ctf.benchmark validation/ctf/synthetic/manifest.json -o /tmp/ctf-synthetic.json
python -m ctf.generate_fixtures /tmp/ctf-new-fixtures
python -m ctf.benchmark /tmp/ctf-new-fixtures/manifest.json -o /tmp/ctf-new.json
# Network-enabled host only: download exact external files and verify hashes.
python -m ctf.fetch_external validation/ctf/external-manifest.json
python -m ctf.benchmark validation/ctf/external-manifest.json -o /tmp/ctf-external.json
python -m unittest discover -s tests -v
```

The benchmark compares the **exact set** of returned values, status and presence of evidence for positive answers. Expected values are only passed to the evaluator, never the analyzer. The same generated challenge categories were used during development; the 100% fixture pass rate is not a field accuracy estimate. For a blind evaluation, author a new manifest with held-out captures and independently established answers. Each case needs `id`, `category`, relative `capture`, `question`, list `expected`, optional `prefix`, optional `sha256`, and `status` (`candidate` default, `ambiguous`, `not_found`, `unsupported`).

## Known limitations / next engineering gates

- Not a universal CTF solver. No USB HID, SMB file recovery, RTP audio, Wi-Fi/Radiotap, TLS decryption, IPv4 fragment or IPv6 extension reassembly, HTTP/2, chunked HTTP bodies, MIME extraction, full PCAPNG metadata/comments, full TCP session splitting by connection reuse, general steganography, arbitrary cipher cracking, or local/cloud AI. Generic payload scanning may find plaintext flags in some unsupported application protocols but does not constitute protocol support.
- TCP stream evidence can be incomplete or mixed for reused tuples, conflicting retransmissions or missing SYNs. DNS first-label grouping and ICMP sequence ordering are heuristics; results must be inspected. Input parsing does not validate checksums. Captures in the included generated corpus are deliberately constructed offline with zero checksums (not traffic replay samples).
- Larger, noisy and encrypted captures require mature dissectors (e.g. TShark), per-protocol extractors, independent holdout datasets and fuzzing. No TShark or Scapy available in this execution environment. Existing DFIR Scapy integration test was skipped; CTF parser tests ran without Scapy. Live monitoring, Docker and SIEM runtime validation remain outside this addition.
- No external PCAP download was possible via the runtime network; the five files were retrieved as base64 via the GitHub connector and verified against Git blob IDs. The download helper is provided for reproducibility but was not itself exercised against the remote host here.

### Experimental extensions

See [ADVANCED_MODES.md](ADVANCED_MODES.md) for `--tls-keylog`, `--stego`, wireless SSID/BSSID/channel questions and the separate prediction/grading pipeline. Real TLS decryption is unverified in this environment.

### IPv4 header-channel triage

The engine tests a bounded candidate hypothesis for noninitial IPv4 fragments: group by source, destination, protocol and high identification byte, order contiguous low identification bytes, and interpret the raw 13-bit fragment-offset units as printable ASCII. Only matching flag patterns are reported; missing or conflicting positions split the sequence. Duplicate observations are deduplicated. This is metadata analysis, not general IPv4 fragment reassembly; unparsed-fragment warnings are retained. Normal fragments may coincidentally produce candidates, which require verification.
