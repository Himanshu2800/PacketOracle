# PacketOracle Security Console

## Start on Kali / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-gui.txt -r requirements-ctf.txt -r requirements.txt
python main.py --gui
```

Visit `http://127.0.0.1:8765`. Alternate port: `python -m console --port 8080`. On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`; physical capture may require platform-specific capture drivers and permissions. Do not expose this single-user service to a remote network or launch it as root. An isolated unprivileged VM is recommended for untrusted captures. The existing Dockerfile remains CLI-only; GUI container deployment is not tested.

Minimal install for offline CTF, native DFIR and live replay: `python -m pip install -r requirements-gui.txt -r requirements-ctf.txt`. For TLS session-key-log analysis on Linux, install TShark separately and provide only authorized session secrets. Scapy is needed for physical live capture and the full Scapy DFIR parser. GeoIP requires geoip2 and a separately licensed local database.

## Workspaces

| Workspace | Inputs | Results |
|---|---|---|
| Forensic analysis | Drag/drop or browse PCAP/PCAPNG, parser choice, session evidence, optional local IOC feed, optional GeoIP, JSON threshold overrides | Packet/flow counts, suspicious findings and severity, session/IOC tables, suspicious endpoint pairs, first 250 packet previews, JSON and SIEM exports |
| CTF solver | Drag/drop capture, supported natural-language question, optional flag prefix, artifact extraction, steganography, optional TLS key log | Candidate/ambiguous/not-found/unsupported answer, source frames, transformations, HTTP, DNS, wireless metadata, recovered files and SHA-256, JSON and packet preview |
| Live monitoring | Drag/drop replay capture **or** authorized interface, duration and fixed detection window, JSON threshold overrides | Automatically refreshed window and alert metrics, alerts, window history, application-drop counters, stop control, NDJSON export after the worker ends |

The network interface selector is based on OS interface names. Live capture runs in a child process with the same OS permissions as the console user. Configure capture privileges through the operating system before launching the console. The console never invokes `sudo`, transmits packets, changes firewall rules, or scans other hosts. Use only on networks you own or have explicit permission to monitor. Replay uses recorded timestamps and runs as quickly as possible, not in real time. Live reports appear at window boundaries and the UI polls every two seconds. Stop signals the process; if it has not exited after five seconds, the console terminates it. A final partial window may be lost. Application drop counts are not kernel packet drop counts.

## Demonstration

The included `validation/gui/network-demo.pcap` is a synthetic capture containing a harmless flag payload and short TCP SYNs to multiple destination ports (no live traffic). Drop it into the CTF workspace, ask `Find the hidden flag`, and expect `CTF{gui_demo}`. Drop the same capture into DFIR, use the native parser and expect a PORT_SCAN candidate. In Live monitoring select PCAP replay and a 30-second window; expect 21 parsed packets and port-scan alerts. Use `validation/ctf/synthetic/01-plain.pcap` for another flag-only test. Do not treat synthetic examples as real incidents.

## Case handling

The sidebar allows creating, reopening and deleting investigations. Cases are session-local in a private temporary directory: export important reports and artifacts before stopping the server. The service does not offer persistent case storage or user authentication for remote use. Each case accepts one primary capture and optional auxiliary files; create a new case to rerun with different settings. The server enforces a 128 MiB input limit, 200,000 frames for offline parser paths, 12 case slots and two concurrent workers, per-case storage and worker time limits. These are safeguards, not a sandbox. The token and origin/host checks protect the local API from ordinary cross-origin web requests, not malicious local users. All file content is rendered as text, never executed. Download recovered artifacts only for isolated inspection. Uploaded TLS key logs are removed after the worker ends or when the case is deleted; temporary-directory deletion is not secure erasure. No capture or recovered evidence is sent to a cloud service.

## Known limits

- The frontend uses native HTML/CSS/JavaScript and FastAPI rather than React, avoiding a Node build step and remote CDN dependencies. It uses polling rather than WebSockets. There is no unrestricted terminal, remote-control function, or LLM integration.
- The packet explorer shows only the first 250 records, with up to 64 bytes of payload or raw-frame preview. Its native parser can omit unsupported fields. It does not replace Wireshark or provide a full topology graph; the endpoint view lists suspicious pairs only.
- The native DFIR fallback does not handle all protocols/link types (IP fragments and IPv6 extension headers, for example). Scapy offers a broader parser. TCP and CTF heuristics remain limited. CTF answers are deterministic candidates, not guaranteed solutions to arbitrary questions. A TLS adapter needs TShark and the actual session keys. The GUI does not add missing USB, SMB, VoIP or Wi-Fi decryption modules.
- SIEM exports are local files, not continuously forwarded alerts. Live capture, TLS decryption, GeoIP enrichment and actual SIEM ingestion require validation in an environment with the relevant dependencies, privileges and infrastructure.
- The existing 45-case generated CTF corpus, 18-case prospective synthetic split and previously tested five external captures remain distinct. The 50-item external inventory has not been executed. GUI tests do not establish independent CTF accuracy.

## Validation

```bash
python -m pip install httpx
python -m unittest discover -s tests -v
node --check console/static/app.js  # optional JavaScript syntax check
```

`GUI_TEST_RESULTS.txt` contains the combined test run, including eight API integration tests (real worker subprocesses, upload, CTF answer, native DFIR, live replay, SIEM export, invalid upload, local access controls and authorization). Chromium end-to-end testing was attempted but direct navigation was blocked by the managed browser's URL policy. No browser interaction or drag-and-drop result is claimed as tested; run the included `tools/gui_smoke.py` in a normal local browser environment after installing Playwright and its Chromium browser (`pip install playwright; playwright install chromium`).
