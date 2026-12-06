# PacketOracle — complete standalone release

This ZIP contains the animated Signal Room V2 frontend and all prior cumulative upgrades, including academy and numbered HQ flag recognition and IPv4 fragment-header covert-channel analysis. No previous ZIP or Git clone is needed. Extract into a fresh directory to avoid stale files.

## Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-ctf.txt -r requirements-gui.txt
.\.venv\Scripts\python.exe main.py --gui
```

## Linux / Kali

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-ctf.txt -r requirements-gui.txt
.venv/bin/python main.py --gui
```

Open http://127.0.0.1:8765. Restart any old server and force-refresh your browser. In CTF mode upload your capture, leave the custom flag prefix blank and ask `Find the hidden flag`.

Physical capture requires authorized interfaces, appropriate OS capture permissions, and Scapy (on Windows, a supported packet capture driver such as Npcap). TLS analysis requires TShark and supplied session keys. GeoIP requires a separately obtained GeoLite2 database. Do not run the GUI as administrator/root or expose it to other machines. See GUI_GUIDE.md, ADVANCED_MODES.md and CTF_MODE.md for details.

## Verification

Install httpx and run `python -m unittest discover -s tests -v`. See FINAL_TEST_RESULTS.txt and RELEASE_VALIDATION.txt. The two private user captures were tested via the local API and worker but are not redistributed. The standalone demo sample is generated, not the original repository's sample. Third-party challenge captures are not included; the supplied fetcher and manifests remain available. Earlier test reports are historical snapshots, not new validation. The independent 50-challenge evaluation, actual physical live capture, TLS integration, and live SIEM deployment remain unverified.
