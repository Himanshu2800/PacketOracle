# PacketOracle — Signal Room theme

An original, offline-first cyber operations UI. The supplied design reference could not be reached in the authoring environment; no assets, code or layout were copied from it.

- DFIR: acid green; live monitoring: signal cyan; CTF: ultraviolet.
- Custom geometric logo, tactical radar illustration (clearly marked illustrative), acquisition-to-export workflow, monospace labels, high contrast panels, responsive navigation and keyboard focus states.
- All existing API routes, input IDs, report rendering, case controls and analysis engines retained. No CDN, web font, tracking script or Node build dependency added.
- Run `python main.py --gui` after installing the existing requirements, then open `http://127.0.0.1:8765` locally.
- Static Chromium screenshots were rendered from the real HTML/CSS; the CTF and live views use the existing mode-switch code. They are not proof of browser-to-backend integration.
- 47 tests passed, one Scapy-dependent test skipped. JavaScript syntax check passed. Chromium localhost navigation was blocked by managed browser policy; run `python tools/gui_smoke.py` locally after installing Playwright and Chromium. Optionally set `CHROMIUM_EXECUTABLE` to a local Chromium executable.
