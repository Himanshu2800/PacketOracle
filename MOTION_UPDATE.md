# Signal Room — Motion and encoding update

- Animated SVG radar sweep and pulsing signal markers, ambient standby indicator, upload scanner, busy indicator, and brief results transition. Radar is decorative, not traffic telemetry.
- UTC clock, Pause motion control, and operating-system reduced-motion support.
- Live/replay source displayed independently of API connectivity. The API heartbeat detects failure and recovery; session-token rejection requests a reload. The chart plots parsed packet counts from reported windows only, with hollow points for skipped/dropped packets. It does not simulate traffic or represent a continuous instantaneous rate.
- HTML read explicitly as UTF-8; static JavaScript and CSS responses have UTF-8 charsets. Console-generated JSON is opened/written with explicit encoding and worker output uses UTF-8. Static UI chrome uses ASCII-safe text. Actual evidence values are not transcoded or stripped.
- Actual parser selection is displayed; unavailable Scapy/TShark options are disabled, numeric values formatted and missing values marked. Artifact SHA-256 appears in its own column. Filters and table scroll position are retained during polling.

## Install

Extract the full archive over the existing PacketOracle project (review or back up local modifications first), restart `python main.py --gui`, then hard-refresh your browser (Ctrl+F5). The frontend-only patch archive also contains necessary backend files and can be extracted over the previous Cyber Edition.

## Verification

`python -m unittest discover -s tests -v` — 48 passed, 1 skipped (Scapy missing). Includes real worker/API integration tests and simulated Windows encoding test. `node --check console/static/app.js` passed.

`CHROMIUM_EXECUTABLE=/usr/bin/chromium python tools/motion_smoke.py` — isolated Chromium frontend harness passed animation, pause/resume, reduced motion, API connection state with fixture responses, workspace switching, capability restrictions, and packet chart rendering. This is not end-to-end browser/network validation. Direct Chromium localhost navigation was blocked by a managed policy; run `tools/gui_smoke.py` locally for the real full browser workflow.
