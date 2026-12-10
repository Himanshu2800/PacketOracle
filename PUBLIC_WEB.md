# PacketOracle anonymous web edition (deployment candidate)

Public mode is for offline PCAP/PCAPNG analysis and CTF investigations only. No registration, accounts, database, permanent case archive, live interface access, or TLS key uploads. The local edition remains available via `python main.py --gui`.

## Run locally on Linux with Docker

Set `PACKETORACLE_PUBLIC_ORIGIN=http://127.0.0.1:8765` in your shell and run `docker compose -f compose.web.yml up --build`. Open http://127.0.0.1:8765. Use a single process; the anonymous session signing key and case registry are in memory. Restarting invalidates sessions and the container tmpfs is ephemeral.

## Deployment controls

- Configure a trusted HTTPS reverse proxy; set the exact external HTTPS origin and preserve the Host header. Bind the backend to loopback only. The public cookie is Secure, HttpOnly and SameSite=Strict.
- At the reverse proxy enforce upload limit 128 MiB, request timeouts, connection limits and per-client rate limits. Do not trust arbitrary forwarded IP headers. Backend case creation is capped at six per observed client IP per minute (a proxy may aggregate clients).
- Public native parser only; no host interface enumeration, GeoIP, Scapy or TLS key uploads. The local edition retains those capabilities.
- Two cases and one active job per anonymous session; 12 cases and two active jobs globally. Upload deadline 60 seconds; job wall clock 120 seconds; Linux CPU/memory/file descriptor/file size limits.
- Raw capture and uploaded IOC file are removed at worker completion/failure. Draft cases expire after 15 minutes of inactivity following creation/upload; finished results and extracted artifacts expire after 15 minutes, swept every 15 seconds. Download before expiry. Session cookies expire after one hour. Explicit deletion is supported.
- Reports, previews, extracted artifacts and error logs may contain sensitive capture-derived data until expiry. Do not upload unauthorized or confidential captures. Recovered artifacts are untrusted and must not be executed.
- This candidate uses a shared non-root container and subprocess resource limits, NOT a per-job security sandbox. Before allowing arbitrary internet uploads, isolate each worker in a separate restricted execution environment with no outbound network and no access to other jobs; enforce egress policy and validate resource limits under load. Do not mount host devices, secrets or Docker socket.
- Detection is heuristic. No findings does not mean a clean capture. Independent corpus testing, dependency locking, multi-engine integration and penetration testing remain outstanding.

## Reverse proxy example

Use a proxy with TLS, exact host forwarding and a 128 MiB request limit. Keep application and proxy request logs free of case identifiers and capture contents. Confirm two distinct browser sessions cannot view each other's cases, and exercise expiry and resource limits before deployment.
