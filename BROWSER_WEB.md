# PacketOracle browser edition

Static, privacy-first PCAP and CTF analysis. No server-side uploads, user accounts, database or Python backend. Python 3 runs in a dedicated Web Worker through the pinned Pyodide WebAssembly runtime; the existing native analysis engine is bundled at build time. The browser loads all runtime and source files from the same static site. Capture content is never sent via HTTP by the application.

## Vercel
Import Himanshu2800/PacketOracle, select the main branch, use framework Other, repository root, npm install, npm run build and dist as output. vercel.json configures the build and security headers. No environment variables, serverless functions or persistent storage. Confirm the preview before changing the production branch.

## Netlify
Import main. netlify.toml configures npm run build and dist.

## GitHub Pages
Build with npm install and npm run build; publish only dist using a Pages Actions workflow or an approved static publishing branch. Relative asset paths support project subpaths. Vercel/Netlify security headers are not automatically applied by GitHub Pages.

## Local test
Run npm install, npm run build, then serve dist over localhost using python -m http.server 8000 --directory dist. For browser smoke tests run npx playwright install chromium and npm run test:web.

## Scope and limits
- Up to 128 MiB input, 200,000 native parser frames, two cases and one active job per tab; 180 seconds per analysis, 32 MiB per JSON output and 32 MiB downloadable recovered-artifact transfer budget. Browser memory constraints may be stricter. Browser tab reload/delete clears in-memory cases; downloaded files remain on disk.
- Reuses 21 behavioral rules, offline IOC correlation, CTF decoding, TCP/UDP evidence, file recovery, packet previews and SIEM exports. No findings is not a clean verdict.
- Native physical capture, Scapy, GeoIP and TShark TLS decryption require the local Python edition. Browser steganography uses the same bounded Pillow PNG pixel LSB and metadata extraction as the local edition; the wheel is bundled at build time with SHA-256 verification and loaded from the static site. Common IPv6 extension headers and bounded IPv4/IPv6 fragment reassembly are supported. Fragment sets with gaps, overlaps, invalid lengths or exceeded budgets are not guessed. Original frame counts are separate from decoded IP datagrams; ESP remains encrypted. The coverage tab gives reason-specific skipped counts; grouped findings consolidate repetitive flows. Split cleartext HTTP request headers are supported when contiguous and observed in order. The first analysis needs to initialize the runtime and can be slower.
- No telemetry or capture uploads are implemented. Hosting providers still receive ordinary static asset requests. Use trusted HTTPS hosting and inspect only authorized captures. Recovered artifacts are untrusted; never execute them.
- This branch is a deployment candidate. Browser and build CI must pass before public launch; independent corpus accuracy and adversarial/memory testing remain outstanding.
