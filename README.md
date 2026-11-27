# Brainstormdf — The Place of Digital Forensics

**Brainstormdf** is a modern, zero-dependency **Digital Forensics Intelligence Platform** built for hackathon demonstrations and DFIR workflow storytelling.

> **Educational & Hackathon Prototype Notice:** All cases, hashes, IP addresses, hosts, and artifacts in the default dataset are synthetic. File inspection in the Evidence Lab runs strictly client-side in your browser without uploading files or modifying local disks.

---

## Investigation Lifecycle

Brainstormdf guides analysts through a clear six-stage forensic pipeline:

`Collect` → `Preserve` → `Analyze` → `Correlate` → `Detect` → `Report`

## Platform Modules

1. **Landing / Portal** — Brainstormdf welcome screen, workflow preview, and analyst session identity.
2. **Investigation Dashboard** — Active cases, preserved evidence count, SHA-256 verification rate, security alerts, recent telemetry, case progress bars, and threat severity charts.
3. **Case Management** — Create new investigations with auto-suggested IDs, assign lead investigators, set priority/status, and filter/sort the case registry.
4. **Evidence Lab** — Safe drag-and-drop or synthetic sample intake that extracts file metadata and computes client-side SHA-256 digests before committing to the ledger.
5. **Artifact Analysis** — Structured parser views across 6 domains: Browser, File System, Network, Mobile, Metadata, and Logs, with a live detail inspector.
6. **Timeline Reconstruction** — Interactive chronological incident feed with hourly density visualization and category/date filtering.
7. **Integrity & Chain of Custody** — Immutable-style verification table (`VERIFIED`, `REVIEW`, `ALERT`), hash copying, batch re-verification, and custody audit logs.
8. **AI Forensics Assistant (Demo Simulation)** — Simulated DFIR copilot that summarizes evidence, explains suspicion rationale, correlates timeline events, and displays a confidence score.
9. **Threat & Anomaly Detection** — Visual category/severity charts and filterable triage cards for suspicious files, anomalous logins, unknown devices, abnormal browser extensions, and exfiltration indicators.
10. **Forensic Reports** — Interactive report builder selecting case, evidence, timeline events, and findings with live preview plus Markdown, JSON, and Print/PDF export.

---

## Quick Start

No build step or external dependencies required:

### Option 1: Open Directly
Open [`index.html`](./index.html) directly in Chrome or Safari.

### Option 2: Run Local HTTP Server
```bash
python3 -m http.server 8091 --bind 127.0.0.1
```
Then open `http://127.0.0.1:8091/` in your browser.

---

## Project Structure

- `index.html` — Semantic application shell and all 10 platform views
- `styles.css` — High-contrast monochrome black-and-white SOC styling and print layout
- `data.js` — Synthetic digital forensics cases, evidence items, artifacts, timeline, and threat datasets
- `app.js` — Client-side SHA-256 hashing, `localStorage` persistence, interactive SVG charts, simulated AI copilot, and report exporter
