# TARSPECTRA v2.5 — Web Vulnerability Scanner, Site Mapper & AI Security Analyst

Tarspectra is a web security scanner, attack surface mapper, and AI-assisted triage workbench featuring both a multi-page local web application and a Rich-powered CLI.

It separates **hierarchical attack surface mapping** from **consolidated true-positive vulnerability reporting**, integrates open-source security and OSINT engines (**Nuclei**, **Subfinder**, **Nikto**, **Nmap**, **sqlmap**, **Shodan**), eliminates false-positive header and tool noise, and embeds a **Gemini AI Security Analyst** for executive summaries, remediation configs, and finding-level interactive Q&A.

> **Responsible Use Notice:** Only scan or test targets you own or have explicit written authorization to assess.

---

## Core Capabilities

### 1. Resilient Crawling & Hierarchical Site Mapping
- **Smart HTTP Crawler (`scanner/crawler.py`):**
  - Connection-pooled `requests.Session` with keep-alive and automatic self-signed/staging TLS tolerance.
  - Parses `/robots.txt` and `/sitemap.xml` alongside Intra-domain HTML links, scripts, and form actions.
  - Skips static/binary assets (`.png`, `.css`, `.woff`, `.pdf`, `.zip`, etc.), verifies `text/html` / `application/xhtml` content types, strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `_ga`), and detects recursive path loops.
- **Subdomain & Endpoint Tree (`scanner/sitemap.py`):**
  - Combines passive **Subfinder** OSINT enumeration with crawled links to group assets under `Apex Domain ➔ Subdomains ➔ Endpoints & Forms`.
  - Web UI supports both **Hierarchy View** (interactive flowchart) and **List View**, with quick filters for **All Endpoints**, **Forms Only**, and **Parameters Only**, plus JSON export.

### 2. True-Positive Vulnerability Engine (Noise-Free Reporting)
- **Context-Aware Passive Checks (`analyzer/security_checks.py`):**
  - Evaluates document security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `Permissions-Policy`, etc.) **only** on navigable `2xx` HTML responses—never on static assets, redirects, or failed requests.
  - Recognizes security policies declared via HTML `<meta>` tags (`http-equiv="Content-Security-Policy"`, `X-Frame-Options`, `name="referrer"`).
  - Audits CORS misconfigurations, insecure password forms (`GET` / plain HTTP), cookie flags, and sensitive disclosures.
- **Finding Deduplication & Noise Filtering (`analyzer/reporting.py`):**
  - Consolidates identical host-level and page-level findings across crawled URLs into single actionable cards with all unique `affected_urls` and `affected_count`.
  - Filters out informational noise (e.g., `info` severity items, `cookie_without_samesite`, Nikto HTTP/3 QUIC notices, and negative Nmap NSE messages such as *"No vulnerabilities found"*).
- **Safe Parameter Reflection Checks (`scanner/safe_reflection.py`):**
  - Optional harmless canary-token check on `GET` query parameters (`--safe-reflection`).

### 3. Integrated Open-Source Security & OSINT Engines (`scanner/tools_runner.py`)
| Engine | Role | Default in Web UI | Notes |
|---|---|---|---|
| **Nuclei** | Confirmed CVEs, exposed panels/configs, misconfigurations | Enabled | Produces reproduction `curl` commands |
| **Subfinder** | Passive subdomain enumeration (cert logs & DNS OSINT) | Enabled | Non-intrusive discovery |
| **Shodan** | Public IP open ports, exposed services (Redis/MySQL/Mongo/RDP/etc.), and CVEs | Enabled | Uses free **Shodan InternetDB** by default; optional `SHODAN_API_KEY` or UI override for full Shodan API |
| **Nikto** | Tuned web server misconfiguration & dangerous file audit | Enabled | Auto-detects SSL/ports, `-Tuning 1,2,3,4,8,9,0`, filters diagnostic noise |
| **Nmap** | HTTP NSE vulnerability scripts | Optional | Strict positive parsing; rejects negative script outputs |
| **sqlmap** | Read-only SQL injection verification (`risk=1`) | Optional | Reports confirmed flaws only |

### 4. Gemini AI Security Analyst & Interactive Bug Chatbot (`webapp/ai_assistant.py`)
- **AI Report Summary (`/ai-report`):** Generates a structured Markdown assessment grounded strictly in the scan JSON (**Executive Risk Summary**, **Top Findings & Attack Surface Observations**, **Prioritized Remediation Plan** across P0/P1/P2/P3 with copy-pasteable server configs, and **Verification & Next Steps**). Results are cached on disk alongside scan reports (`reports/web/<scan_id>_ai_summary.json`).
- **Interactive AI Chat Drawer:** Floating slide-over assistant accessible across the workbench for multi-turn questions about the full report or a single **Focused Bug** (root cause, false-positive likelihood, safe `curl` verification, and code/config fixes).
- **Flexible Configuration:** Reads `GEMINI_API_KEY` and `GEMINI_MODEL` (defaults to `gemini-flash-latest`) from `.env` or environment variables, with an optional per-request API key override inside the chat drawer.

### 5. Multi-Page Cybernetic Web Workbench (`webapp/`)
- **SPA Views:**
  - `/` — **Overview:** Quick-scan bar, KPI cards, severity distribution widget, engine availability indicators, and recent assessments.
  - `/scan` — **New Scan & Live Monitor:** Crawl scope/depth/timeout configuration, detection module toggles, Shodan API key input, progress bar, and real-time **SSE execution log terminal**.
  - `/report` — **Assessment Report:** Interactive severity/source filters, search bar, consolidated vulnerability cards, and dual-mode **Site Map** explorer (Hierarchy View & List View) with JSON exports.
  - `/ai-report` — **AI Analyst:** Whole-report AI summary generator, quick prompt presets, and Markdown copy.
  - `/history` — **Scan History:** Persistent archive of saved scans loaded from `reports/web/`, filterable by status/target.
- **Matrix Digital Rain Canvas:** Toggleable animated background (`Matrix Rain`).

---

## Requirements & Installation

### 1. Python Dependencies
- **Python 3.9+**
- Packages listed in [requirements.txt](requirements.txt):
  - `requests`, `beautifulsoup4`, `tldextract`, `rich`, `matplotlib`, `numpy`

Set up the virtual environment from the repository root:
```bash
git clone https://github.com/pryaaansu/tarspectra.git
cd tarspectra
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 2. Optional Security Tools (on `PATH` or Homebrew / Go bin)
Tarspectra automatically detects installed binaries (checking `PATH`, `/opt/homebrew/bin`, `/usr/local/bin`, `~/go/bin`, `~/.local/bin`, `/usr/bin`):
- `nuclei` — `brew install nuclei`
- `subfinder` — `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`
- `nikto` — `brew install nikto`
- `nmap` — `brew install nmap`
- `sqlmap` — `brew install sqlmap`
- **Shodan** requires no external binary (uses HTTP InternetDB by default).

### 3. Environment Configuration (`.env`)
Create a `.env` file in the project root (already ignored by `.gitignore`) if you want server-side defaults for Gemini AI or Shodan:
```env
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-flash-latest
SHODAN_API_KEY=your_optional_shodan_api_key
```

---

## How to Run

### Option A: Launch the Web Dashboard (Recommended)
```bash
.venv/bin/python -m webapp.server
```
Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in your browser.

Optional server flags:
```bash
.venv/bin/python -m webapp.server --host 127.0.0.1 --port 8000
```

### Option B: Run the CLI Scanner (`main.py`)
**Fast passive crawl & site map tree:**
```bash
.venv/bin/python main.py -u https://your-authorized-target.example.com --max-pages 25
```

**Targeted assessment with Subfinder, Nuclei, Nikto, Shodan & HTML/CSV exports:**
```bash
.venv/bin/python main.py -u https://your-authorized-target.example.com \
  --subfinder --nuclei --nikto --shodan \
  --export-html reports/report.html \
  --export-csv reports/report.csv
```

**Enable all integrated engines:**
```bash
.venv/bin/python main.py -u https://your-authorized-target.example.com --all-tools
```

#### CLI Options Reference
| Flag | Default | Description |
|---|---|---|
| `-u`, `--url` | *(required)* | Target `http://` or `https://` URL |
| `--max-pages` | `25` | Maximum pages to crawl |
| `--max-depth` | `2` | Maximum crawl depth from start URL |
| `-o`, `--output` | `reports/report.json` | Consolidated vulnerability JSON output path |
| `--sitemap-output` | `reports/sitemap.json` | Hierarchical site map JSON output path |
| `--export-html` | — | Export standalone HTML report |
| `--export-csv` | — | Export CSV findings report |
| `--min-severity` | — | Filter exported results (`low`, `medium`, `high`, `critical`) |
| `--safe-reflection` | `False` | Run harmless GET parameter reflection canary checks |
| `--skip-headers` | `False` | Skip passive security header & hardening audit |
| `--all-tools` | `False` | Enable Nuclei, Subfinder, Nikto, Nmap, sqlmap, and Shodan |
| `--nuclei` / `--subfinder` / `--nikto` / `--nmap` / `--sqlmap` / `--shodan` | `False` | Enable individual engines |
| `--shodan-key` | — | Optional Shodan API key (defaults to InternetDB) |
| `--tool-timeout` | `180` | Per-tool execution timeout in seconds |

---

## Web API Reference

The local dashboard server (`webapp/server.py`) exposes the following JSON & SSE endpoints:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Server health and version (`2.5`) |
| `GET` | `/api/tools` | Availability map of `nuclei`, `subfinder`, `nikto`, `nmap`, `sqlmap`, `shodan` |
| `GET` | `/api/ai/status` | Whether `GEMINI_API_KEY` is configured and active `model` name |
| `GET` | `/api/scans` | List persisted/active scan summaries |
| `POST` | `/api/scans` | Start a new scan (`target`, `max_pages`, `max_depth`, tool toggles, `tool_timeout`, `shodan_api_key`) |
| `GET` | `/api/scans/<scan_id>` | Full scan payload (`consolidated_findings`, `sitemap`, `summary`, `tool_results`, `ai_summary`) |
| `GET` | `/api/scans/<scan_id>/stream` | Server-Sent Events (SSE) live scan log stream |
| `GET` | `/api/scans/<scan_id>/sitemap` | Hierarchical site map JSON for the scan |
| `GET` | `/api/scans/<scan_id>/download` | Download vulnerability report JSON |
| `GET` | `/api/scans/<scan_id>/download-sitemap` | Download site map JSON |
| `POST` | `/api/scans/<scan_id>/ai-summary` | Generate (or return cached) Gemini executive summary & remediation plan |
| `POST` | `/api/scans/<scan_id>/ai-chat` | Multi-turn Gemini chat grounded in the scan report or a `finding_index` |

---

## Project Structure

```text
tarspectra/
├── main.py                        # Rich CLI scanner & report exporter
├── requirements.txt               # Python runtime dependencies
├── analyzer/
│   ├── model.py                   # Result annotation pipeline
│   ├── patterns.json              # Passive disclosure/pattern definitions
│   ├── reporting.py               # Deduplication, informational filtering, HTML/CSV/ASCII exports
│   └── security_checks.py         # Navigable-HTML header, meta, cookie, CORS & form audits
├── scanner/
│   ├── crawler.py                 # Connection-pooled crawler, robots/sitemap parser, loop guard
│   ├── fetcher.py                 # Page metadata & body snippet collector
│   ├── safe_reflection.py         # Harmless GET parameter reflection verification
│   ├── active_injector.py         # Controlled injection helper module
│   ├── sitemap.py                 # Subdomain + endpoint tree builder & Subfinder runner
│   └── tools_runner.py            # Nuclei, Subfinder, Nikto, Nmap, sqlmap & Shodan integrations
├── webapp/
│   ├── server.py                  # ThreadingHTTPServer SPA host, scan store & REST/SSE APIs
│   ├── ai_assistant.py            # Gemini AI report summarizer & contextual finding chatbot
│   └── static/                    # Frontend SPA (index.html, app.js, styles.css)
├── utils/
│   └── payloads_manager.py        # Payload loading utilities
├── tests/
│   ├── test_ai_assistant.py       # AI context serialization, Gemini client, reporting & API tests
│   ├── test_security_checks.py    # Passive security check & false-positive regression tests
│   ├── test_sitemap_and_tools.py  # Subdomain tree, Nikto/Nmap noise rejection & Shodan tests
│   └── test_web_helpers.py        # Target validation, scan store & reflection marker tests
├── docs/
│   └── RESEARCH_PAPER_DATA.md     # Evaluation & benchmark notes
├── output/                        # Architecture diagrams, presentation & paper figures
├── scripts/                       # Project report & PDF/presentation generation scripts
└── reports/                       # CLI output & runtime web scan archive (reports/web/ gitignored)
```

---

## Testing & Verification

Run the full unit test suite:
```bash
.venv/bin/python -m unittest discover -s tests -v
```
This executes **24 unit tests** across:
- `tests/test_ai_assistant.py` — Gemini config/dotenv loading, scan context grouping, thought-part filtering, AI summary caching, AI chat API endpoints, and informational finding consolidation.
- `tests/test_security_checks.py` — Static asset/error skipping, `<meta>` CSP/framing recognition, CORS & password form checks, and `--skip-headers` behavior.
- `tests/test_sitemap_and_tools.py` — Hierarchical subdomain grouping, Nikto/Nmap noise rejection, Shodan CVE/port extraction, and duplicate header consolidation.
- `tests/test_web_helpers.py` — Target URL validation, scan store isolation, and safe reflection marker injection.
