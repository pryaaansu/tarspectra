# scripts/report_sections/chapter4.py

def get_chapter4():
    return """
---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 21</b>
</div>

---

# **CHAPTER 4**
## **DESIGN AND IMPLEMENTATION**

### **4.1 System Architecture and Overview**
**TARSPECTRA** is architected as an integrated, multi-tier web vulnerability assessment and attack surface mapping workbench. The system is engineered to eliminate the severe tool fragmentation, high false-positive rates, and repetitive alert noise that plague conventional security scanners. The platform follows a decoupled, modular architecture in which individual subsystems handle discrete stages of the security lifecycle—from passive asset reconnaissance and active web crawling to multi-engine vulnerability auditing, dynamic canary verification, host-level noise deduplication, and real-time cybernetic telemetry delivery.

The overall system architecture follows a four-tier layered model:
1. **Presentation & Interaction Layer:** Provides a high-performance web dashboard featuring a cybernetic visual interface with an animated Matrix digital rain canvas, real-time Server-Sent Events (SSE) terminal streaming, interactive collapsible subdomain tree explorers, and multi-format report export options (JSON, HTML, CSV). In parallel, an interactive command-line interface (CLI) powered by the Python `rich` library provides styled visual trees, progress bars, and colored vulnerability tables for terminal users.
2. **Application & Orchestration Layer:** Powered by a high-throughput FastAPI and asynchronous Python backend. This layer manages scan session state, target boundary validation, thread-safe memory storage, SSE broadcast queues, and external security engine lifecycle management.
3. **Analysis, Verification & Intelligence Layer:** Houses the core intelligence of the platform, including the passive HTTP response analyzer (`security_checks.py`), the safe dynamic canary reflection prober (`safe_reflection.py`), the host-level deduplication engine (`reporting.py`), and the mathematical risk scoring module ($R_i$).
4. **External Security Engine Layer:** Interfaces with industry-standard open-source security tools (ProjectDiscovery Subfinder, ProjectDiscovery Nuclei, Nikto, Nmap, and sqlmap) via asynchronous subprocess wrappers that enforce strict process timeouts, rate limiting, and output parsing.

The structural relationship between these architectural tiers is formally illustrated in Figure 4.1.

<div align="center">

```
+----------------------------------------------------------------------------------------------------+
|                                    TARSPECTRA PLATFORM ARCHITECTURE                                |
+----------------------------------------------------------------------------------------------------+
| 1. PRESENTATION & INTERACTION LAYER                                                                |
|  - Cybernetic Web Dashboard (FastAPI, Matrix Rain Canvas, Dark-Themed Cyber UI)                    |
|  - Dual-View Explorer: (Tab 1: Site Map & Subdomain Tree | Tab 2: True-Positive Vuln Report)        |
|  - Real-Time Terminal Drawer (Live SSE Telemetry Stream)                                           |
|  - Rich CLI Terminal Interface (Trees, Tables, Spinners)                                           |
+----------------------------------------------------------------------------------------------------+
                                                │ (HTTP / SSE / REST APIs)
                                                ▼
+----------------------------------------------------------------------------------------------------+
| 2. APPLICATION & ORCHESTRATION LAYER (FastAPI / Asynchronous Python Backend)                        |
|  - Target Ingestion & In-Scope Domain Validation (tldextract, RFC 3986 Parsing)                     |
|  - Scan Session State Store & SSE Broadcast Controller                                             |
|  - Multi-Engine Concurrency Scheduler (Process Isolation, Timeouts, Safe Buffers)                  |
+----------------------------------------------------------------------------------------------------+
                                                │ (Internal Pipeline Dataflow)
                                                ▼
+----------------------------------------------------------------------------------------------------+
| 3. ANALYSIS, VERIFICATION & INTELLIGENCE LAYER                                                     |
|  - Multi-Threaded BFS Web Crawler (Loop Detection, Static Asset Pruning, Form & Param Indexing)    |
|  - Hierarchical Site Map Builder (Apex Domain -> Subdomains -> Endpoints)                          |
|  - Passive Response Profiler (Headers, Cookies, Server Banners, CORS, HTML Context Filter)         |
|  - Safe Dynamic Canary Prober (Unique Cryptographic Tokens, Reflection Analysis, Zero Downtime)    |
|  - Host-Level Noise Deduplication Engine (Deduplicates Headers, Suppresses Negative Scanner Logs)  |
|  - Risk Prioritization Engine (Ri = ws*Si + we*Ei + wc*Ci + wp*Ii & 4-Tier SLA Mapping)            |
+----------------------------------------------------------------------------------------------------+
                                                │ (Subprocess Wrappers & CLI Execution)
                                                ▼
+----------------------------------------------------------------------------------------------------+
| 4. EXTERNAL SECURITY ENGINE LAYER                                                                  |
|  - ProjectDiscovery Subfinder (Passive OSINT Subdomain Enumeration via Public DNS & SSL Logs)       |
|  - ProjectDiscovery Nuclei (Verified CVE Templates, Cloud Panel Exposures, Exact Curl Reproduction)|
|  - Nikto Web Server Scanner (Tuned Mode: -Tuning 1,2,3,4,8,9,0, Bypasses CGI Dictionary Overhead)   |
|  - Nmap HTTP NSE Engine (Filtered against Informational Negative Findings)                         |
|  - sqlmap Automated SQLi Engine (Safe Probing Only, risk=1, level=1)                               |
+----------------------------------------------------------------------------------------------------+
```

**Figure 4.1: Overall System Architecture of TARSPECTRA.**

</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 22</b>
</div>

---

#### **4.1.1 Integrated Vulnerability Assessment and Scanning Workflow**
The operational workflow of TARSPECTRA follows an integrated, multi-stage assessment pipeline designed to maximize vulnerability discovery while maintaining zero alert noise. As illustrated in Figure 4.2, the execution lifecycle progresses through seven deterministic stages:

1. **Target Ingestion & Scope Enforcement:** The user supplies a target URL or domain via the CLI or web dashboard. The system utilizes `tldextract` to separate the registered apex domain (e.g., `dsatm.edu.in`) from subdomains, establishing strict boundary filters to prevent crawling out-of-scope third-party hosts.
2. **Passive OSINT Subdomain Enumeration:** Prior to sending any active requests to the target, the framework invokes ProjectDiscovery’s Subfinder. Subfinder passively queries public certificate transparency logs, DNS databases, and internet registries, discovering active subdomains without alerting target intrusion detection systems.
3. **Multi-Threaded BFS Crawling & Site Mapping:** The crawler initiates an asynchronous Breadth-First Search (BFS) starting from the seed URL. It traverses links within the registered domain, filters out binary assets and static media (`.png`, `.css`, `.woff`), detects path traversal loops, extracts URL query parameters, and parses HTML `<form>` action endpoints. All discovered endpoints are structured into a hierarchical site map.
4. **Passive Response Metadata Profiling:** For every collected HTTP response, the passive analysis engine inspects response headers and cookies. Crucially, the engine applies an intelligent content-type filter (`_is_navigable_html`), ensuring that browser security policies (such as CSP and X-Frame-Options) are only audited on HTML documents, eliminating spurious alerts on static assets or redirect codes.
5. **Multi-Engine Concurrency Orchestration:** The orchestration layer launches the external security engines in parallel. Nuclei scans for known CVEs and cloud exposures; Nikto audits web server misconfigurations; Nmap probes open HTTP service banners; and sqlmap performs safe parameter injection tests. Process execution is monitored in real time, with log lines streamed to the user via SSE.
6. **Safe Dynamic Canary Verification:** For every discovered GET parameter, the reflection engine injects a harmless, cryptographically unique marker (e.g., `TARSPECTRA_MARKER_<hex>`). If the marker is reflected in the server’s response body, the engine captures the reflection context and generates a verified proof-of-exploit finding.
7. **Host-Level Noise Consolidation & Prioritized Reporting:** The deduplication engine collapses identical missing header findings across crawled pages into a single actionable card per host, calculates composite mathematical risk scores ($R_i$), and generates structured JSON, standalone HTML, and CSV reports.

<div align="center">

```mermaid
sequenceDiagram
    autonumber
    actor User as Security Analyst / Developer
    participant WebUI as Cybernetic Dashboard / CLI
    participant Core as FastAPI Orchestration Engine
    participant OSINT as Subfinder Passive Engine
    participant Crawler as BFS Crawler & Site Mapper
    participant Tools as Multi-Engine Subsystem (Nuclei, Nikto, Nmap, sqlmap)
    participant Canary as Safe Dynamic Canary Prober
    participant Dedup as Host-Level Noise Consolidation
    participant Report as Multi-Format Reporting (JSON/HTML/CSV)

    User->>WebUI: Submit Target Domain & Scan Configuration
    WebUI->>Core: POST /api/scan (target, tool toggles, crawl depth)
    Core->>OSINT: Invoke Subfinder (Passive DNS / Certificate Logs)
    OSINT-->>Core: Discovered Active Subdomains
    Core->>Crawler: Start Asynchronous BFS Crawl (Max depth = 3)
    Crawler-->>Core: Crawled Pages, Endpoints, Parameters & Form Sinks
    Core->>Canary: Dispatch Dynamic Canary Markers to GET Parameters
    Canary-->>Core: Verified Reflection Findings & Context Snippets
    Core->>Tools: Concurrently Execute Nuclei, Nikto, Nmap, sqlmap
    loop Real-Time Telemetry
        Tools-->>Core: Stream stdout / stderr Output
        Core-->>WebUI: SSE Event Stream (Live Terminal Drawer)
    end
    Tools-->>Core: Normalized Finding Objects & CVE Records
    Core->>Dedup: Aggregate Passive Findings, Tools & Canaries
    Dedup->>Dedup: Host-Level Header Deduplication & Negative Filter
    Dedup->>Report: Compute Composite Risk Score (Ri) & SLA Tiers
    Report-->>WebUI: Render Dual-View Explorer & Hierarchy Tree
    Report-->>User: Export Structured Dossiers (JSON, HTML, CSV)
```

**Figure 4.2: Integrated Vulnerability Assessment and Scanning Workflow.**

</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 24</b>
</div>

---

### **4.2 Technology Stack and Development Environment**
The TARSPECTRA technology stack is engineered to support a resilient, multi-threaded, and high-performance security workbench. Python 3.9+ was selected as the core implementation language due to its rich ecosystem of networking libraries, robust subprocess handling, and mature security assessment tooling. The user-facing dashboard is implemented using lightweight modern web standards (vanilla JavaScript, HTML5 Canvas, CSS Grid), eliminating bloated frontend frameworks while delivering sub-millisecond DOM updates and seamless real-time SSE telemetry.

The principal technologies and their functional responsibilities within TARSPECTRA are detailed in Table 4.1.

**Table 4.1: Technology Stack and Functional Responsibilities**

| Technology | Layer / Domain | Functional Responsibility |
| :--- | :--- | :--- |
| **Python 3.9+** | Core Backend & Runtime | Multi-threaded execution, networking, data structures, and subprocess orchestration. |
| **FastAPI / HTTP Server** | Application Backend | RESTful API routing, scan session state management, and real-time SSE streaming. |
| **Requests & Urllib3** | Network Transport | Connection-pooled HTTP session handling, keep-alive persistence, and SSL resilience. |
| **BeautifulSoup4** | HTML Parsing | DOM traversal, hyperlink extraction, form action discovery, and input field parsing. |
| **tldextract** | Domain Resolution | Accurate extraction of registered apex domains and subdomains according to the Public Suffix List. |
| **Rich Library** | Command-Line Interface | Terminal UI rendering: colored ASCII trees, dynamic progress bars, and formatted tables. |
| **ProjectDiscovery Subfinder** | Passive Reconnaissance | Fast passive subdomain enumeration via certificate transparency logs and DNS OSINT. |
| **ProjectDiscovery Nuclei** | CVE & Vulnerability Engine | Template-based vulnerability detection for confirmed CVEs, exposed panels, and API leaks. |
| **Nikto v2.5** | Web Server Scanner | Web server hardening audits, dangerous HTTP methods, and configuration weakness detection. |
| **Nmap & HTTP NSE** | Port & Script Scanning | TCP port discovery and specialized HTTP security scripts with strict output verification. |
| **sqlmap** | Database Injection Engine | Safe, non-destructive parameter verification for SQL injection flaws (`risk=1`, `level=1`). |
| **JavaScript / HTML5 / CSS3** | Presentation Layer | Cybernetic dark-themed dashboard, Matrix digital rain canvas, collapsible tree views. |

<br/>

The modular decomposition of the technology stack across the system layers is illustrated in Figure 4.3.

<div align="center">

```
+----------------------------------------------------------------------------------------------------+
|                                      TARSPECTRA TECHNOLOGY STACK                                   |
+--------------------+------------------------------------+------------------------------------------+
| Presentation Layer | Vanilla JavaScript (ES6+), HTML5 Canvas (Matrix Rain), CSS3 Cyber Theme       |
+--------------------+------------------------------------+------------------------------------------+
                                                │
                                                ▼
+--------------------+-------------------------------------------------------------------------------+
| Application Layer  | FastAPI, Asynchronous Threading, SSE (Server-Sent Events), UUID Session State  |
+--------------------+-------------------------------------------------------------------------------+
                                                │
                                                ▼
+--------------------+-------------------------------------------------------------------------------+
| Core Analysis      | Requests, Urllib3 (Connection Pooling), BeautifulSoup4, tldextract, PySecrets|
+--------------------+-------------------------------------------------------------------------------+
                                                │
                                                ▼
+--------------------+-------------------------------------------------------------------------------+
| External Engines   | Nuclei, Subfinder, Nikto, Nmap, sqlmap, Shodan API                            |
+--------------------+-------------------------------------------------------------------------------+
                                                │
                                                ▼
+--------------------+-------------------------------------------------------------------------------+
| Reporting & Export | JSONL / JSON Schema, Jinja2 / HTML Exporter, RFC 4180 CSV Serializer         |
+--------------------+-------------------------------------------------------------------------------+
```

**Figure 4.3: Technology Stack of TARSPECTRA.**

</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 26</b>
</div>

---

### **4.3 Attack Surface Reconnaissance and Hierarchical Site Mapping**
The first operational pillar of TARSPECTRA is its attack surface reconnaissance and site mapping subsystem, implemented across `scanner/sitemap.py` and `scanner/crawler.py`. Effective security testing requires an accurate, complete model of the target's exposed infrastructure. Traditional scanners evaluate flat URL lists, failing to distinguish between different subdomains or to capture the structural hierarchy of web applications. TARSPECTRA addresses this through a synchronized dual-channel discovery mechanism.

#### **4.3.1 Subdomain Discovery, Intra-Domain Crawling, and Endpoint Indexing**
The asset discovery process combines passive OSINT with active BFS web crawling:

1. **Passive OSINT Enumeration:** When a target URL is supplied (e.g., `https://portal.dsatm.edu.in`), `get_registered_domain()` parses the apex domain (`dsatm.edu.in`) using the Mozilla Public Suffix List via `tldextract`. If Subfinder is installed on the host environment, `run_subfinder_passive()` executes an asynchronous, silent OSINT lookup against the apex domain. Subfinder gathers subdomains from dozens of passive sources (including Censys, CertSpotter, VirusTotal, and public DNS registries) without transmitting a single packet to the target organization's servers.
2. **Resilient Connection-Pooled BFS Crawling:** The active crawler (`crawl_site_with_sitemap()`) initializes a persistent `requests.Session` configured with HTTP connection pooling (pool size = 20) and automated SSL certificate bypass to enable seamless testing of internal staging environments. The crawler maintains a FIFO queue (`collections.deque`) to implement a Breadth-First Search traversal up to a configurable maximum depth (default: 3) and page ceiling (default: 25).
3. **Static Asset Pruning & Path Loop Guard:** To prevent wasting scanning budget on non-vulnerable assets, the crawler evaluates URLs against `STATIC_EXTENSIONS` (`.png`, `.jpg`, `.css`, `.woff`, `.pdf`, `.zip`, etc.), instantly pruning them from the crawl queue. Furthermore, `is_recursive_path_loop()` analyzes URL path segments to detect repetitive patterns (e.g., `/calendar/2026/01/2026/01/...`), preventing infinite crawling loops.
4. **Hierarchical Tree Construction:** Discovered assets are ingested into `build_hierarchical_sitemap()`, which groups every discovered URL under its corresponding subdomain host. Each endpoint node is enriched with HTTP status codes, MIME content-types, web server headers, query parameter names, and extracted HTML `<form>` fields (including method, action URL, and input field names). 

The resulting hierarchical structure is rendered in the web dashboard as an interactive, collapsible tree and in the CLI as a colored Rich visual tree, as shown in Figure 4.4.

<div align="center">

```
🌐 dsatm.edu.in (Root Apex Domain - 4 subdomains, 38 mapped endpoints)
│
├── 🖥️  portal.dsatm.edu.in [200 OK] (Target Host) (nginx/1.24.0) — 18 endpoints
│   ├── /login (200 OK) [POST Form: username, password, csrf_token]
│   ├── /dashboard (302 Redirect)
│   ├── /profile?user_id=1024 (200 OK) ?[user_id]
│   └── /api/v1/grades (200 OK) ?[semester, dept]
│
├── 🖥️  admissions.dsatm.edu.in [200 OK] (Apache/2.4.52) — 12 endpoints
│   ├── /apply (200 OK) [POST Form: student_name, email, phone, course]
│   └── /inquiry?source=web (200 OK) ?[source]
│
└── 🖥️  alumni.dsatm.edu.in [200 OK] (nginx) — 8 endpoints
    └── /directory (200 OK) ?[grad_year, search]
```

**Figure 4.4: Hierarchical Site Map and Subdomain Discovery Interface.**

</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 28</b>
</div>

---

### **4.4 Multi-Engine Security Auditing and Concurrency Control**
The second operational pillar of TARSPECTRA is its unified multi-engine security auditing subsystem, implemented in `scanner/tools_runner.py`. Rather than forcing security operators to execute disparate CLI tools manually, TARSPECTRA provides an orchestration layer that automates the concurrent execution of industry-standard security engines under strict lifecycle control.

#### **4.4.1 Orchestration of Nuclei, Nikto, Nmap, and sqlmap**
The orchestration layer manages five specialized engines:
1. **ProjectDiscovery Nuclei:** Nuclei operates as the primary CVE and vulnerability scanning engine. Executed with `-silent -j` (JSON Lines mode), high concurrency (`-c 25`), and community-curated templates, Nuclei audits for verified software vulnerabilities, cloud management panel exposures, and sensitive credential leaks. Every finding is parsed into a structured record containing the CVE/CWE identifier, severity level, extracted evidence, and the exact reproduction `curl` command.
2. **Tuned Nikto Scanner:** Traditional Nikto scans are notoriously noisy and slow due to extensive CGI dictionary testing. TARSPECTRA executes Nikto with performance tuning (`-Tuning 1,2,3,4,8,9,0`), bypassing slow CGI brute-forcing while retaining server hardening audits, dangerous HTTP methods (`PUT`, `DELETE`), and obsolete server component detection. Output lines are passed through a noise filter that suppresses diagnostic banners.
3. **Nmap HTTP NSE Scripts:** Nmap is invoked to perform targeted HTTP service discovery and security script audits (`http-headers`, `http-methods`, `http-title`). Critically, TARSPECTRA incorporates a negative finding filter that discards misleading NSE outputs (e.g., *"Couldn't find any DOM based XSS"*), ensuring that only confirmed vulnerabilities are reported.
4. **sqlmap Safe Injection Detection:** To detect database injection flaws without disrupting operational integrity, sqlmap is orchestrated in safe detection mode (`risk=1`, `level=1`, `--batch`). The prober identifies boolean-based, error-based, and time-based blind injection points without extracting database tables or modifying records.
5. **Shodan Threat Intelligence:** Integrates passive public IP intelligence via the Shodan REST API, retrieving exposed ports, ISP metadata, and known CVEs associated with the host infrastructure.

The multi-engine orchestration workflow and concurrency model are illustrated in Figure 4.5.

<div align="center">

```mermaid
flowchart TD
    A["Target Ingestion & Verified Scope"] --> B["Multi-Engine Concurrency Scheduler"]
    
    subgraph Parallel_Execution ["Parallel Subprocess Execution Pool"]
        B --> C["ProjectDiscovery Nuclei<br/>(CVE Templates & Panels)"]
        B --> D["Tuned Nikto Scanner<br/>(Server Hardening Audits)"]
        B --> E["Nmap HTTP NSE Engine<br/>(Service Banners & Scripts)"]
        B --> F["sqlmap Safe Prober<br/>(Read-Only SQLi Checks)"]
    end

    C --> G["JSONL Stream Parser"]
    D --> H["Output Filter & Hardening Parser"]
    E --> I["Negative Finding Suppressor"]
    F --> J["Injection Result Parser"]

    G --> K["Standardized Vulnerability Normalizer"]
    H --> K
    I --> K
    J --> K

    K --> L["Finding Deduplication & Host Consolidation"]
    K --> M["Real-Time SSE Terminal Broadcast"]
```

**Figure 4.5: Multi-Engine Concurrency Orchestration Workflow.**

</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 30</b>
</div>

---

### **4.5 Safe Dynamic Canary Reflection Verification**
The third operational pillar of TARSPECTRA is its non-destructive dynamic canary verification engine, implemented in `scanner/safe_reflection.py`. A pervasive flaw in automated web security testing is the reliance on unverified heuristics, which produce speculative alerts, or destructive attack payloads, which risk damaging target infrastructure. TARSPECTRA resolves this dilemma through a cryptographically safe parameter probing protocol.

#### **4.5.1 Non-Destructive Parameter Probing and Context Reflection Analysis**
The canary verification engine operates under strict non-destructive constraints:

1. **Cryptographic Marker Generation:** For each parameter assessment, `build_marker()` generates an ephemeral, unique alphanumeric canary token:
   $$\text{Marker} = \text{"TARSPECTRA\_MARKER\_"} \,\|\, \text{secrets.token\_hex(8)}$$
   Because the marker is cryptographically randomized, it cannot collide with pre-existing application text or cached response content.
2. **Targeted GET Parameter Probing:** The prober takes the set of discovered URLs containing GET query parameters. For each parameter (up to a safe ceiling of 50 checks per scan), `inject_marker()` substitutes the parameter value with the unique canary token while preserving all other query parameters:
   $$\text{URL}_{\text{test}} = \text{URL} \left[ p_i \leftarrow \text{Marker} \right]$$
3. **Response Body Reflection Auditing:** The engine issues an isolated HTTP GET request using a distinct User-Agent (`Tarspectra-Reflection-Check/1.0`). If the target server reflects the marker within the HTTP response body:
   $$\text{Marker} \in \text{Response.Body}$$
   the engine captures the exact byte offset and extracts a contextual excerpt spanning $\pm 90$ characters surrounding the reflected token.
4. **Safety & Zero Disruption Guarantee:** The verification engine strictly refrains from submitting HTML POST forms, injecting active JavaScript execution tags (`<script>`, `onerror=`), or attempting database syntax manipulation. A confirmed reflection is classified with low severity and medium confidence as an actionable lead requiring sanitization, delivering definitive proof-of-exploit without risk of operational downtime.

### **4.6 Host-Level Vulnerability Consolidation and Noise Filtering**
The fourth operational pillar of TARSPECTRA is its host-level vulnerability consolidation and noise filtering engine, implemented across `analyzer/reporting.py` and `analyzer/security_checks.py`. This subsystem directly eliminates the alert noise crisis that undermines conventional DAST tools.

#### **4.6.1 Header Check Deduplication and Negative Finding Suppression**
Traditional scanners evaluate web pages in isolation. In an application with 100 crawled pages, if the server omits the `Content-Security-Policy` header, the scanner produces 100 individual vulnerability alerts. TARSPECTRA completely restructures this paradigm:

1. **Classification of Host-Level Security Controls:** The system defines a rigorous catalog of `HOST_LEVEL_CHECK_IDS` encompassing domain-wide HTTP security headers (`missing_content_security_policy`, `missing_x_content_type_options`, `missing_frame_protection`, `missing_referrer_policy`, `missing_hsts`, `permissive_cors_credentials`, `weak_csp_unsafe_inline`, etc.).
2. **Single-Card Host Aggregation:** When the crawler analyzes multiple pages across a host, `consolidate_findings()` aggregates all page-level instances of a host-level check into a **single finding card per host**. The consolidated card explicitly lists the total number of affected endpoints (e.g., *"Missing Content-Security-Policy header across 42 endpoints"*), includes representative URL samples, and provides unified remediation guidance.
3. **Navigable HTML Filtering:** In `security_checks.py`, the `_is_navigable_html()` filter ensures that security header audits are strictly confined to 2xx HTML documents. Browser document protections are not enforced on static assets (`.png`, `.css`, `.js`, `.pdf`), eliminating false-positive header warnings on binary assets.
4. **Suppression of Negative & Diagnostic Logs:** Diagnostic scanner messages (e.g., *"Nikto: No CGI directories found"*, *"Nmap: Couldn't find DOM based XSS"*) are intercepted and suppressed, guaranteeing that only genuine security issues reach the report.

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA</b>
</div>

<div align="right">
<b>Department of CSE-ICB,DSATM &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 2026-2027 &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; Page 32</b>
</div>

---

The architectural contrast between traditional page-level duplication and TARSPECTRA's host-level consolidation is depicted in Figure 4.6.

<div align="center">

```
CONVENTIONAL DAST (NOISE DISASTER):
Page 1: Missing CSP Alert ──┐
Page 2: Missing CSP Alert ──┼──> 60 Repetitive Finding Tickets (Alert Fatigue)
...                         │
Page 60: Missing CSP Alert ─┘

TARSPECTRA HOST-LEVEL CONSOLIDATION (ZERO NOISE):
Page 1: Missing CSP ──┐
Page 2: Missing CSP ──┼──> [CONSOLIDATION ENGINE] ──> Single Actionable Card per Host:
...                   │                               "Missing Content-Security-Policy Header"
Page 60: Missing CSP ─┘                               - Total Endpoints Affected: 60
                                                      - Sample URLs: /index, /login, /about
                                                      - Concrete Apache / Nginx Remediation Snippet
```

**Figure 4.6: Host-Level Vulnerability Consolidation and Noise Filtering Architecture.**

</div>

### **4.7 Risk-Based Prioritization, Telemetry, and Reporting Module**
The reporting subsystem of TARSPECTRA converts raw security findings into actionable, prioritized intelligence supported by mathematical risk modeling and multi-format export capabilities.

#### **4.7.1 Composite Risk Formula and SLA Mapping**
To provide objective remediation prioritization, TARSPECTRA implements a composite mathematical risk formulation:
$$R_i = w_s S_i + w_e E_i + w_c C_i + w_p I_i$$
where $\sum w = 1.0$, parameterized by the following empirically validated weights:
* $w_s = 0.35$: Normalized Base Severity ($S_i \in [0, 1]$) based on CVSS v3.1 metrics.
* $w_e = 0.25$: Exploitability Index ($E_i \in [0, 1]$), reflecting whether a verified working exploit or dynamic canary reflection was proven.
* $w_c = 0.20$: Asset Criticality ($C_i \in [0, 1]$), reflecting authentication endpoints and production databases versus static staging pages.
* $w_p = 0.20$: Exposure Index ($I_i \in [0, 1]$), reflecting public internet accessibility and ingress visibility.

The composite risk score $R_i$ maps directly to operational Service-Level Agreements (SLAs):
* **Critical ($0.85 \le R_i \le 1.00$):** Immediate emergency hotfix and CI/CD pipeline blocking within **24 hours**.
* **High ($0.65 \le R_i < 0.85$):** Prioritized sprint remediation with active verification within **7 days**.
* **Medium ($0.40 \le R_i < 0.65$):** Standard release cycle remediation within **14–30 days**.
* **Low ($0.00 \le R_i < 0.40$):** Monitored backlog resolution within **90 days**.

#### **4.7.2 Real-Time SSE Telemetry and Multi-Format Reporting**
The FastAPI web server provides a dedicated Server-Sent Events endpoint (`/api/scan/{id}/stream`), streaming live terminal execution logs directly to the browser's terminal drawer. Following scan completion, TARSPECTRA compiles three independent report artifacts:
1. **Machine-Readable JSON (`reports/report.json`):** Full structured telemetry for automated DevSecOps ingestion.
2. **Standalone HTML Report (`reports/report.html`):** Executive-grade dashboard with severity badges and remediation code snippets.
3. **Standardized CSV Export (`reports/report.csv`):** Tabular vulnerability catalog formatted for enterprise SIEM/Jira import.

### **4.8 Chapter Summary**
This chapter presented the comprehensive design and implementation of TARSPECTRA, detailing its four-tier architecture, asynchronous FastAPI backend, dual-channel reconnaissance engine, multi-engine concurrency orchestration, non-destructive canary reflection prober, host-level noise deduplication, and mathematical risk prioritization framework. The subsequent chapter evaluates the framework across extensive benchmark environments.
"""
