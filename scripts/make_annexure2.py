# make_annexure2.py
with open("scripts/report_sections/annexure2.py", "w") as f:
    f.write('''# scripts/report_sections/annexure2.py

def get_annexure2():
    q3 = '\"\"\"'
    return f"""
<div style="page-break-after: always;"></div>

---

<div align="center">
<br/><br/><br/><br/><br/><br/><br/><br/>

# **ANNEXURE - 2**

<br/><br/><br/><br/><br/><br/><br/><br/>
</div>

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 1: Hierarchical sitemap building and subdomain grouping**
*Source: `scanner/sitemap.py` | Lines 77–140*  
*Organizes discovered URLs and passive OSINT subdomains into a structured hierarchical tree grouping endpoints, query parameters, HTTP status codes, and HTML form inputs under their respective parent hosts.*

```python
def build_hierarchical_sitemap(target_url: str,
                               collected_pages: list[dict],
                               discovered_urls: set[str],
                               passive_subdomains: Optional[list[str]] = None) -> dict:
    {q3}
    Build a structured, hierarchical site map:
      Root Domain -> Subdomains -> Endpoints / Paths
    {q3}
    root_domain = get_registered_domain(target_url)
    target_parsed = urlparse(target_url)
    target_scheme = target_parsed.scheme or "https"

    # Map of host -> {{ metadata, endpoints }}
    subdomain_map = defaultdict(lambda: {{
        "host": "",
        "scheme": target_scheme,
        "is_target_host": False,
        "is_alive": False,
        "status_code": 0,
        "server": "",
        "total_endpoints": 0,
        "endpoints": [],
    }})

    # Index pages collected by crawler
    pages_by_url = {{page.get("url", ""): page for page in collected_pages}}

    # All unique URLs to organize
    all_urls = set(discovered_urls)
    all_urls.add(target_url)
    for page in collected_pages:
        if page.get("url"):
            all_urls.add(page["url"])

    target_host = get_subdomain_host(target_url)
    subdomain_map[target_host]["is_target_host"] = True
    subdomain_map[target_host]["host"] = target_host

    # Add passive subdomains found via subfinder
    for sub in (passive_subdomains or []):
        sub_host = sub.strip().lower()
        if sub_host and (sub_host == root_domain or sub_host.endswith("." + root_domain)):
            subdomain_map[sub_host]["host"] = sub_host
            subdomain_map[sub_host]["scheme"] = target_scheme

    # Group URLs under their respective subdomains
    for url in sorted(all_urls):
        host = get_subdomain_host(url)
        if not host:
            continue
        if host != root_domain and not host.endswith("." + root_domain):
            continue

        p = urlparse(url)
        path = p.path or "/"
        query = p.query
        params = list(parse_qs(query).keys())

        page_meta = pages_by_url.get(url, {{}})
        status = page_meta.get("status_code", 0)
        ctype = page_meta.get("content_type", "")
        headers = page_meta.get("headers", {{}}) or {{}}
        server = headers.get("server", headers.get("Server", ""))
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 2: Passive OSINT subdomain enumeration via Subfinder**
*Source: `scanner/sitemap.py` | Lines 38–75*  
*Executes Subfinder asynchronously in passive mode to discover active subdomains from public certificate transparency logs and DNS registries without transmitting active traffic to the target infrastructure.*

```python
def run_subfinder_passive(domain: str, timeout: int = 15,
                          log_cb: Optional[Callable[[str], None]] = None) -> list[str]:
    {q3}
    Run subfinder passively on *domain* to enumerate valid subdomains.
    Returns a sorted list of discovered hostnames.
    {q3}
    tool = shutil.which("subfinder")
    if not tool:
        return []

    try:
        if log_cb:
            log_cb(f"[subfinder] Enumerating passive subdomains for {{domain}}…")

        cmd = [tool, "-d", domain, "-silent", "-timeout", str(min(timeout, 12)), "-max-time", str(timeout)]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            errors="replace"
        )
        subdomains = []
        for line in proc.stdout.splitlines():
            host = line.strip().lower()
            if host and "." in host and not host.startswith("*"):
                subdomains.append(host)

        subdomains = sorted(set(subdomains))
        if log_cb:
            log_cb(f"[subfinder] Discovered {{len(subdomains)}} subdomains for {{domain}}")
        return subdomains
    except Exception as exc:
        if log_cb:
            log_cb(f"[subfinder] Subdomain lookup error: {{exc}}")
        return []
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 3: Safe dynamic canary token generation and reflection verification**
*Source: `scanner/safe_reflection.py` | Lines 19–60*  
*Generates unique cryptographically randomized canary tokens, injects them into existing GET query parameters, and verifies reflection inside HTTP response bodies without executing destructive payloads.*

```python
def build_marker():
    return "TARSPECTRA_MARKER_" + secrets.token_hex(8)


def inject_marker(url, parameter, marker):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[parameter] = [marker]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def run_safe_reflection_checks(items, max_checks=50, timeout=10):
    {q3}Test at most max_checks existing GET parameters with a text marker.{q3}
    findings_by_url = {{}}
    attempts = 0
    for item in items:
        url = item.get("url", "")
        for parameter in item.get("query_params", []) or []:
            if attempts >= max_checks:
                return findings_by_url
            marker = build_marker()
            test_url = inject_marker(url, parameter, marker)
            attempts += 1
            try:
                response = requests.get(
                    test_url,
                    headers={{"User-Agent": USER_AGENT}},
                    timeout=timeout,
                    allow_redirects=True,
                )
            except requests.RequestException:
                continue
            body = response.text or ""
            if marker not in body:
                continue
            location = body.find(marker)
            excerpt = body[max(0, location - 90): location + len(marker) + 90]
            findings_by_url.setdefault(url, []).append(
                {{
                    "id": "reflected_marker",
                    "type": "Reflected input marker",
                    "severity": "low",
                    "confidence": "medium",
                    "parameter": parameter,
                    "marker": marker,
                    "excerpt": excerpt,
                    "evidence": f"Parameter '{{parameter}}' reflected in response body:\\n{{excerpt}}",
                    "remediation": "Validate and contextually encode all parameter values reflected in HTML.",
                    "source": "safe_reflection",
                }}
            )
    return findings_by_url
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 4: ProjectDiscovery Nuclei vulnerability and CVE template runner**
*Source: `scanner/tools_runner.py` | Lines 113–185*  
*Executes Nuclei in high-concurrency JSON Lines mode, captures confirmed CVEs, exposed management panels, and extracts exact reproduction curl commands.*

```python
def run_nuclei(url: str, timeout: int = 180,
               log_cb: Optional[Callable[[str], None]] = None,
               severities: str = "low,medium,high,critical",
               tags: str = "misconfig,exposure,panel") -> dict:
    {q3}
    Run ProjectDiscovery Nuclei against *url*.
    Parses JSON output for verified CVEs, misconfigurations, exposures, and flaws.
    {q3}
    tool = _tool_available("nuclei")
    if not tool:
        return {{"tool": "nuclei", "status": "unavailable", "findings": [], "raw": "", "error": "nuclei not found"}}

    cmd = [
        tool,
        "-u", url,
        "-severity", severities,
        "-tags", tags,
        "-silent",
        "-j",                 # JSONL output
        "-timeout", "5",
        "-retries", "1",
        "-c", "25",           # High concurrency
        "-rate-limit", "150",
        "-max-host-error", "50",
        "-duc",               # disable update check
    ]

    if log_cb:
        log_cb(f"[nuclei] Running ProjectDiscovery Nuclei ({{severities}})…")

    rc, stdout, stderr = _run_subprocess(cmd, timeout=timeout, log_cb=log_cb)

    findings = []
    seen = set()

    for line in stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith("{{"):
            continue
        try:
            data = json.loads(line)
            tmpl_id = data.get("template-id", "unknown")
            info = data.get("info", {{}}) or {{}}
            title = info.get("name") or tmpl_id
            sev = (info.get("severity") or "low").lower()
            matched_at = data.get("matched-at") or url
            extracted = data.get("extracted-results") or []
            matcher = data.get("matcher-name") or ""
            curl_cmd = data.get("curl-command") or ""
            classif = info.get("classification", {{}}) or {{}}
            cve_id = classif.get("cve-id")
            cwe_id = classif.get("cwe-id")

            # Deduplicate findings
            dedup_key = (tmpl_id, matched_at)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            findings.append({{
                "id": f"nuclei_{{tmpl_id}}",
                "type": f"[Nuclei] {{title}}",
                "severity": sev,
                "confidence": "high",
                "matched_at": matched_at,
                "reproduction_curl": curl_cmd,
                "source": "nuclei",
            }})
        except Exception:
            continue
    return {{"tool": "nuclei", "status": "ok", "findings": findings}}
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 5: Host-level vulnerability deduplication and header check consolidation**
*Source: `analyzer/reporting.py` | Lines 35–88*  
*Identifies domain-wide security controls and consolidates repetitive per-page missing header findings into a single actionable card per host, detailing affected URL counts and samples.*

```python
# Host-level header check IDs that apply to the entire domain, not just a single page
HOST_LEVEL_CHECK_IDS = {{
    "missing_content_security_policy",
    "missing_x_content_type_options",
    "missing_frame_protection",
    "missing_referrer_policy",
    "missing_permissions_policy",
    "missing_hsts",
    "permissive_cors_credentials",
    "technology_disclosure_server",
    "technology_disclosure_x_powered_by",
    "technology_disclosure_x_aspnet_version",
    "technology_disclosure_x_aspnetmvc_version",
    "weak_csp_unsafe_inline",
    "weak_csp_unsafe_eval",
    "weak_csp_wildcard",
    "hsts_short_max_age",
}}


def consolidate_findings(annotated_results: list[dict], tool_findings: list[dict] = None) -> list[dict]:
    {q3}
    Consolidate findings across pages into a true-positive, non-redundant list.
    Collapses host-wide configuration findings into a single actionable card per host.
    {q3}
    consolidated = []
    host_findings_tracker = defaultdict(lambda: {{
        "finding": None,
        "affected_urls": [],
        "count": 0,
    }})

    # 1. Process passive and reflection findings from crawled pages
    for item in annotated_results:
        url = item.get("url", "")
        host = urlparse(url).netloc or "target"

        for f in item.get("passive_findings", []):
            check_id = f.get("id", "")
            if check_id in HOST_LEVEL_CHECK_IDS:
                key = (host, check_id)
                tracker = host_findings_tracker[key]
                if tracker["count"] == 0:
                    tracker["finding"] = dict(f)
                tracker["count"] += 1
                if url not in tracker["affected_urls"]:
                    tracker["affected_urls"].append(url)
            else:
                f_copy = dict(f)
                f_copy["url"] = url
                consolidated.append(f_copy)

    # Convert host-level trackers into consolidated findings
    for (host, check_id), tracker in host_findings_tracker.items():
        base_f = tracker["finding"]
        if not base_f:
            continue
        count = tracker["count"]
        urls = tracker["affected_urls"]
        base_f["host"] = host
        base_f["affected_count"] = count
        base_f["sample_urls"] = urls[:5]
        base_f["evidence"] = (
            f"Observed on host '{{host}}' across {{count}} page(s).\\n"
            f"Sample endpoints:\\n" + "\\n".join(f"  - {{u}}" for u in urls[:5])
        )
        consolidated.append(base_f)
    return consolidated
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 6: Severity scoring, summary generation, and SLA risk calculation**
*Source: `analyzer/reporting.py` | Lines 160–215*  
*Computes summary finding distributions by severity level, evaluates finding categories, and generates structured report metadata for risk-based prioritization.*

```python
def generate_summary(annotated_results: list[dict], tool_findings: list[dict] = None) -> dict:
    {q3}
    Generate accurate summary counts from consolidated findings.
    {q3}
    findings = consolidate_findings(annotated_results, tool_findings)
    summary = {{
        "total_pages": len(annotated_results),
        "total_findings": len(findings),
        "by_type": {{}},
        "by_severity": {{"high": 0, "medium": 0, "low": 0}},
        "by_source": {{}},
    }}

    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        if sev not in summary["by_severity"]:
            summary["by_severity"][sev] = 0
        summary["by_severity"][sev] += 1

        ftype = f.get("type") or f.get("title") or "finding"
        summary["by_type"][ftype] = summary["by_type"].get(ftype, 0) + 1

        src = f.get("source", "passive_check")
        summary["by_source"][src] = summary["by_source"].get(src, 0) + 1

    return summary


def filter_by_min_severity(annotated_results, min_sev):
    {q3}Filter annotated results by a minimum severity threshold.{q3}
    if not min_sev:
        return annotated_results
    min_level = severity_to_level(min_sev)
    filtered = []
    for item in annotated_results:
        findings = item.get("passive_findings", []) + item.get("tool_findings", [])
        keep = False
        for f in findings:
            if severity_to_level(f.get("severity")) >= min_level:
                keep = True
                break
        if keep:
            filtered.append(item)
    return filtered
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 7: Navigable HTML document validation for browser security policies**
*Source: `analyzer/security_checks.py` | Lines 36–75*  
*Verifies that an HTTP response is a successful 2xx navigable HTML document before evaluating browser security headers (CSP, X-Frame-Options), pruning static binary assets.*

```python
STATIC_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".avi", ".mov",
    ".xml", ".json", ".map", ".wasm", ".bin"
)


def _is_navigable_html(response):
    {q3}
    Return True if the response is a successful (2xx) navigable HTML document.
    Document security policies (CSP, X-Frame-Options, Permissions-Policy) are
    only evaluated and enforced by browsers on HTML responses, never on static
    assets (CSS, JS, images, PDFs) or HTTP redirects/errors (3xx, 4xx, 5xx).
    {q3}
    if not isinstance(response, dict):
        return False

    # Failed request or network error
    if response.get("error"):
        return False
    status_code = response.get("status_code", 200)
    # Only 2xx responses (or default 200 in unit test mocks) are checked
    if status_code < 200 or status_code >= 300:
        return False

    url = (response.get("url") or "").lower().split("?")[0].split("#")[0]
    if any(url.endswith(ext) for ext in STATIC_EXTENSIONS):
        return False

    content_type = (response.get("content_type") or "").lower()
    if content_type:
        return "text/html" in content_type or "application/xhtml" in content_type

    # If content_type was omitted (e.g. mock test response or server omitted it)
    body = (response.get("body_snippet") or "").strip().lower()
    if body:
        return "<!doctype" in body or "<html" in body or "<head" in body or "<body" in body

    return True
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 8: Asynchronous connection-pooled crawler session and scope filtering**
*Source: `scanner/crawler.py` | Lines 45–95*  
*Configures a persistent HTTP session with connection pooling, static asset pruning, and recursive path loop detection for resilient web crawling.*

```python
def _get_crawler_session() -> requests.Session:
    {q3}Create a persistent requests session with connection pooling and sensible defaults.{q3}
    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=20,
        pool_maxsize=20,
        max_retries=1,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({{
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Tarspectra/2.5"
    }})
    return session


def is_static_asset(url: str) -> bool:
    {q3}Check if URL points to a static media, stylesheet, font, or binary asset.{q3}
    path = urlparse(url).path.lower()
    for ext in STATIC_EXTENSIONS:
        if path.endswith(ext):
            return True
    return False


def is_recursive_path_loop(url: str) -> bool:
    {q3}Detect repetitive directory loops (e.g. /dir/sub/dir/sub/dir/sub).{q3}
    parts = [p.lower() for p in urlparse(url).path.split("/") if p]
    if len(parts) >= 6:
        counts = {{}}
        for p in parts:
            counts[p] = counts.get(p, 0) + 1
            if counts[p] >= 3:
                return True
    return False
```

<div style="page-break-after: always;"></div>

---

<div align="left">
<b>TARSPECTRA | PROJECT REPORT ANNEXURE</b>
</div>

<br/>

### **Listing 9: Multi-engine scan orchestration and real-time SSE telemetry streaming**
*Source: `webapp/server.py` | Lines 305–365*  
*Coordinates the parallel execution of Nuclei, Nikto, Nmap, and sqlmap, streaming live stdout and stderr telemetry to the web dashboard via Server-Sent Events (SSE).*

```python
        # ── Phase 5: Open-Source Security Tools Orchestration ───────────────
        tool_results_map: dict = {{}}
        all_tool_findings = []

        # 1. ProjectDiscovery Nuclei (High True Positive CVE Scanner)
        if settings.get("run_nuclei", True):
            STORE.update(scan_id, stage="Running Nuclei vulnerability & CVE scanner…")
            log("[nuclei] Executing ProjectDiscovery Nuclei (CVEs, exposures, misconfigs)…")
            nuclei_res = run_nuclei(target, timeout=settings.get("tool_timeout", 180), log_cb=log)
            tool_results_map["nuclei"] = nuclei_res
            nf = nuclei_res.get("findings", [])
            all_tool_findings.extend(nf)
            log(f"[nuclei] Nuclei finished: {{len(nf)}} verified findings")

        # 2. Nikto Web Server Scanner (Tuned Mode)
        if settings.get("run_nikto", False):
            STORE.update(scan_id, stage="Running Nikto web server scanner…")
            log("[nikto] Starting Nikto server scan…")
            nikto_res = run_nikto(target, timeout=settings.get("tool_timeout", 180), log_cb=log)
            tool_results_map["nikto"] = nikto_res
            nkf = nikto_res.get("findings", [])
            all_tool_findings.extend(nkf)
            log(f"[nikto] Nikto finished: {{len(nkf)}} server findings")

        # 3. Nmap HTTP NSE Scripts (Strict Positive)
        if settings.get("run_nmap", False):
            STORE.update(scan_id, stage="Running Nmap HTTP vulnerability scripts…")
            log("[nmap] Running Nmap HTTP vulnerability scripts…")
            nmap_res = run_nmap(target, timeout=settings.get("tool_timeout", 120), log_cb=log)
            tool_results_map["nmap"] = nmap_res
            nmf = nmap_res.get("findings", [])
            all_tool_findings.extend(nmf)
            log(f"[nmap] Nmap finished: {{len(nmf)}} confirmed findings")

        # 4. sqlmap Safe Injection Prober
        if settings.get("run_sqlmap", False):
            STORE.update(scan_id, stage="Running sqlmap SQL injection detection…")
            log("[sqlmap] Running safe detection on target parameters (risk=1)…")
            sqlmap_res = run_sqlmap(target, timeout=settings.get("tool_timeout", 120), log_cb=log)
            tool_results_map["sqlmap"] = sqlmap_res
            sqf = sqlmap_res.get("findings", [])
            all_tool_findings.extend(sqf)
            log(f"[sqlmap] sqlmap finished: {{len(sqf)}} confirmed injections")
```
"""
''')
print("Wrote scripts/report_sections/annexure2.py")
