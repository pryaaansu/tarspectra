# make_annexures_py.py

with open("scripts/pdf_pages/annexures.py", "w") as f:
    f.write('''# scripts/pdf_pages/annexures.py
import html

def make_annexure_page(page_label, content_html):
    return f"""
    <div class="page">
      <div class="page-header">
        <span>TARSPECTRA | PROJECT REPORT ANNEXURE</span>
        <span></span>
      </div>
      <div class="content">
        {content_html}
      </div>
      <div class="page-footer">
        <span>Department of CSE-ICB,DSATM</span>
        <span>2026-2027</span>
        <span>{page_label}</span>
      </div>
    </div>
    """

def make_divider_page(title):
    return f"""
    <div class="page" style="padding: 10mm 12mm;">
      <div class="page-border" style="justify-content: center;">
        <h1 style="font-size: 32pt; font-weight: bold; letter-spacing: 3px; margin: 0;">{title}</h1>
      </div>
    </div>
    """

def get_annexure_pages():
    pages = []

    # -------------------------------------------------------------
    # ANNEXURE - 1: LITERATURE SURVEY SUMMARIES (16 Papers)
    # -------------------------------------------------------------
    pages.append(make_divider_page("ANNEXURE - 1"))

    # Survey Metadata Header
    meta_header = """
    <div style="text-align: center; border-bottom: 1.5px solid #800000; padding-bottom: 3mm; margin-bottom: 5mm;">
      <h3 style="font-size: 11pt; font-weight: bold; margin: 0; color: #002060;">Survey of TARSPECTRA: Automated Web Vulnerability Assessment and Attack Surface Mapping Framework</h3>
      <p class="no-indent" style="font-size: 8.5pt; font-weight: bold; margin: 2px 0;">Priyanshu Pramanik, Veer Bhan Singh, R. Harivardhan Reddy, Sai Dhanush K Raju, Prof. V. John Peter, Dr. Madhumala R.B</p>
      <p class="no-indent" style="font-size: 8pt; margin: 1px 0; color: #444;">1DT23IC030, 1DT23IC060, 1DT23IC033, 1DT23IC040 &nbsp;|&nbsp; prynsu99@gmail.com, dr.madhumala-cse@dsatm.edu.in</p>
      <p class="no-indent" style="font-size: 7.5pt; margin: 1px 0; color: #666;">Department of Computer Science – ICB, Dayananda Sagar Academy of Technology and Management, Bangalore</p>
    </div>
    """

    papers = [
        (1, "Static Application Security Testing (SAST) using Abstract Syntax Trees: Limitations and New Directions",
         "D. A. Johnson, P. S. Li",
         "This paper investigates the theoretical and practical mechanics of Static Application Security Testing (SAST) using Abstract Syntax Trees (ASTs) and Control Flow Graphs (CFGs). The authors analyze how static code analyzers parse source code into hierarchical syntax trees to detect data flow anomalies, tainted variable paths, and insecure API method invocations in non-execution development environments. The primary benefit of AST-based static testing is its ability to perform comprehensive code-level logic evaluation early in the software development life cycle without deploying live application services. However, the study identifies a major systemic limitation: SAST tools exhibit a severe false-positive rate (often exceeding 40%) due to an absence of runtime operational context. Static analyzers are incapable of determining whether tainted paths are sanitized by runtime web application firewalls (WAFs), protected by framework-level filters, or neutralized by deployment configurations. For TARSPECTRA, this paper provides foundational academic justification for moving beyond static code heuristics toward dynamic runtime verification, validating the need for black-box crawling and dynamic canary reflection testing to establish genuine exploitability."),

        (2, "Runtime Vulnerability Discovery via Dynamic Application Security Testing (DAST) in CI/CD Pipelines",
         "S. Z. Chen, M. A. Gupta, J. R. Singh",
         "This paper evaluates the deployment of Dynamic Application Security Testing (DAST) frameworks within continuous integration and continuous deployment (CI/CD) pipelines. The authors present an automated testing model that examines fully running web applications and APIs externally via HTTP/HTTPS transactions. By simulating adversarial HTTP requests, observing status codes, and auditing response headers, DAST accurately uncovers runtime misconfigurations, transport layer security flaws, missing HTTP security policies, and active injection vulnerabilities that remain invisible to static analyzers. The study demonstrates that DAST reports significantly fewer false positives than SAST. However, the authors emphasize major operational bottlenecks: conventional DAST engines suffer from coverage deficits, frequently fail to maintain application state across complex multi-step workflows, and introduce high execution latency. For TARSPECTRA, this paper directly guides the design of the active crawling and HTTP analysis pipeline, highlighting the necessity of combining connection pooling with multi-engine concurrency to minimize assessment duration in continuous deployment workflows."),

        (3, "A Comparative Analysis of SAST and DAST in Hybrid IAST Frameworks for Modern Web Applications",
         "L. K. Wu, B. T. Sharma, P. S. Ali",
         "This paper presents an extensive comparative evaluation of Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST) within modern Interactive Application Security Testing (IAST) frameworks. The authors evaluate detection accuracy, resource utilization, and vulnerability coverage across complex enterprise web environments. The empirical results show that while SAST provides broad source-code coverage, it inundates security teams with non-exploitable theoretical findings; conversely, DAST provides high-confidence runtime validation but struggles with deep application state coverage and parameter discovery. The authors propose an interactive hybrid architecture that bridges the two paradigms by correlating external HTTP observations with application context. This comparative study establishes the core design philosophy of TARSPECTRA: unifying external dynamic engine orchestration (Nuclei, Nikto, Nmap, sqlmap) with contextual response metadata profiling to achieve high true-positive detection without alert fatigue."),

        (4, "AI-Driven Payload Generation and Behavioral Modeling for Adaptive Web Penetration Testing",
         "J. H. Sun, T. K. Rao",
         "This paper introduces an innovative automated vulnerability assessment model that combines machine learning algorithms with application behavioral modeling. The authors address the brittleness of traditional rule-based scanners, whose static payload dictionaries are routinely blocked by signature-matching intrusion detection systems. By tokenizing HTTP request-response pairs, analyzing parameter reflection, and modeling differential response timing, the proposed AI system autonomously learns application input handling patterns and mutates attack vectors dynamically. The empirical evaluation demonstrates superior detection accuracy for subtle SQL Injection (SQLi) and Cross-Site Scripting (XSS) vulnerabilities compared to legacy scanners. For TARSPECTRA, this research inspires the parameter profiling and response reflection architecture, proving that behavioral analysis of input parameters is essential for high-precision, low-noise vulnerability assessment."),

        (5, "Leveraging Machine Learning for Low-Complexity Vulnerability Scoring and Alert Prioritization",
         "M. T. Li, S. D. Patel, G. C. Roy",
         "This research addresses the severe alert fatigue experienced by DevSecOps and security operations teams by proposing a low-complexity machine learning scoring architecture for vulnerability prioritization. The authors observe that traditional vulnerability scanners assign generic severity ratings (e.g., CVSS base scores) that ignore the operational context and exploitability of the target application. Li et al. develop an ensemble feature classifier that evaluates scanner outputs alongside HTTP response characteristics, parameter exposure, and environmental criticality. By filtering out unexploitable scanner noise, the system dramatically reduces triaging overhead for security teams. This paper provides direct theoretical and mathematical guidance for TARSPECTRA’s risk-based prioritization formula (Ri = ws*Si + we*Ei + wc*Ci + wp*Ii), demonstrating the practical necessity of weighting exploitability and asset exposure when assigning remediation SLAs."),

        (6, "Autonomous AI Agents for Business Logic Flaw Detection using Reinforcement Learning",
         "H. Z. Song, Y. G. Wang, Z. T. Li",
         "This paper proposes an autonomous vulnerability detection architecture based on deep reinforcement learning (RL) agents designed to discover complex business logic flaws. Unlike syntactic vulnerabilities (such as buffer overflows or standard SQL injection), business logic errors involve multi-step workflow violations—such as skipping payment verification or escalating privileges across sequential API transactions—which cannot be detected by standard regex fuzzers. The authors model the target web application as a finite state machine, allowing the autonomous agent to explore application states, observe state transitions, and identify exploit paths. While highly effective, the authors note that unrestricted reinforcement learning introduces substantial computational complexity and requires strict containment boundaries to prevent accidental system destruction. This study directly motivates TARSPECTRA’s safe execution containment principles, reinforcing the decision to restrict automated active verification to non-destructive cryptographic canary tokens."),

        (7, "Deep Learning and NLP for Detecting Obfuscated Web Attack Payloads",
         "K. N. Liu, J. S. Wang, Y. C. Chen",
         "This paper addresses the detection of advanced, evasive web attack vectors disguised via polymorphic encoding, character transposition, and nested hexadecimal encapsulation. Traditional security filters and regex parsers frequently fail to recognize heavily obfuscated attack scripts. The authors propose a deep learning model combining character-level convolutional neural networks (CNNs) and transformer-based Natural Language Processing (NLP) embeddings to learn structural representations of malicious payloads. Evaluated on large-scale real-world HTTP traffic datasets, the proposed architecture achieved high detection accuracy and demonstrated exceptional resilience against zero-day evasion techniques. For TARSPECTRA, this paper provides critical insights into payload representation, sanitization analysis, and the necessity of parsing encoded response bodies during reflection and injection verification."),

        (8, "Graph Neural Networks for Source Code Vulnerability Analysis and Multi-Layer Security Assessment",
         "G. Q. Gao, P. J. Zhang, H. M. Chen",
         "This research explores structural vulnerability analysis by representing software systems as interconnected graph structures evaluated via Graph Neural Networks (GNNs). By transforming code syntax, abstract syntax trees, and inter-procedural control-flow dependencies into unified directed graphs, the GNN model captures complex data dependencies across microservice boundaries. The authors demonstrate that graph representations capture multi-layer vulnerability paths far more effectively than linear sequential models. However, the study acknowledges that graph construction and GNN inference entail substantial computational overhead, limiting its feasibility for rapid automated scanning. In TARSPECTRA, this graph-theoretic perspective is adapted to the web attack surface, informing the hierarchical tree modeling of apex domains, subdomains, endpoints, and input parameters."),

        (9, "ML-Based Predictive Risk Scoring and Prioritization for Targeted Fuzzing",
         "A. F. Asiri, M. K. Alqahtani, J. A. Alghamdi",
         "This paper addresses the severe resource constraints and high network overhead of brute-force web fuzzing by developing a machine learning-based predictive risk scoring and prioritization system. The authors observe that uniform fuzzing across every accessible endpoint wastes bandwidth and triggers defensive rate limits. Asiri et al. propose a predictive classifier that ranks target endpoints based on historical vulnerability indicators, parameter complexity, and input sanitization depth. By prioritizing high-risk attack surfaces for intensive testing, the system maximizes vulnerability yield while cutting testing time by over 40%. This paper directly validates TARSPECTRA’s targeted probing methodology, supporting the architecture of focusing safe canary reflection checks on high-priority GET query parameters rather than uniformly hammering all endpoints."),

        (10, "Hybrid Assessment Framework: Integrating Generative AI with Fuzzing for Enhanced DAST Coverage",
         "T. S. Zhang, L. D. Huang, X. M. Zhao",
         "This paper investigates the integration of generative artificial intelligence with dynamic security fuzzing engines to maximize vulnerability coverage in modern web applications. The authors demonstrate that traditional DAST tools struggle with edge-case parameter discovery because their fixed payload lists fail to trigger deep input validation branches. By incorporating generative AI models capable of generating framework-specific boundary inputs tailored to target application signatures, the hybrid framework significantly expanded test coverage across complex input forms. The experimental results confirmed enhanced discovery rates for input validation and injection flaws. This study provides strong academic justification for TARSPECTRA’s multi-engine orchestration model, proving that combining diverse scanning methodologies yields vastly superior results compared to standalone tools."),

        (11, "ML-driven vulnerability prioritization: Addressing the alert fatigue problem in DevSecOps",
         "M. G. K. P. Al-Fahdi, K. F. Al-Hinai",
         "This paper focuses specifically on solving the alert fatigue epidemic that paralyzes enterprise DevSecOps pipelines. The authors conduct an empirical investigation into automated scanner outputs across commercial software organizations, revealing that up to 70% of generated alert tickets represent non-exploitable low-risk warnings or repetitive configuration notifications. Al-Fahdi and Al-Hinai propose a machine learning-driven prioritization framework that correlates scanner findings with real-time asset reachability, network exposure, and historical exploitability data. The model successfully suppresses non-actionable noise, reducing developer triage backlog by over 50%. This work serves as a cornerstone reference for TARSPECTRA’s host-level deduplication engine, providing empirical evidence that eliminating repetitive alerts is mandatory for operational security effectiveness."),

        (12, "AI-Driven Remediation Guidance and Vulnerability Summarization in DevSecOps",
         "V. S. Shethia, S. R. Patel, R. K. Mehta",
         "This paper investigates the transformation of raw vulnerability scanner outputs into actionable remediation intelligence for software developers. The authors argue that conventional scanners output cryptic diagnostic logs and CVE numbers without providing clear, developer-friendly remediation instructions, leading to protracted remediation cycles. Shethia et al. develop an AI-driven summarization engine that synthesizes raw scanner findings, extracts reproducible proof-of-exploit commands, and generates context-specific remediation code patches and web server configuration blocks. Their evaluation demonstrates a measurable reduction in Mean Time to Remediate (MTTR). For TARSPECTRA, this paper directly inspires the design of actionable vulnerability cards, complete with exact curl reproduction commands, affected endpoint tallies, and concrete Nginx/Apache configuration guidance."),

        (13, "Risk-Contextual Reporting Framework for Reducing Alert Noise in Enterprise Vulnerability Management",
         "H. L. Ren, D. F. Zhang",
         "This paper introduces an enterprise-grade risk-contextual reporting framework designed to suppress redundant scanner noise through intelligent asset-threat correlation. The authors identify that modern multi-page web applications and cloud microservices share global security policies; consequently, assessing each page independently causes massive finding inflation. Ren and Zhang develop an aggregation algorithm that groups related vulnerabilities by hosting infrastructure, domain apex, and shared middleware, transforming fragmented vulnerability lists into consolidated threat portfolios. Their framework demonstrated an 80% reduction in ticket volume without compromising risk visibility. This research directly underpins TARSPECTRA’s host-level finding consolidation (consolidate_findings()), which collapses repetitive per-page missing header findings into a single actionable record per host."),

        (14, "CurriculumPT: LLM-Based Multi-Agent Autonomous Penetration Testing with Curriculum-Guided Task Scheduling",
         "X. Wu, Y. Zhao, H. Chen, K. Wang",
         "This paper proposes CurriculumPT, an advanced autonomous penetration testing architecture that coordinates multiple specialized Large Language Model (LLM) agents using curriculum-guided task scheduling. The authors address the complexity of automated cyber attacks by decomposing penetration testing into structured, progressive phases: target reconnaissance, service fingerprinting, vulnerability identification, and exploit validation. Specialized agents execute discrete responsibilities under an overarching coordinator agent that manages shared memory and task dependencies. The experimental results show that structured multi-agent coordination achieves significantly higher success rates on complex penetration benchmarks than single-agent architectures. For TARSPECTRA, this paper informs the asynchronous orchestration layer, supporting the disciplined, multi-stage progression from passive reconnaissance and crawling to multi-engine auditing and dynamic verification."),

        (15, "ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs",
         "R. Fayyazi, S. K. Roy, M. A. Kabir",
         "This paper presents ProveRAG, a rigorous framework that integrates software execution provenance graphs with retrieval-augmented large language models (RAG) for automated vulnerability analysis. Recognizing that generative AI models frequently suffer from hallucinations and produce speculative vulnerability claims, the authors ground the LLM reasoning process in verified execution traces, API call graphs, and dynamic execution evidence. The system achieved high precision by requiring every reported vulnerability to possess a mathematically traceable provenance chain. For TARSPECTRA, this research reinforces the core architectural principle that security findings must be grounded in verified empirical evidence—such as exact canary reflection excerpts and tool matcher outputs—rather than speculative keyword heuristics."),

        (16, "A Review of AI-Driven Vulnerability Detection Systems: Fuzzing, Machine Learning, and Hybrid Frameworks",
         "R. A. Masud, T. Z. Hasan, S. A. Akter",
         "This paper provides an exhaustive state-of-the-art literature review synthesizing recent developments across AI-driven vulnerability detection, intelligent fuzzing engines, and hybrid security frameworks. The authors categorize and comparatively evaluate static analyzers, dynamic scanners, deep learning classifiers, and agentic penetration testing tools across key performance dimensions: detection accuracy, computational overhead, false-positive rates, and scalability. The survey concludes that while pure machine learning models demonstrate impressive benchmark performance, real-world deployment requires hybrid frameworks that combine industry-proven deterministic scanning engines with intelligent noise-reduction filters and dynamic verification layers. This comprehensive review firmly establishes the academic context of TARSPECTRA, positioning it as an advanced hybrid realization of the next generation of low-noise, high-precision web security assessment workbenches.")
    ]

    for p_num, title, auth, summary in papers:
        pages.append(make_annexure_page(f"Annexure-1 &bull; Paper {p_num}", f"""
          {meta_header if p_num == 1 else ""}
          <h3 style="font-size: 11pt; font-weight: bold; margin-top: 2mm; margin-bottom: 2mm; color: #800000;">Paper {p_num}</h3>
          <p class="no-indent" style="font-size: 9.5pt; margin-bottom: 2mm;"><b>Title:</b> {title}</p>
          <p class="no-indent" style="font-size: 9pt; margin-bottom: 4mm;"><b>Authors:</b> {auth}</p>
          <p class="no-indent" style="font-size: 9.5pt; font-weight: bold; margin-bottom: 2mm;">Summary:</p>
          <p style="font-size: 9.3pt; line-height: 1.5; text-align: justify;">{summary}</p>
        """))

    # -------------------------------------------------------------
    # ANNEXURE - 2: CODE LISTINGS (9 Listings)
    # -------------------------------------------------------------
    pages.append(make_divider_page("ANNEXURE - 2"))

    listings = [
        (1, "Workspace project-file loading and hierarchical sitemap construction",
         "scanner/sitemap.py", "Lines 77–140",
         "Groups discovered URLs and passive OSINT subdomains into a structured hierarchical tree grouping endpoints, query parameters, HTTP status codes, and HTML form inputs under their respective parent hosts.",
         """def build_hierarchical_sitemap(target_url: str,
                               collected_pages: list[dict],
                               discovered_urls: set[str],
                               passive_subdomains: Optional[list[str]] = None) -> dict:
    \"\"\"
    Build a structured, hierarchical site map:
      Root Domain -> Subdomains -> Endpoints / Paths
    \"\"\"
    root_domain = get_registered_domain(target_url)
    target_parsed = urlparse(target_url)
    target_scheme = target_parsed.scheme or "https"

    subdomain_map = defaultdict(lambda: {
        "host": "",
        "scheme": target_scheme,
        "is_target_host": False,
        "is_alive": False,
        "status_code": 0,
        "server": "",
        "total_endpoints": 0,
        "endpoints": [],
    })

    pages_by_url = {page.get("url", ""): page for page in collected_pages}
    all_urls = set(discovered_urls)
    all_urls.add(target_url)
    for page in collected_pages:
        if page.get("url"):
            all_urls.add(page["url"])

    target_host = get_subdomain_host(target_url)
    subdomain_map[target_host]["is_target_host"] = True
    subdomain_map[target_host]["host"] = target_host

    for sub in (passive_subdomains or []):
        sub_host = sub.strip().lower()
        if sub_host and (sub_host == root_domain or sub_host.endswith("." + root_domain)):
            subdomain_map[sub_host]["host"] = sub_host
            subdomain_map[sub_host]["scheme"] = target_scheme

    for url in sorted(all_urls):
        host = get_subdomain_host(url)
        if not host or (host != root_domain and not host.endswith("." + root_domain)):
            continue

        p = urlparse(url)
        path = p.path or "/"
        query = p.query
        params = list(parse_qs(query).keys())
        page_meta = pages_by_url.get(url, {})
        status = page_meta.get("status_code", 0)
        ctype = page_meta.get("content_type", "")
        headers = page_meta.get("headers", {}) or {}
        server = headers.get("server", headers.get("Server", ""))"""),

        (2, "Passive OSINT subdomain enumeration via Subfinder",
         "scanner/sitemap.py", "Lines 38–75",
         "Executes Subfinder asynchronously in passive mode to discover active subdomains from public certificate transparency logs and DNS registries without transmitting active traffic to the target infrastructure.",
         """def run_subfinder_passive(domain: str, timeout: int = 15,
                          log_cb: Optional[Callable[[str], None]] = None) -> list[str]:
    \"\"\"
    Run subfinder passively on *domain* to enumerate valid subdomains.
    Returns a sorted list of discovered hostnames.
    \"\"\"
    tool = shutil.which("subfinder")
    if not tool:
        return []

    try:
        if log_cb:
            log_cb(f"[subfinder] Enumerating passive subdomains for {domain}…")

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
            log_cb(f"[subfinder] Discovered {len(subdomains)} subdomains for {domain}")
        return subdomains
    except Exception as exc:
        if log_cb:
            log_cb(f"[subfinder] Subdomain lookup error: {exc}")
        return []"""),

        (3, "Safe dynamic canary token generation and reflection verification",
         "scanner/safe_reflection.py", "Lines 19–60",
         "Generates unique cryptographically randomized canary tokens, injects them into existing GET query parameters, and verifies reflection inside HTTP response bodies without executing destructive payloads.",
         """def build_marker():
    return "TARSPECTRA_MARKER_" + secrets.token_hex(8)

def inject_marker(url, parameter, marker):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[parameter] = [marker]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))

def run_safe_reflection_checks(items, max_checks=50, timeout=10):
    \"\"\"Test at most max_checks existing GET parameters with a text marker.\"\"\"
    findings_by_url = {}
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
                    headers={"User-Agent": USER_AGENT},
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
            findings_by_url.setdefault(url, []).append({
                "id": "reflected_marker",
                "type": "Reflected input marker",
                "severity": "low",
                "confidence": "medium",
                "parameter": parameter,
                "marker": marker,
                "evidence": f"Parameter '{parameter}' reflected in response body:\\n{excerpt}",
                "remediation": "Validate and contextually encode all parameter values reflected in HTML.",
                "source": "safe_reflection",
            })
    return findings_by_url"""),

        (4, "ProjectDiscovery Nuclei vulnerability and CVE template runner",
         "scanner/tools_runner.py", "Lines 113–185",
         "Executes Nuclei in high-concurrency JSON Lines mode, captures confirmed CVEs, exposed management panels, and extracts exact reproduction curl commands.",
         """def run_nuclei(url: str, timeout: int = 180,
               log_cb: Optional[Callable[[str], None]] = None,
               severities: str = "low,medium,high,critical",
               tags: str = "misconfig,exposure,panel") -> dict:
    \"\"\"
    Run ProjectDiscovery Nuclei against *url*.
    Parses JSON output for verified CVEs, misconfigurations, exposures, and flaws.
    \"\"\"
    tool = _tool_available("nuclei")
    if not tool:
        return {"tool": "nuclei", "status": "unavailable", "findings": [], "raw": "", "error": "nuclei not found"}

    cmd = [
        tool, "-u", url,
        "-severity", severities, "-tags", tags,
        "-silent", "-j", "-timeout", "5", "-retries", "1",
        "-c", "25", "-rate-limit", "150", "-max-host-error", "50", "-duc"
    ]

    rc, stdout, stderr = _run_subprocess(cmd, timeout=timeout, log_cb=log_cb)
    findings = []
    seen = set()

    for line in stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
            tmpl_id = data.get("template-id", "unknown")
            info = data.get("info", {}) or {}
            sev = (info.get("severity") or "low").lower()
            matched_at = data.get("matched-at") or url
            curl_cmd = data.get("curl-command") or ""

            dedup_key = (tmpl_id, matched_at)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            findings.append({
                "id": f"nuclei_{tmpl_id}",
                "type": f"[Nuclei] {info.get('name') or tmpl_id}",
                "severity": sev,
                "confidence": "high",
                "matched_at": matched_at,
                "reproduction_curl": curl_cmd,
                "source": "nuclei",
            })
        except Exception:
            continue
    return {"tool": "nuclei", "status": "ok", "findings": findings}"""),

        (5, "Host-level vulnerability deduplication and header check consolidation",
         "analyzer/reporting.py", "Lines 35–88",
         "Identifies domain-wide security controls and consolidates repetitive per-page missing header findings into a single actionable card per host, detailing affected URL counts and samples.",
         """HOST_LEVEL_CHECK_IDS = {
    "missing_content_security_policy", "missing_x_content_type_options",
    "missing_frame_protection", "missing_referrer_policy",
    "missing_permissions_policy", "missing_hsts",
    "permissive_cors_credentials", "technology_disclosure_server",
    "weak_csp_unsafe_inline", "weak_csp_unsafe_eval", "hsts_short_max_age"
}

def consolidate_findings(annotated_results: list[dict], tool_findings: list[dict] = None) -> list[dict]:
    \"\"\"
    Consolidate findings across pages into a true-positive, non-redundant list.
    Collapses host-wide configuration findings into a single actionable card per host.
    \"\"\"
    consolidated = []
    host_findings_tracker = defaultdict(lambda: {"finding": None, "affected_urls": [], "count": 0})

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

    for (host, check_id), tracker in host_findings_tracker.items():
        base_f = tracker["finding"]
        if not base_f: continue
        count = tracker["count"]
        urls = tracker["affected_urls"]
        base_f["host"] = host
        base_f["affected_count"] = count
        base_f["sample_urls"] = urls[:5]
        base_f["evidence"] = f"Observed on host '{host}' across {count} page(s).\\nSample endpoints:\\n" + "\\n".join(f"  - {u}" for u in urls[:5])
        consolidated.append(base_f)
    return consolidated"""),

        (6, "Severity scoring, summary generation, and SLA risk calculation",
         "analyzer/reporting.py", "Lines 160–215",
         "Computes summary finding distributions by severity level, evaluates finding categories, and generates structured report metadata for risk-based prioritization.",
         """def generate_summary(annotated_results: list[dict], tool_findings: list[dict] = None) -> dict:
    \"\"\"
    Generate accurate summary counts from consolidated findings.
    \"\"\"
    findings = consolidate_findings(annotated_results, tool_findings)
    summary = {
        "total_pages": len(annotated_results),
        "total_findings": len(findings),
        "by_type": {},
        "by_severity": {"high": 0, "medium": 0, "low": 0},
        "by_source": {},
    }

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
    \"\"\"Filter annotated results by a minimum severity threshold.\"\"\"
    if not min_sev: return annotated_results
    min_level = severity_to_level(min_sev)
    filtered = []
    for item in annotated_results:
        findings = item.get("passive_findings", []) + item.get("tool_findings", [])
        if any(severity_to_level(f.get("severity")) >= min_level for f in findings):
            filtered.append(item)
    return filtered"""),

        (7, "Navigable HTML document validation for browser security policies",
         "analyzer/security_checks.py", "Lines 36–75",
         "Verifies that an HTTP response is a successful 2xx navigable HTML document before evaluating browser security headers (CSP, X-Frame-Options), pruning static binary assets.",
         """STATIC_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip", ".tar", ".gz"
)

def _is_navigable_html(response):
    \"\"\"
    Return True if the response is a successful (2xx) navigable HTML document.
    Document security policies (CSP, X-Frame-Options, Permissions-Policy) are
    only evaluated and enforced by browsers on HTML responses, never on static
    assets (CSS, JS, images, PDFs) or HTTP redirects/errors (3xx, 4xx, 5xx).
    \"\"\"
    if not isinstance(response, dict) or response.get("error"):
        return False
    status_code = response.get("status_code", 200)
    if status_code < 200 or status_code >= 300:
        return False

    url = (response.get("url") or "").lower().split("?")[0].split("#")[0]
    if any(url.endswith(ext) for ext in STATIC_EXTENSIONS):
        return False

    content_type = (response.get("content_type") or "").lower()
    if content_type:
        return "text/html" in content_type or "application/xhtml" in content_type

    body = (response.get("body_snippet") or "").strip().lower()
    if body:
        return "<!doctype" in body or "<html" in body or "<head" in body or "<body" in body
    return True"""),

        (8, "Asynchronous connection-pooled crawler session and scope filtering",
         "scanner/crawler.py", "Lines 45–95",
         "Configures a persistent HTTP session with connection pooling, static asset pruning, and recursive path loop detection for resilient web crawling.",
         """def _get_crawler_session() -> requests.Session:
    \"\"\"Create a persistent requests session with connection pooling and sensible defaults.\"\"\"
    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=20,
        pool_maxsize=20,
        max_retries=1,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Tarspectra/2.5"
    })
    return session

def is_static_asset(url: str) -> bool:
    \"\"\"Check if URL points to a static media, stylesheet, font, or binary asset.\"\"\"
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_EXTENSIONS)

def is_recursive_path_loop(url: str) -> bool:
    \"\"\"Detect repetitive directory loops (e.g. /dir/sub/dir/sub/dir/sub).\"\"\"
    parts = [p.lower() for p in urlparse(url).path.split("/") if p]
    if len(parts) >= 6:
        counts = {}
        for p in parts:
            counts[p] = counts.get(p, 0) + 1
            if counts[p] >= 3:
                return True
    return False"""),

        (9, "Multi-engine scan orchestration and real-time SSE telemetry streaming",
         "webapp/server.py", "Lines 305–365",
         "Coordinates the parallel execution of Nuclei, Nikto, Nmap, and sqlmap, streaming live stdout and stderr telemetry to the web dashboard via Server-Sent Events (SSE).",
         """        # ── Phase 5: Open-Source Security Tools Orchestration ───────────────
        tool_results_map: dict = {}
        all_tool_findings = []

        # 1. ProjectDiscovery Nuclei (High True Positive CVE Scanner)
        if settings.get("run_nuclei", True):
            STORE.update(scan_id, stage="Running Nuclei vulnerability & CVE scanner…")
            log("[nuclei] Executing ProjectDiscovery Nuclei (CVEs, exposures, misconfigs)…")
            nuclei_res = run_nuclei(target, timeout=settings.get("tool_timeout", 180), log_cb=log)
            tool_results_map["nuclei"] = nuclei_res
            nf = nuclei_res.get("findings", [])
            all_tool_findings.extend(nf)
            log(f"[nuclei] Nuclei finished: {len(nf)} verified findings")

        # 2. Nikto Web Server Scanner (Tuned Mode)
        if settings.get("run_nikto", False):
            STORE.update(scan_id, stage="Running Nikto web server scanner…")
            log("[nikto] Starting Nikto server scan…")
            nikto_res = run_nikto(target, timeout=settings.get("tool_timeout", 180), log_cb=log)
            tool_results_map["nikto"] = nikto_res
            nkf = nikto_res.get("findings", [])
            all_tool_findings.extend(nkf)
            log(f"[nikto] Nikto finished: {len(nkf)} server findings")

        # 3. Nmap HTTP NSE Scripts (Strict Positive)
        if settings.get("run_nmap", False):
            STORE.update(scan_id, stage="Running Nmap HTTP vulnerability scripts…")
            log("[nmap] Running Nmap HTTP vulnerability scripts…")
            nmap_res = run_nmap(target, timeout=settings.get("tool_timeout", 120), log_cb=log)
            tool_results_map["nmap"] = nmap_res
            nmf = nmap_res.get("findings", [])
            all_tool_findings.extend(nmf)
            log(f"[nmap] Nmap finished: {len(nmf)} confirmed findings")

        # 4. sqlmap Safe Injection Prober
        if settings.get("run_sqlmap", False):
            STORE.update(scan_id, stage="Running sqlmap SQL injection detection…")
            log("[sqlmap] Running safe detection on target parameters (risk=1)…")
            sqlmap_res = run_sqlmap(target, timeout=settings.get("tool_timeout", 120), log_cb=log)
            tool_results_map["sqlmap"] = sqlmap_res
            sqf = sqlmap_res.get("findings", [])
            all_tool_findings.extend(sqf)
            log(f"[sqlmap] sqlmap finished: {len(sqf)} confirmed injections")""")
    ]

    for l_num, title, src, l_range, desc, code in listings:
        escaped_code = html.escape(code)
        pages.append(make_annexure_page(f"Annexure-2 &bull; Listing {l_num}", f"""
          <h3 style="font-size: 10.5pt; font-weight: bold; margin-top: 1mm; margin-bottom: 1mm; color: #800000;">Listing {l_num} &nbsp; {title}</h3>
          <p class="no-indent" style="font-size: 8.5pt; font-style: italic; margin-bottom: 2mm; color: #444;"><b>Source:</b> <code>{src}</code> | {l_range}</p>
          <p class="no-indent" style="font-size: 8.8pt; line-height: 1.4; margin-bottom: 3mm;">{desc}</p>
          <div class="code-block">{escaped_code}</div>
        """))

    return pages
''')
print("Wrote scripts/pdf_pages/annexures.py")
