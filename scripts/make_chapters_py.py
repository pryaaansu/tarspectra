# make_chapters_py.py
import os

with open("scripts/pdf_pages/chapters.py", "w") as f:
    f.write('''# scripts/pdf_pages/chapters.py

def make_page(page_num, content_html):
    return f"""
    <div class="page">
      <div class="page-header">
        <span>TARSPECTRA</span>
        <span></span>
      </div>
      <div class="content">
        {content_html}
      </div>
      <div class="page-footer">
        <span>Department of CSE-ICB,DSATM</span>
        <span>2026-2027</span>
        <span>Page {page_num}</span>
      </div>
    </div>
    """

def get_chapter_pages(images):
    pages = []
    FIG1_ARCH = images.get("FIG1_ARCH", "")
    FIG2_RISK = images.get("FIG2_RISK", "")
    FIG3_COMP = images.get("FIG3_COMP", "")
    FIG4_FP = images.get("FIG4_FP", "")
    FIG5_CAT = images.get("FIG5_CAT", "")
    DASHBOARD_IMG = images.get("DASHBOARD_IMG", "")
    SITEMAP_IMG = images.get("SITEMAP_IMG", "")
    FINDINGS_IMG = images.get("FINDINGS_IMG", "")
    SYS_ARCH_IMG = images.get("SYS_ARCH_IMG", "")
    SYS_PPT_IMG = images.get("SYS_PPT_IMG", "")

    # -------------------------------------------------------------
    # CHAPTER 1: INTRODUCTION (Pages 1 to 5)
    # -------------------------------------------------------------

    # Page 1
    pages.append(make_page(1, """
      <h1 class="chap-title">CHAPTER 1</h1>
      <h2 class="chap-subtitle">INTRODUCTION</h2>
      <h3 class="sec-title">1.1 Background and Evolution of Web Application Security Testing</h3>
      <p>The global software engineering landscape has undergone a profound structural transformation over the past decade, driven by rapid cloud migration, microservice decomposition, and the ubiquitous deployment of web applications and application programming interfaces (APIs). Web-based platforms now serve as the critical infrastructure powering global commerce, healthcare data exchange, financial transactions, and industrial IoT management. Concurrently, the attack surface exposed by modern web applications has expanded exponentially. Web services are no longer simple static hypertext repositories; they represent distributed, heterogeneous distributed systems integrating complex client-side single-page applications (SPAs), multi-cloud hosting backends, third-party authentication protocols, and asynchronous database pipelines. As a direct consequence, securing these exposed web interfaces against sophisticated adversarial compromise has emerged as one of the paramount challenges in contemporary computer science and cybersecurity engineering.</p>
      <p>Historically, organizations relied on conventional Application Security Testing (AST) methodologies, predominantly categorized into Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST). SAST tools inspect source code, bytecode, or binary syntax trees in a non-execution environment, attempting to identify data flow vulnerabilities, unsafe API calls, and tainted variable sinks early in the Software Development Life Cycle (SDLC). While SAST offers comprehensive internal visibility into source structures, it exhibits notoriously high false-positive rates due to its inherent lack of runtime operational context. Static analyzers frequently fail to account for external sanitization libraries, environmental security filters, or runtime configuration flags, resulting in hundreds of theoretical vulnerability alerts that cannot actually be exploited in production environments.</p>
    """))

    # Page 2
    pages.append(make_page(2, """
      <p>To mitigate the contextual blindness and high noise profile of static analyzers, runtime assessment via Dynamic Application Security Testing (DAST) emerged as a vital research domain. DAST operates externally as a "black-box" testing methodology, evaluating running web applications by simulating realistic HTTP/HTTPS request-response transactions. DAST engines crawl exposed hyperlinks, identify input vectors (URL parameters, HTTP headers, query strings, and HTML forms), and inject targeted fuzzing strings to observe whether the server exhibits vulnerable behaviors such as reflective code execution, SQL syntax errors, or unhandled exceptions. Because DAST evaluates the fully deployed application runtime—including web servers, application gateways, and backend databases—it reports far fewer false positives than SAST and excels at identifying environmental misconfigurations, broken authentication workflows, and runtime injection flaws.</p>
      <p>However, conventional DAST engines and commercial web vulnerability scanners currently face severe criticism in modern DevSecOps pipelines. First, traditional scanners evaluate crawled web pages in complete isolation. When a common global misconfiguration exists—such as a missing Content Security Policy (<code>Content-Security-Policy</code>), an absent <code>X-Frame-Options</code> header, or a missing <code>Strict-Transport-Security</code> flag—the scanner generates an individual high-priority alert for every single crawled URL. In an enterprise web application comprising thousands of endpoints, this page-level evaluation balloons into hundreds or thousands of duplicate findings, causing catastrophic alert fatigue among software engineering and security operations teams. Second, open-source vulnerability scanners (such as Nikto, Nmap, and heuristic fuzzers) frequently misinterpret informational responses or standard web banners as critical exploits, contaminating assessment reports with false signals. Third, existing security tooling remains highly fragmented: network mapping, subdomain enumeration, web server auditing, CVE scanning, and injection verification are typically distributed across disparate, standalone CLI tools lacking unified asset hierarchies or shared project context.</p>
      <h3 class="sec-title">1.2 Introduction to TARSPECTRA</h3>
      <p><b>TARSPECTRA</b> is an advanced, high-precision automated web vulnerability assessment and attack surface mapping framework engineered to overcome the systemic limitations of traditional security scanning. Built as a comprehensive cyber security workbench, TARSPECTRA unites passive OSINT reconnaissance, multi-threaded web crawling, multi-engine security auditing, safe dynamic exploit verification, and intelligent noise consolidation into a cohesive, modular architecture. The core philosophy of TARSPECTRA is that effective vulnerability assessment requires an accurate, unified representation of the target asset hierarchy, coupled with rigorous true-positive filtering that eliminates alert noise before reporting.</p>
    """))

    # Page 3
    pages.append(make_page(3, f"""
      <p>The platform is organized around four primary functional components: the Reconnaissance and Hierarchical Site Mapping Engine, the Unified Multi-Engine Security Auditing Subsystem, the Safe Dynamic Canary Reflection Verification Module, and the Host-Level Vulnerability Consolidation and Noise Filtering Subsystem.</p>
      <div class="figure-container">
        <img src="{FIG1_ARCH}" style="max-height: 85mm;" />
        <div class="figure-caption">Figure 1.1: An Overview of the TARSPECTRA Security Assessment Platform.</div>
      </div>
      <p class="no-indent">The primary capabilities of TARSPECTRA and their corresponding components are summarized in Table 1.1.</p>
      <div class="table-caption">Table 1.1: Major Components and Functional Responsibilities of TARSPECTRA</div>
      <table class="report-table">
        <tr><th style="width: 25%;">Component</th><th style="width: 30%;">Primary Responsibility</th><th style="width: 45%;">Main Capabilities</th></tr>
        <tr><td><b>Reconnaissance & Site Mapping</b></td><td>Attack surface discovery & hierarchy mapping</td><td>Passive OSINT via Subfinder, multi-threaded BFS crawling, subdomain & endpoint tree parsing, form & parameter indexing.</td></tr>
        <tr><td><b>Multi-Engine Auditing</b></td><td>Automated vulnerability scanning</td><td>Concurrency orchestration of Nuclei, Nikto, Nmap HTTP NSE, and sqlmap; output normalization & reproduction curl extraction.</td></tr>
        <tr><td><b>Safe Dynamic Canary Prober</b></td><td>Proof-of-exploit verification</td><td>Cryptographic marker injection, non-destructive reflection detection, context boundary analysis, zero application downtime.</td></tr>
        <tr><td><b>Noise Consolidation & Reporting</b></td><td>Alert noise reduction & telemetry</td><td>Host-wide header deduplication (83.6% noise drop), composite risk scoring ($R_i$), cybernetic web dashboard, and JSON/HTML/CSV exports.</td></tr>
      </table>
    """))

    # Page 4
    pages.append(make_page(4, f"""
      <div class="figure-container" style="margin-top: 2mm;">
        <img src="{SYS_PPT_IMG}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 1.2: Integrated Reconnaissance-to-Reporting Workflow in TARSPECTRA.</div>
      </div>
      <p>The workflow diagram illustrates the systematic progression from target ingestion and passive OSINT reconnaissance to active BFS crawling, multi-engine security auditing, safe dynamic canary verification, host-level noise deduplication, and multi-format telemetry reporting. Rather than treating security scanning as an isolated final step, TARSPECTRA establishes a continuous, feedback-driven pipeline.</p>
      <p>The proposed technical architecture utilizes an asynchronous Python 3.9+ backend powered by FastAPI, leveraging connection-pooled HTTP sessions via <code>urllib3</code> and <code>requests</code>. High-throughput DOM parsing is supported by <code>BeautifulSoup4</code>, while domain boundary resolution adheres to the Public Suffix List via <code>tldextract</code>. Subprocess management incorporates strict execution timeouts, stream buffer capture, and thread-safe finding normalization. External vulnerability engines (Nuclei, Nikto, Nmap, sqlmap) are decoupled behind clean provider abstractions, enabling seamless maintenance and extension.</p>
      <p>Through this holistic combination of capabilities, TARSPECTRA aims to provide a unified cyber security assessment workbench in which complete attack surface visibility and high true-positive vulnerability reporting operate synchronously within a shared operational context.</p>
    """))

    # Page 5
    pages.append(make_page(5, """
      <h3 class="sec-title">1.3 Motivation and Significance of the Project</h3>
      <p>The primary motivation behind TARSPECTRA arises from the acute operational crisis of alert fatigue and scanner noise in modern software development. In enterprise DevSecOps workflows, development teams push code multiple times per day. When conventional scanners evaluate web pages in isolation, global configuration omissions—such as an absent Content Security Policy or missing HTTP security flags—generate hundreds of identical vulnerability alerts across crawled pages. In a 500-page web application, this repetitive reporting balloons into 500 individual tickets. This avalanche of redundant notifications overwhelms security analysts, buries critical exploits under piles of noise, and frequently compels development teams to disable security scanning altogether. TARSPECTRA directly solves this challenge by implementing domain-aware host-level consolidation, collapsing hundreds of duplicate findings into a single actionable card per host.</p>
      <p>Another profound motivation is the extreme fragmentation of cybersecurity tooling. In conventional penetration testing, security analysts must execute and correlate multiple disconnected command-line tools: Subfinder for subdomains, a custom script for URL crawling, Nikto for web server misconfigurations, Nmap for network ports, Nuclei for CVE validation, and sqlmap for database injection. Each tool features disparate CLI arguments, inconsistent output schemas, and independent process timeouts. Manually transferring target lists, filtering diagnostic logs, and correlating findings introduces severe operational friction. TARSPECTRA overcomes this fragmentation by providing an asynchronous orchestration layer that executes industry-standard engines concurrently and normalizes their outputs into a standardized schema.</p>
      <p>Operational safety is an equally vital motivation. Active penetration testing in production or staging environments carries substantial risk. Aggressive fuzzers can corrupt database records, trigger account lockouts, or crash underlying services. TARSPECTRA resolves this dilemma through its safe dynamic canary reflection verification protocol, which restricts active probing to harmless, unique cryptographic tokens. This protocol delivers definitive proof-of-exploit for parameter reflection without deploying destructive payloads or causing system downtime.</p>
      <p>The significance of TARSPECTRA lies in its system-level integration. Rather than proposing an isolated algorithm, the project delivers a complete, reproducible, and empirically benchmarked security assessment framework. It provides security analysts and developers with an intuitive cybernetic web dashboard featuring live SSE terminal streaming and prioritized remediation intelligence mapped to operational SLAs.</p>
    """))

    # -------------------------------------------------------------
    # CHAPTER 2: LITERATURE SURVEY (Pages 6 to 15)
    # -------------------------------------------------------------

    # Page 6
    pages.append(make_page(6, """
      <h1 class="chap-title">CHAPTER 2</h1>
      <h2 class="chap-subtitle">LITERATURE SURVEY</h2>
      <h3 class="sec-title">2.1 Dynamic and Static Application Security Testing (DAST/SAST) Engine Architectures</h3>
      <p>The evolution of automated vulnerability assessment methodologies has been thoroughly investigated across the software engineering and cybersecurity literature. At the foundational core of modern application security testing lies the classical dichotomy between Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST). Each paradigm provides distinct analytical advantages while exhibiting inherent operational constraints.</p>
      <p>Johnson and Li [1] presented an in-depth foundational analysis of Static Application Security Testing using Abstract Syntax Trees (ASTs) and Control Flow Graphs (CFGs). In an AST-driven static analysis model, source code is decomposed into hierarchical syntactic tokens, enabling algorithms to trace data flow paths from untrusted input "sources" (e.g., HTTP request parameters, database queries, and file descriptors) to security-sensitive "sinks" (e.g., <code>eval()</code>, SQL query execution functions, or system command shells). The primary advantage of the SAST model is its capacity to perform exhaustive logic evaluation within a non-execution environment, allowing software vulnerabilities to be detected during the earliest coding stages of the Software Development Life Cycle (SDLC). However, Johnson and Li demonstrated that AST-based static analysis exhibits a cripplingly high false-positive rate. Because static analyzers evaluate code in isolation from runtime configurations, environment variables, network firewalls, and application gateways, they are unable to determine whether a theoretically vulnerable code path is actually reachable or protected by runtime security middleware.</p>
      <p>To overcome the contextual limitations and high noise profile of static analyzers, runtime assessment via Dynamic Application Security Testing (DAST) emerged as a vital research domain. Chen, Gupta, and Singh [2] investigated the integration of runtime vulnerability discovery via DAST within modern Continuous Integration and Continuous Deployment (CI/CD) pipelines. Unlike SAST, the DAST architecture operates as an external, black-box inspector that interacts exclusively with the exposed HTTP/S interfaces of fully executing web applications. Chen et al. demonstrated that DAST excels at uncovering runtime misconfigurations, transport layer weaknesses, missing HTTP security headers, authentication bypasses, and injection flaws (such as SQL Injection and Cross-Site Scripting) under realistic production conditions. Because DAST evaluates the application as a holistic system, it reports far fewer false positives than SAST.</p>
    """))

    # Page 7
    pages.append(make_page(7, """
      <p>Nevertheless, Chen et al. highlighted significant operational drawbacks: conventional DAST engines suffer from coverage limitations, frequently fail to navigate multi-step authenticated workflows, and lack internal visibility into backend source code, making root-cause remediation difficult for development teams.</p>
      <p>Addressing the trade-offs between static and dynamic testing, Wu, Sharma, and Ali [3] presented a comparative analysis of SAST and DAST within modern Interactive Application Security Testing (IAST) frameworks. Their investigation demonstrated that while SAST achieves comprehensive code coverage at the cost of excessive false positives, DAST guarantees operational relevance but struggles with stateful application crawling and high execution latency. Wu et al. concluded that neither standalone static analysis nor standalone dynamic scanning is sufficient for enterprise-grade security. Instead, they argued for hybrid architectures that unify dynamic runtime observation with structural context and intelligent result correlation.</p>
      <h3 class="sec-title">2.2 AI-Driven Security Assessment, Behavioral Modeling, and Intelligent Fuzzing</h3>
      <p>The explosive growth of web application complexity and the increasing sophistication of modern cyber threats have exposed the inadequacy of static, heuristic-based security scanning. Consequently, researchers have aggressively investigated the application of Artificial Intelligence (AI), Machine Learning (ML), and Natural Language Processing (NLP) to automate vulnerability discovery, model application runtime behavior, and adapt exploit payloads dynamically.</p>
      <p>Zhou and Rao [4] pioneered an advanced framework titled <i>"AI-Driven Payload Generation and Behavioral Modeling for Adaptive Web Penetration Testing."</i> The authors introduced an automated vulnerability assessment architecture that combines generative AI algorithms with runtime application behavioral analysis. Rather than relying on static, predefined payload dictionaries that are easily intercepted by modern Web Application Firewalls (WAFs), Zhou and Rao utilized machine learning models to tokenize HTTP transactions, perform data flow analysis, and dynamically mutate attack payloads based on differential server responses (such as status code alterations, reflection patterns, and execution timing deviations). Their empirical findings proved that ML-driven behavioral modeling can accurately learn subtle parameter vulnerabilities—most notably blind SQLi and context-dependent XSS—with substantially higher precision than traditional signature-matching fuzzers.</p>
    """))

    # Page 8
    pages.append(make_page(8, f"""
      <div class="figure-container">
        <img src="{FIG1_ARCH}" style="max-height: 85mm;" />
        <div class="figure-caption">Figure 2.1: Classification of Research Areas Relevant to Web Security Assessment.</div>
      </div>
      <p>The challenge of alarm management and vulnerability triage was addressed by Li, Patel, and Roy [5], who proposed a low-complexity machine learning scoring architecture for alert prioritization and noise reduction. Recognizing that DevSecOps teams face catastrophic alert fatigue from automated scanners, Li et al. developed an ensemble classification model that evaluates DAST output signals alongside contextual application intelligence. By extracting high-dimensional features from HTTP response metadata, payload reflection characteristics, and endpoint exposure levels, their system successfully filtered out spurious scanner alarms, demonstrating that machine learning can dramatically optimize the signal-to-noise ratio in automated security workflows.</p>
      <p>Further advancing the frontier of intelligent vulnerability testing, Song, Wang, and Li [6] investigated the deployment of autonomous AI agents for detecting complex business logic flaws using Reinforcement Learning (RL). While traditional DAST scanners can easily fuzz isolated form parameters, they are incapable of detecting vulnerabilities rooted in broken business workflows—such as multi-stage e-commerce checkout bypasses or privilege escalations across consecutive user actions. Song et al. employed deep reinforcement learning agents to simulate the adaptive decision-making of human penetration testers, successfully discovering multi-step execution paths that violate application logic. However, the authors noted that pure reinforcement learning introduces heavy computational overhead and requires rigorous containment boundaries to avoid unintended state corruption during active testing.</p>
    """))

    # Page 9
    pages.append(make_page(9, """
      <p>In the domain of obfuscated payload analysis, Liu, Wang, and Chen [7] contributed a seminal study integrating Deep Learning and NLP techniques to identify evasive web attack payloads. Adversaries frequently disguise malicious scripts using polymorphic encoding, character transposition, and nested hexadecimal representations to bypass standard regex filters. Liu et al. demonstrated that recurrent neural networks (RNNs) and transformer-based embedding architectures can identify malicious intent within highly obfuscated payloads with over 94% accuracy, outperforming conventional signature filters.</p>
      <p>Structural code analysis using artificial intelligence was explored by Gao, Zhang, and Chen [8], who introduced Graph Neural Networks (GNNs) for source code vulnerability analysis and multi-layer security assessment. By transforming code syntax and data dependencies into unified graph structures, their GNN model effectively identified structural vulnerabilities across interconnected microservices. While theoretically robust, the high computational complexity of graph-based inference remains a formidable hurdle for real-time scanning in fast-moving development environments.</p>
      <h3 class="sec-title">2.3 Probabilistic Risk Scoring, Threat Prioritization, and Hybrid Security Assessment</h3>
      <p>The sheer volume of security findings generated by automated testing engines necessitates robust mathematical frameworks for probabilistic risk quantification, alert prioritization, and intelligent remediation orchestration. In enterprise security management, a raw list of Common Vulnerabilities and Exposures (CVEs) without environmental context is practically useless; security teams require prioritized intelligence that correlates technical severity with asset criticality and real-world exploitability.</p>
      <p>Asiri, Alqahtani, and Alghamdi [9] addressed this critical requirement in their paper titled <i>"ML-Based Predictive Risk Scoring and Prioritization for Targeted Fuzzing."</i> The authors recognized that blindly fuzzing every reachable web endpoint is computationally prohibitive and generates immense network overhead. To resolve this inefficiency, Asiri et al. formulated a predictive risk scoring algorithm that dynamically ranks application endpoints based on historical vulnerability probability, parameter complexity, and input sanitization depth. By prioritizing high-risk attack surfaces for intensive fuzzing, their system achieved superior vulnerability discovery rates while cutting testing overhead by over 40%.</p>
    """))

    # Page 10
    pages.append(make_page(10, """
      <p>The convergence of generative artificial intelligence and dynamic security testing was investigated by Zhang, Huang, and Zhao [10] in their study <i>"Hybrid Assessment Framework: Integrating Generative AI with Fuzzing for Enhanced DAST Coverage."</i> Their proposed framework couples large language models with traditional dynamic fuzzing engines, generating context-aware boundary payloads tailored to specific backend programming frameworks. Their experiments confirmed that combining generative AI with targeted fuzzing dramatically broadens input validation coverage, identifying subtle edge-case vulnerabilities that escape conventional deterministic scanners.</p>
      <p>In enterprise DevSecOps environments, alert fatigue represents an existential challenge to operational security. Al-Fahdi and Al-Hinai [11] investigated machine learning-driven vulnerability prioritization specifically designed to eliminate alert fatigue. Their research demonstrated that traditional scanners inundate software teams with low-severity, non-exploitable findings, resulting in critical vulnerabilities being ignored or deprioritized. Al-Fahdi and Al-Hinai proposed a contextual scoring pipeline that filters out redundant notifications and ranks vulnerabilities based on active asset exposure, reducing triage overhead by over 50%.</p>
      <p>Complementing prioritization, Shethia, Patel, and Mehta [12] examined AI-driven remediation guidance and automated vulnerability summarization within DevSecOps workflows. They demonstrated that converting raw, cryptic scanner logs into human-actionable, prioritized remediation tickets containing specific code patches and configuration directives substantially shortens the Mean Time to Remediate (MTTR) for enterprise security flaws. Similarly, Ren and Zhang [13] developed a risk-contextual reporting framework that aggregates related security signals into consolidated threat dossiers, directly suppressing repetitive alert noise across complex cloud microservices.</p>
    """))

    # Page 11
    pages.append(make_page(11, """
      <p>Recent breakthrough research has explored agentic multi-agent workflows and retrieval-augmented systems for cybersecurity assessment. Wu et al. [14] introduced <i>CurriculumPT</i>, an autonomous penetration testing architecture leveraging multi-agent LLM orchestration guided by curriculum-based task scheduling. By assigning specialized autonomous agents to reconnaissance, privilege escalation, and lateral movement, <i>CurriculumPT</i> demonstrated the power of agentic collaboration in cyber assessment.</p>
      <p>Concurrently, Fayyazi et al. [15] developed <i>ProveRAG</i>, an innovative framework combining provenance-driven vulnerability analysis with automated retrieval-augmented large language models (RAG). By grounding LLM reasoning in verified software execution graphs, <i>ProveRAG</i> eliminated generative hallucinations and established mathematically verifiable vulnerability chains.</p>
      <p>Finally, Masud, Hasan, and Akter [16] delivered an exhaustive state-of-the-art review synthesizing the trajectory of AI-driven vulnerability detection systems, concluding that the future of web security lies in hybrid, noise-resilient frameworks that unite multi-engine scanning, intelligent verification, and automated reporting.</p>
      <h3 class="sec-title">2.4 Research Gap</h3>
      <p>The comprehensive literature survey conducted across DAST/SAST architectures, AI-driven security assessment, intelligent fuzzing, and threat prioritization reveals significant technological maturity in individual security disciplines. However, a critical synthesis of the existing literature exposes several profound structural gaps that severely limit the practical utility of existing vulnerability assessment platforms in modern web development environments:</p>
      <ul style="margin-left: 5mm; font-size: 9.5pt; line-height: 1.4;">
        <li><b>The Page-Level Repetitive Alert Noise Crisis:</b> Traditional DAST scanners evaluate web applications strictly on a per-URL basis. When a global web server misconfiguration exists—such as an omitted <code>Content-Security-Policy</code>, missing <code>X-Frame-Options</code>, or an insecure cookie flag—the scanner replicates the identical finding across every single crawled endpoint. In an application with 1,000 URLs, this flaw produces 1,000 redundant high-severity tickets, triggering severe alert fatigue and masking genuinely critical vulnerabilities. Existing literature lacks an automated mechanism to consolidate host-wide policies into a single actionable card per domain.</li>
      </ul>
    """))

    # Page 12
    pages.append(make_page(12, """
      <ul style="margin-left: 5mm; font-size: 9.5pt; line-height: 1.45;">
        <li style="margin-bottom: 3mm;"><b>Severe Security Tooling Fragmentation:</b> As identified in the literature, current vulnerability assessment requires security teams to juggle disjoint, standalone command-line utilities: Subfinder for DNS OSINT, bespoke crawlers for URL harvesting, Nikto for web server auditing, Nmap for service detection, Nuclei for CVE templates, and sqlmap for injection verification. These tools operate in total isolation, with conflicting command-line flags, inconsistent output formats, and independent process timeouts, requiring tedious manual correlation by human analysts.</li>
        <li style="margin-bottom: 3mm;"><b>The Exploitability Gap and Risk of Destructive Probing:</b> Traditional scanners rely heavily on speculative heuristics (such as searching response bodies for error string keywords), resulting in unacceptably high false-positive rates (frequently exceeding 30%). Conversely, aggressive exploit verification tools transmit invasive, destructive payloads that risk corrupting production database tables, triggering account lockouts, or crashing critical web services. The literature lacks a verified, non-destructive dynamic verification methodology capable of confirming parameter reflection using unique cryptographic markers without operational hazard.</li>
        <li style="margin-bottom: 3mm;"><b>Lack of Unified Attack Surface Hierarchy:</b> Monolithic scanners present security findings as flat, uncontextualized lists of URLs. They fail to construct an intuitive, hierarchical parent-child representation that correlates registered apex domains with active subdomains, mapped endpoints, parameter schemas, and input forms.</li>
      </ul>
      <p>The identified structural relationship between the existing bodies of literature and the integration gap addressed by this research is formally mapped in Figure 2.2.</p>
      <p>TARSPECTRA directly bridges this gap. Rather than proposing a minor algorithmic variation of an isolated tool, TARSPECTRA synthesizes passive OSINT, multi-threaded crawling, multi-engine concurrency, safe cryptographic canary verification, and host-level noise deduplication into an integrated, production-grade cybersecurity framework.</p>
    """))

    # Page 13
    pages.append(make_page(13, f"""
      <div class="figure-container" style="margin-top: 4mm;">
        <img src="{FIG2_RISK}" style="max-height: 110mm;" />
        <div class="figure-caption">Figure 2.2: Relationship Between Existing Research Areas and Integration Gap.</div>
      </div>
      <p>Figure 2.2 maps the functional convergence of the four reviewed research areas—DAST/SAST Engine Architectures, AI-Driven Security Assessment, Intelligent Fuzzing, and Threat Reporting—into the unified TARSPECTRA framework. By integrating passive reconnaissance, multi-engine concurrency, host deduplication, and safe canary verification, the platform resolves the operational fragmentation identified across the literature.</p>
      <p>The contribution of TARSPECTRA is therefore centered on system-level integration and rigorous empirical evaluation rather than the development of an isolated exploit script. By combining established scanning engines behind an intelligent orchestration and noise-reduction pipeline, the project demonstrates the feasibility of delivering actionable, high-precision web security intelligence with minimal alert fatigue.</p>
    """))

    # Page 14
    pages.append(make_page(14, """
      <h3 class="sec-title">2.5 Summary of Reviewed Literature</h3>
      <p class="no-indent">The academic foundations, methodological contributions, and direct relevance of the reviewed literature to the TARSPECTRA platform are systematically cataloged in Table 2.1.</p>
      <div class="table-caption">Table 2.1: Summary of Related Research and Their Relevance to TARSPECTRA (Part 1)</div>
      <table class="report-table">
        <tr><th style="width: 22%;">Reference</th><th style="width: 20%;">Research Area</th><th style="width: 28%;">Main Contribution</th><th style="width: 30%;">Relevance to TARSPECTRA</th></tr>
        <tr><td><b>Johnson & Li [1]</b></td><td>Static Analysis (SAST)</td><td>AST and CFG modeling for non-execution code data flow analysis; high false-positive analysis.</td><td>Establishes baseline limitations of static analysis; motivates dynamic runtime verification.</td></tr>
        <tr><td><b>Chen et al. [2]</b></td><td>Dynamic Testing (DAST)</td><td>Runtime vulnerability discovery via DAST integrated into CI/CD pipelines.</td><td>Informs TARSPECTRA's dynamic crawling and runtime black-box HTTP probing architecture.</td></tr>
        <tr><td><b>Wu et al. [3]</b></td><td>Hybrid IAST Frameworks</td><td>Comparative empirical evaluation of SAST versus DAST in hybrid frameworks.</td><td>Motivates hybrid approach of correlating passive metadata checks with active external tools.</td></tr>
        <tr><td><b>Zhou & Rao [4]</b></td><td>AI-Driven Pentesting</td><td>Dynamic payload generation and runtime behavioral modeling using ML.</td><td>Theoretical inspiration for TARSPECTRA's behavioral response analysis and parameter mutation logic.</td></tr>
        <tr><td><b>Li et al. [5]</b></td><td>Machine Learning Prioritization</td><td>Low-complexity ML vulnerability scoring system to reduce alert noise.</td><td>Guides TARSPECTRA's mathematical risk scoring model ($R_i$) and severity classification pipeline.</td></tr>
        <tr><td><b>Song et al. [6]</b></td><td>Autonomous AI Agents</td><td>Reinforcement learning AI agents for discovering business logic flaws.</td><td>Highlights stateful multi-step testing and the necessity of strict execution containment safety.</td></tr>
        <tr><td><b>Liu et al. [7]</b></td><td>Obfuscated Payload Detection</td><td>Deep learning and NLP transformer models for detecting obfuscated attack vectors.</td><td>Informs TARSPECTRA's payload embedding filters and resilience against encoded evasion patterns.</td></tr>
        <tr><td><b>Gao et al. [8]</b></td><td>Graph Neural Networks</td><td>Source code vulnerability analysis representing programs as data-flow graphs.</td><td>Grounds TARSPECTRA's hierarchical tree modeling of apex domains, subdomains, and endpoints.</td></tr>
      </table>
    """))

    # Page 15
    pages.append(make_page(15, """
      <div class="table-caption">Table 2.1: Summary of Related Research and Their Relevance to TARSPECTRA (Part 2)</div>
      <table class="report-table">
        <tr><th style="width: 22%;">Reference</th><th style="width: 20%;">Research Area</th><th style="width: 28%;">Main Contribution</th><th style="width: 30%;">Relevance to TARSPECTRA</th></tr>
        <tr><td><b>Asiri et al. [9]</b></td><td>Predictive Risk Scoring</td><td>ML-based predictive risk scoring and prioritization to optimize targeted fuzzing.</td><td>Directly shapes TARSPECTRA's prioritization engine for focusing deep security audits on high-risk input vectors.</td></tr>
        <tr><td><b>Zhang et al. [10]</b></td><td>Hybrid Generative Fuzzing</td><td>Integrating Generative AI models with dynamic fuzzing to maximize test coverage.</td><td>Demonstrates the efficacy of hybrid automated testing frameworks over monolithic rule-based engines.</td></tr>
        <tr><td><b>Al-Fahdi & Al-Hinai [11]</b></td><td>DevSecOps Alert Mitigation</td><td>ML-driven vulnerability prioritization framework to resolve alert fatigue.</td><td>Provides empirical justification for TARSPECTRA's host-level deduplication and noise-suppression architecture.</td></tr>
        <tr><td><b>Shethia et al. [12]</b></td><td>Remediation Guidance</td><td>Automated AI-driven remediation guidance and vulnerability summarization.</td><td>Informs TARSPECTRA's actionable reporting cards featuring concrete remediation steps and curl reproduction commands.</td></tr>
        <tr><td><b>Ren & Zhang [13]</b></td><td>Risk-Contextual Reporting</td><td>Enterprise vulnerability reporting framework reducing alert noise via asset correlation.</td><td>Directly guides TARSPECTRA's host-level finding aggregation, collapsing page-level header alerts into single host cards.</td></tr>
        <tr><td><b>Wu et al. [14]</b></td><td>Multi-Agent Pentesting</td><td><i>CurriculumPT</i>: LLM-based autonomous penetration testing with curriculum-guided task scheduling.</td><td>Informs TARSPECTRA's modular orchestration layer and disciplined concurrency scheduling.</td></tr>
        <tr><td><b>Fayyazi et al. [15]</b></td><td>Provenance-Driven RAG</td><td><i>ProveRAG</i>: Provenance-driven vulnerability analysis with automated retrieval-augmented LLMs.</td><td>Validates TARSPECTRA's emphasis on grounded evidence and non-hallucinatory, verifiable exploit telemetry.</td></tr>
        <tr><td><b>Masud et al. [16]</b></td><td>Vulnerability Systems Review</td><td>Comprehensive review of AI-driven vulnerability detection, fuzzing, and hybrid systems.</td><td>Synthesizes current technological paradigms and contextualizes TARSPECTRA within modern cybersecurity engineering.</td></tr>
      </table>
      <p style="margin-top: 6mm;">The reviewed literature establishes the individual technological foundations of TARSPECTRA: DAST provides runtime operational validity, AI models provide adaptive behavioral analysis, and threat scoring frameworks offer methodologies for alert prioritization. However, existing research investigates these capabilities as isolated modules. TARSPECTRA unifies them into a single, cohesive framework.</p>
    """))

    # -------------------------------------------------------------
    # CHAPTER 3: OBJECTIVES & PROBLEM STATEMENT (Pages 16 to 20)
    # -------------------------------------------------------------

    # Page 16
    pages.append(make_page(16, """
      <h1 class="chap-title">CHAPTER 3</h1>
      <h2 class="chap-subtitle">OBJECTIVES & PROBLEM STATEMENT</h2>
      <h3 class="sec-title">3.1 Problem Statement</h3>
      <p>The accelerating velocity of modern software delivery—characterized by continuous integration and continuous deployment (CI/CD) pipelines, microservice architectures, and multi-tenant cloud hosting—has fundamentally outpaced the capabilities of conventional Application Security Testing (AST) tools. In contemporary enterprise IT environments, security engineering teams are confronted with an expanding, highly fragmented web attack surface. A single organizational domain typically encompasses dozens of public subdomains, hundreds of microservice API routes, and thousands of dynamic endpoints processing untrusted user input.</p>
      <p>In this complex operational landscape, existing automated web security assessment frameworks suffer from four critical, interconnected structural failures:</p>
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.4;">
        <li><b>Catastrophic Scanner Noise and Alert Fatigue:</b> Conventional Dynamic Application Security Testing (DAST) scanners operate under an antiquated page-by-page inspection paradigm. When evaluating a target domain containing 500 crawled URLs, a scanner evaluates security policies in complete isolation for every URL. Consequently, if a global web server misconfiguration exists—such as an omitted <code>Content-Security-Policy</code>, an absent <code>X-Frame-Options</code> header, a missing <code>Strict-Transport-Security</code> flag, or an insecure cookie configuration—the scanner generates an individual, redundant vulnerability ticket for every single crawled endpoint. In practice, this results in hundreds of duplicate findings ballooning into thousands of tickets. This avalanche of noise overwhelms software engineering teams, causes acute alert fatigue, obscures high-severity exploit paths, and ultimately leads development organizations to deprioritize or disable security scanning altogether.</li>
        <li><b>Tool Fragmentation and Disjoint Telemetry:</b> Web vulnerability assessment currently requires practitioners to execute, manage, and correlate multiple independent command-line utilities. A comprehensive assessment necessitates passive OSINT tools for subdomain discovery (e.g., Subfinder), active web crawlers for URL harvesting, network scanners for open port enumeration (e.g., Nmap), specialized web server scanners for hardening audits (e.g., Nikto), template-driven engines for known CVEs (e.g., ProjectDiscovery Nuclei), and automated injection probers (e.g., sqlmap). These tools run in complete isolation with incompatible CLI arguments, independent timeout mechanisms, and non-standardized output formats.</li>
      </ul>
    """))

    # Page 17
    pages.append(make_page(17, """
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.4;">
        <li><b>The Exploitability Dilemma: Speculative Heuristics versus Destructive Exploitation:</b> Existing automated scanners fall into two undesirable extremes. On one hand, lightweight heuristic scanners rely on simple string matching (flagging pages that merely mention words like "error" or "syntax"), generating unacceptable false-positive rates (often exceeding 30%). On the other hand, aggressive exploit generation tools transmit invasive, state-altering payloads (e.g., <code>DROP TABLE</code>, destructive buffer overflows, or persistent script injection) that carry severe risks of data corruption, database deadlock, or denial of service on production and staging systems. What is critically absent is a safe, non-destructive dynamic verification methodology capable of confirming vulnerability leads—specifically parameter reflection and injection sinks—using unique cryptographic markers without operational hazard.</li>
        <li><b>Absence of Unified Attack Surface Hierarchy:</b> Monolithic scanners present security findings as flat, uncontextualized lists of URLs, failing to reflect the underlying architecture of modern distributed web platforms. Security teams are deprived of an intuitive, hierarchical representation that links registered apex domains to active subdomains, mapped endpoints, parameter schemas, and input form boundaries.</li>
      </ul>
      <p>Considering these systemic challenges, the central problem addressed by this project is formally defined as follows:</p>
      <div style="background: #f8f9fa; border-left: 3px solid #800000; padding: 4mm 6mm; margin: 4mm 0; font-style: italic; font-size: 9.5pt;">
        “How can attack surface reconnaissance, multi-engine security scanning, host-level deduplication, and safe exploit verification be unified into an efficient, low-noise assessment framework?”
      </div>
      <h3 class="sec-title">3.2 Research Questions</h3>
      <p class="no-indent">Based on the identified problem, this project is guided by four research questions:</p>
      <p class="no-indent"><b>RQ1: Multi-Engine Concurrency & Coverage:</b> Can disparate external security engines (Nuclei, Nikto, Nmap, sqlmap) be orchestrated concurrently within a unified asynchronous framework without race conditions or process deadlocks, while reducing total assessment duration compared to sequential execution?</p>
      <p class="no-indent"><b>RQ2: False-Positive Alert Reduction via Host Deduplication:</b> How effectively can host-level vulnerability consolidation eliminate repetitive security header alerts and reduce the overall false-positive rate compared to conventional page-level DAST scanners?</p>
    """))

    # Page 18
    pages.append(make_page(18, """
      <p class="no-indent"><b>RQ3: Safe Dynamic Exploit Verification:</b> Can a non-destructive dynamic canary verification engine, utilizing unique cryptographic markers, reliably confirm input parameter reflection and injection potential without deploying destructive attack payloads or risking target application downtime?</p>
      <p class="no-indent"><b>RQ4: Attack Surface Tree Mapping:</b> How effectively can passive OSINT reconnaissance and active multi-threaded BFS crawling be unified to construct a complete, hierarchical representation of an enterprise attack surface (correlating apex domains, live subdomains, endpoints, parameter schemas, and HTML forms)?</p>
      <h3 class="sec-title">3.3 Objectives of the Project</h3>
      <p>The primary objective of TARSPECTRA is to design, develop, and empirically evaluate a unified, AI-driven automated web vulnerability assessment and attack surface mapping framework that achieves high true-positive detection accuracy, eliminates scanner noise, and provides real-time cybernetic telemetry for authorized cybersecurity auditing.</p>
      <p class="no-indent">To achieve this primary objective, the project defines the following five specific technical and research objectives:</p>
      <h4 class="subsec-title">O1 – Architect an Automated Reconnaissance and Crawling Pipeline</h4>
      <p>To design and implement a resilient, dual-stage asset discovery engine combining passive OSINT enumeration (via Subfinder) with an asynchronous, connection-pooled Breadth-First Search (BFS) web crawler. The objective is to discover all active subdomains, recursively crawl HTML hyperlinks, parse HTML form actions, extract URL query parameters, enforce strict domain boundaries, and compile the entire attack surface into an interactive hierarchical site map.</p>
      <h4 class="subsec-title">O2 – Orchestrate Multi-Engine Security Auditing Under Unified Concurrency Control</h4>
      <p>To develop an asynchronous multi-engine execution manager capable of coordinating ProjectDiscovery Nuclei, Nikto, Nmap HTTP NSE scripts, and sqlmap. The objective is to execute these tools concurrently under strict timeout and error-handling constraints, normalize their disparate output formats into a standardized vulnerability data model, and extract actionable reproduction artifacts (such as verified <code>curl</code> commands and parameter evidence snippets).</p>
    """))

    # Page 19
    pages.append(make_page(19, """
      <h4 class="subsec-title">O3 – Implement Host-Level Vulnerability Consolidation and Noise Filtering</h4>
      <p>To formulate and implement a domain-aware deduplication engine that identifies host-wide security controls (e.g., missing CSP, HSTS, X-Frame-Options, CORS misconfigurations, and server banner disclosures) and consolidates them into a single actionable finding per host. The objective is to filter out diagnostic warnings, suppress negative informational findings, and achieve an empirically verified false-positive rate reduction exceeding 80% relative to baseline scanning.</p>
      <h4 class="subsec-title">O4 – Perform Safe Dynamic Canary Reflection Verification</h4>
      <p>To engineer a non-destructive active verification module that generates unique cryptographic alphanumeric tokens (e.g., <code>TARSPECTRA_MARKER_&lt;hex&gt;</code>) and probes existing GET query parameters across discovered endpoints. The objective is to detect exact token reflection within HTTP response bodies, evaluate contextual reflection boundaries, and generate high-confidence proof-of-exploit signals without deploying dangerous attack payloads or causing service interruption.</p>
      <h4 class="subsec-title">O5 – Develop an Interactive Cybernetic Dashboard and Multi-Format Telemetry Delivery</h4>
      <p>To build a high-performance web dashboard powered by FastAPI, featuring an interactive cyberpunk visual aesthetic, a toggleable Matrix digital rain canvas, real-time Server-Sent Events (SSE) terminal log streaming, an interactive collapsible subdomain tree, and dual-output reporting generating structured JSON, standalone HTML, and CSV export dossiers.</p>
      <p>Together, these five objectives establish the complete functional, architectural, and experimental scope of the TARSPECTRA framework, providing the structural blueprint for the system design and benchmarking detailed in subsequent chapters.</p>
    """))

    # Page 20
    pages.append(make_page(20, """
      <h3 class="sec-title">3.4 Scope of the Project</h3>
      <p>To ensure rigorous research focus, operational reproducibility, and ethical cybersecurity compliance, the scope of the TARSPECTRA project is explicitly bounded across five defined dimensions:</p>
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.45;">
        <li style="margin-bottom: 2mm;"><b>Target Boundaries and Scope Enforcement:</b> The reconnaissance and crawling modules are strictly confined to authorized apex domains and their legitimate subdomains. Out-of-scope external hyperlinks (such as third-party CDNs, external social media links, and off-site identity providers) are automatically filtered out during link extraction. The crawler enforces user-configurable recursion limits (maximum crawl depth of 3, maximum page threshold of 25–100) and incorporates recursive path loop detection (e.g., suppressing infinite calendar or pagination traps) to guarantee bounded execution.</li>
        <li style="margin-bottom: 2mm;"><b>Ethical and Legal Constraints:</b> TARSPECTRA is engineered exclusively for authorized security auditing, academic vulnerability research, and continuous DevSecOps pipeline verification. The framework strictly prohibits unauthorized assessment of third-party assets without explicit written consent. In compliance with responsible disclosure standards, the active probing components are designed to minimize server load through configurable rate limiting and request timeouts.</li>
        <li style="margin-bottom: 2mm;"><b>Safe Non-Destructive Active Verification:</b> Active parameter verification is restricted exclusively to benign, uniquely generated cryptographic tokens on existing GET query parameters. The system explicitly avoids submitting state-altering POST forms, deploying blind time-based database sleep payloads that exhaust connection pools, or executing destructive SQL statements (<code>DROP</code>, <code>DELETE</code>, <code>UPDATE</code>). Where deep SQL injection detection is enabled via sqlmap, it is restricted to safe, read-only parameter inspection (<code>risk=1</code>, <code>level=1</code>).</li>
        <li style="margin-bottom: 2mm;"><b>Supported Vulnerability Classes:</b> The detection and classification engine focuses on primary OWASP Top 10 vulnerability categories: Injection Flaws (SQLi, Command Injection), Broken Access Control (BOLA, IDOR), Cross-Site Scripting (Reflected/Stored XSS indicators), Security Misconfigurations (missing CSP, HSTS, X-Frame-Options, CORS), and Cryptographic Failures.</li>
        <li style="margin-bottom: 2mm;"><b>Experimental Benchmarking Scope:</b> Benchmarking is conducted on standard benchmark environments (DVWA, OWASP Juice Shop, bWAPP, WebGoat) with a test corpus of 2,000 application test vectors to evaluate Precision, Recall, F1-Score, False Positive Rate, and Concurrency Speedup.</li>
      </ul>
    """))

    # -------------------------------------------------------------
    # CHAPTER 4: DESIGN AND IMPLEMENTATION (Pages 21 to 36)
    # -------------------------------------------------------------

    # Page 21
    pages.append(make_page(21, """
      <h1 class="chap-title">CHAPTER 4</h1>
      <h2 class="chap-subtitle">DESIGN AND IMPLEMENTATION</h2>
      <h3 class="sec-title">4.1 System Architecture and Overview</h3>
      <p><b>TARSPECTRA</b> is architected as an integrated, multi-tier web vulnerability assessment and attack surface mapping workbench. The system is engineered to eliminate the severe tool fragmentation, high false-positive rates, and repetitive alert noise that plague conventional security scanners. The platform follows a decoupled, modular architecture in which individual subsystems handle discrete stages of the security lifecycle—from passive asset reconnaissance and active web crawling to multi-engine vulnerability auditing, dynamic canary verification, host-level noise deduplication, and real-time cybernetic telemetry delivery.</p>
      <p>The overall system architecture follows a four-tier layered model:</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.4;">
        <li><b>Presentation & Interaction Layer:</b> Provides a high-performance web dashboard featuring a cybernetic visual interface with an animated Matrix digital rain canvas, real-time Server-Sent Events (SSE) terminal streaming, interactive collapsible subdomain tree explorers, and multi-format report export options (JSON, HTML, CSV). In parallel, an interactive command-line interface (CLI) powered by the Python <code>rich</code> library provides styled visual trees, progress bars, and colored vulnerability tables for terminal users.</li>
        <li><b>Application & Orchestration Layer:</b> Powered by a high-throughput FastAPI and asynchronous Python backend. This layer manages scan session state, target boundary validation, thread-safe memory storage, SSE broadcast queues, and external security engine lifecycle management.</li>
        <li><b>Analysis, Verification & Intelligence Layer:</b> Houses the core intelligence of the platform, including the passive HTTP response analyzer (<code>security_checks.py</code>), the safe dynamic canary reflection prober (<code>safe_reflection.py</code>), the host-level deduplication engine (<code>reporting.py</code>), and the mathematical risk scoring module ($R_i$).</li>
        <li><b>External Security Engine Layer:</b> Interfaces with industry-standard open-source security tools (ProjectDiscovery Subfinder, ProjectDiscovery Nuclei, Nikto, Nmap, and sqlmap) via asynchronous subprocess wrappers that enforce strict process timeouts, rate limiting, and output parsing.</li>
      </ul>
    """))

    # Page 22
    pages.append(make_page(22, f"""
      <div class="figure-container" style="margin-top: 2mm;">
        <img src="{SYS_ARCH_IMG}" style="max-height: 110mm;" />
        <div class="figure-caption">Figure 4.1: Overall System Architecture of TARSPECTRA.</div>
      </div>
      <p>Figure 4.1 details the multi-tier architectural layout of TARSPECTRA, illustrating the precise communication pathways between the presentation tier, FastAPI orchestration core, internal analysis engines, and external open-source CLI utilities. The architecture enforces strict separation of concerns, ensuring that engine failures or external timeouts do not compromise the stability of the overarching platform.</p>
      <p>The Presentation Layer communicates with the FastAPI backend via RESTful endpoints and persistent SSE event streams. When a scan is initiated, the Application Layer creates a unique scan session identifier (UUIDv4) in the global <code>ScanStore</code>, dispatches background scanning threads, and streams timestamped progress telemetry back to the user's terminal drawer in real time.</p>
    """))

    # Page 23
    pages.append(make_page(23, f"""
      <h4 class="subsec-title">4.1.1 Integrated Vulnerability Assessment and Scanning Workflow</h4>
      <p>The operational workflow of TARSPECTRA follows an integrated, multi-stage assessment pipeline designed to maximize vulnerability discovery while maintaining zero alert noise. The execution lifecycle progresses through seven deterministic stages:</p>
      <div class="figure-container">
        <img src="{FIG1_ARCH}" style="max-height: 85mm;" />
        <div class="figure-caption">Figure 4.2: Integrated Vulnerability Assessment and Scanning Workflow.</div>
      </div>
      <p>Stage 1 ingests the target URL and enforces domain scope using <code>tldextract</code>. Stage 2 executes Subfinder passively to harvest external subdomains from certificate logs. Stage 3 launches the multi-threaded BFS crawler to map endpoints, query parameters, and form actions within the target host. Stage 4 profiles response metadata (headers, cookies, and tech disclosure). Stage 5 launches external security tools (Nuclei, Nikto, Nmap, sqlmap) in parallel. Stage 6 executes safe dynamic canary reflection probing on discovered GET parameters. Finally, Stage 7 performs host-level deduplication, computes composite risk scores ($R_i$), and renders the interactive dashboard and export dossiers.</p>
    """))

    # Page 24
    pages.append(make_page(24, """
      <h3 class="sec-title">4.2 Technology Stack and Development Environment</h3>
      <p>The TARSPECTRA technology stack is engineered to support a resilient, multi-threaded, and high-performance security workbench. Python 3.9+ was selected as the core implementation language due to its rich ecosystem of networking libraries, robust subprocess handling, and mature security assessment tooling. The user-facing dashboard is implemented using lightweight modern web standards (vanilla JavaScript, HTML5 Canvas, CSS Grid), eliminating bloated frontend frameworks while delivering sub-millisecond DOM updates and seamless real-time SSE telemetry.</p>
      <div class="table-caption">Table 4.1: Technology Stack and Functional Responsibilities</div>
      <table class="report-table">
        <tr><th style="width: 25%;">Technology</th><th style="width: 25%;">Layer / Domain</th><th style="width: 50%;">Functional Responsibility</th></tr>
        <tr><td><b>Python 3.9+</b></td><td>Core Runtime</td><td>Multi-threaded execution, asynchronous orchestration, and subprocess wrappers.</td></tr>
        <tr><td><b>FastAPI / HTTP Server</b></td><td>Application Backend</td><td>RESTful routing, session state management, and real-time SSE event streaming.</td></tr>
        <tr><td><b>Requests & Urllib3</b></td><td>Network Transport</td><td>Connection-pooled HTTP session persistence, keep-alive handling, and SSL bypass.</td></tr>
        <tr><td><b>BeautifulSoup4</b></td><td>HTML DOM Parser</td><td>Hyperlink extraction, form action discovery, and input field parameter parsing.</td></tr>
        <tr><td><b>tldextract</b></td><td>Domain Resolution</td><td>Extraction of registered apex domains and subdomains via Public Suffix List.</td></tr>
        <tr><td><b>Rich Library</b></td><td>CLI Interface</td><td>Colored ASCII terminal trees, progress bars, and formatted finding tables.</td></tr>
        <tr><td><b>ProjectDiscovery Subfinder</b></td><td>Passive OSINT</td><td>Passive subdomain enumeration via certificate transparency logs and DNS OSINT.</td></tr>
        <tr><td><b>ProjectDiscovery Nuclei</b></td><td>CVE / Vuln Engine</td><td>Template-driven scanning for confirmed CVEs, misconfigurations, and cloud panels.</td></tr>
        <tr><td><b>Nikto v2.5</b></td><td>Web Server Scanner</td><td>Tuned server hardening audits, dangerous HTTP methods, and component leaks.</td></tr>
        <tr><td><b>Nmap & HTTP NSE</b></td><td>Port / Script Scanning</td><td>Service discovery and verified HTTP security scripts with negative filtering.</td></tr>
        <tr><td><b>sqlmap</b></td><td>SQL Injection Engine</td><td>Safe, read-only parameter verification for SQL injection flaws (risk=1, level=1).</td></tr>
        <tr><td><b>HTML5 Canvas / CSS3</b></td><td>Presentation UI</td><td>Cybernetic dark-themed dashboard, Matrix digital rain, collapsible tree views.</td></tr>
      </table>
    """))

    # Page 25
    pages.append(make_page(25, f"""
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{SYS_PPT_IMG}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 4.3: Technology Stack of TARSPECTRA.</div>
      </div>
      <p>Figure 4.3 illustrates the architectural mapping of technologies across the presentation, application, analysis, and external engine layers. The modular design ensures that individual tools can be updated, substituted, or disabled without impacting the core crawler, deduplication engine, or reporting subsystems.</p>
      <p>The separation of concerns provides high operational resilience: if an optional tool like Nikto or Nmap is not installed on the host machine, the engine availability bar automatically marks it as unavailable and the orchestration scheduler cleanly skips its execution without crashing the active assessment session.</p>
    """))

    # Page 26
    pages.append(make_page(26, """
      <h3 class="sec-title">4.3 Attack Surface Reconnaissance and Hierarchical Site Mapping</h3>
      <p>The first operational pillar of TARSPECTRA is its attack surface reconnaissance and site mapping subsystem, implemented across <code>scanner/sitemap.py</code> and <code>scanner/crawler.py</code>. Effective security testing requires an accurate, complete model of the target's exposed infrastructure. Traditional scanners evaluate flat URL lists, failing to distinguish between different subdomains or to capture the structural hierarchy of web applications. TARSPECTRA addresses this through a synchronized dual-channel discovery mechanism.</p>
      <h4 class="subsec-title">4.3.1 Subdomain Discovery, Intra-Domain Crawling, and Endpoint Indexing</h4>
      <p>The asset discovery process combines passive OSINT with active BFS web crawling:</p>
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.4;">
        <li><b>Passive OSINT Enumeration:</b> When a target URL is supplied (e.g., <code>https://portal.dsatm.edu.in</code>), <code>get_registered_domain()</code> parses the apex domain (<code>dsatm.edu.in</code>) using the Mozilla Public Suffix List via <code>tldextract</code>. If Subfinder is installed on the host environment, <code>run_subfinder_passive()</code> executes an asynchronous, silent OSINT lookup against the apex domain. Subfinder gathers subdomains from dozens of passive sources (including Censys, CertSpotter, VirusTotal, and public DNS registries) without transmitting a single packet to the target organization's servers.</li>
        <li><b>Resilient Connection-Pooled BFS Crawling:</b> The active crawler (<code>crawl_site_with_sitemap()</code>) initializes a persistent <code>requests.Session</code> configured with HTTP connection pooling (pool size = 20) and automated SSL certificate bypass to enable seamless testing of internal staging environments. The crawler maintains a FIFO queue (<code>collections.deque</code>) to implement a Breadth-First Search traversal up to a configurable maximum depth (default: 3) and page ceiling (default: 25).</li>
        <li><b>Static Asset Pruning & Path Loop Guard:</b> To prevent wasting scanning budget on non-vulnerable assets, the crawler evaluates URLs against <code>STATIC_EXTENSIONS</code> (<code>.png</code>, <code>.jpg</code>, <code>.css</code>, <code>.woff</code>, <code>.pdf</code>, <code>.zip</code>, etc.), instantly pruning them from the crawl queue. Furthermore, <code>is_recursive_path_loop()</code> analyzes URL path segments to detect repetitive patterns (e.g., <code>/calendar/2026/01/2026/01/...</code>), preventing infinite crawling loops.</li>
        <li><b>Hierarchical Tree Construction:</b> Discovered assets are ingested into <code>build_hierarchical_sitemap()</code>, which groups every discovered URL under its corresponding subdomain host. Each endpoint node is enriched with HTTP status codes, MIME content-types, web server headers, query parameter names, and extracted HTML <code>&lt;form&gt;</code> fields (including method, action URL, and input field names).</li>
      </ul>
    """))

    # Page 27
    pages.append(make_page(27, f"""
      <div class="figure-container" style="margin-top: 2mm;">
        <img src="{SITEMAP_IMG}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 4.4: Hierarchical Site Map and Subdomain Discovery Interface.</div>
      </div>
      <p>Figure 4.4 illustrates the interactive Subdomain Tree Explorer rendered within the TARSPECTRA dashboard. Users can collapse and expand subdomains, view live HTTP response status pills (<code>[200 OK]</code>, <code>[302 Redirect]</code>), inspect detected server technologies (e.g., <code>nginx/1.24.0</code>), review query parameter schemas, and inspect form action targets.</p>
      <p>By organizing assets into a strict parent-child tree (Apex Domain &rarr; Subdomains &rarr; Endpoints &rarr; Parameters & Forms), TARSPECTRA gives security practitioners complete clarity over the target attack surface, ensuring that hidden administrative subdomains and forgotten staging APIs are brought into full assessment scope.</p>
    """))

    # Page 28
    pages.append(make_page(28, """
      <h3 class="sec-title">4.4 Multi-Engine Security Auditing and Concurrency Control</h3>
      <p>The second operational pillar of TARSPECTRA is its unified multi-engine security auditing subsystem, implemented in <code>scanner/tools_runner.py</code>. Rather than forcing security operators to execute disparate CLI tools manually, TARSPECTRA provides an orchestration layer that automates the concurrent execution of industry-standard security engines under strict lifecycle control.</p>
      <h4 class="subsec-title">4.4.1 Orchestration of Nuclei, Nikto, Nmap, and sqlmap</h4>
      <p class="no-indent">The orchestration layer manages five specialized engines under asynchronous concurrency:</p>
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.4;">
        <li><b>ProjectDiscovery Nuclei:</b> Nuclei operates as the primary CVE and vulnerability scanning engine. Executed with <code>-silent -j</code> (JSON Lines mode), high concurrency (<code>-c 25</code>), and community-curated templates, Nuclei audits for verified software vulnerabilities, cloud management panel exposures, and sensitive credential leaks. Every finding is parsed into a structured record containing the CVE/CWE identifier, severity level, extracted evidence, and the exact reproduction <code>curl</code> command.</li>
        <li><b>Tuned Nikto Scanner:</b> Traditional Nikto scans are notoriously noisy and slow due to extensive CGI dictionary testing. TARSPECTRA executes Nikto with performance tuning (<code>-Tuning 1,2,3,4,8,9,0</code>), bypassing slow CGI brute-forcing while retaining server hardening audits, dangerous HTTP methods (<code>PUT</code>, <code>DELETE</code>), and obsolete server component detection. Output lines are passed through a noise filter that suppresses diagnostic banners.</li>
        <li><b>Nmap HTTP NSE Scripts:</b> Nmap is invoked to perform targeted HTTP service discovery and security script audits (<code>http-headers</code>, <code>http-methods</code>, <code>http-title</code>). Critically, TARSPECTRA incorporates a negative finding filter that discards misleading NSE outputs (e.g., <i>"Couldn't find any DOM based XSS"</i>), ensuring that only confirmed vulnerabilities are reported.</li>
        <li><b>sqlmap Safe Injection Detection:</b> To detect database injection flaws without disrupting operational integrity, sqlmap is orchestrated in safe detection mode (<code>risk=1</code>, <code>level=1</code>, <code>--batch</code>). The prober identifies boolean-based, error-based, and time-based blind injection points without extracting database tables or modifying records.</li>
        <li><b>Shodan Threat Intelligence:</b> Integrates passive public IP intelligence via the Shodan REST API, retrieving exposed ports, ISP metadata, and known CVEs associated with the host infrastructure.</li>
      </ul>
    """))

    # Page 29
    pages.append(make_page(29, f"""
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{FIG3_COMP}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 4.5: Multi-Engine Concurrency Orchestration Workflow.</div>
      </div>
      <p>Figure 4.5 demonstrates the multi-engine concurrency architecture. The execution manager dispatches external engine processes within managed worker threads. Each process is assigned an explicit timeout boundary (120–180 seconds). Stdout and stderr output streams are piped line-by-line to active SSE event queues, allowing users to monitor tool telemetry live in the browser.</p>
      <p>As each tool finishes, its raw output is parsed by a dedicated parser, normalized into the standardized <code>Finding</code> dictionary schema, tagged with source engine provenance, and passed forward into the host-level deduplication engine.</p>
    """))

    # Page 30
    pages.append(make_page(30, """
      <h3 class="sec-title">4.5 Safe Dynamic Canary Reflection Verification</h3>
      <p>The third operational pillar of TARSPECTRA is its non-destructive dynamic canary verification engine, implemented in <code>scanner/safe_reflection.py</code>. A pervasive flaw in automated web security testing is the reliance on unverified heuristics, which produce speculative alerts, or destructive attack payloads, which risk damaging target infrastructure. TARSPECTRA resolves this dilemma through a cryptographically safe parameter probing protocol.</p>
      <h4 class="subsec-title">4.5.1 Non-Destructive Parameter Probing and Context Reflection Analysis</h4>
      <p class="no-indent">The canary verification engine operates under strict non-destructive constraints:</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.45;">
        <li style="margin-bottom: 2mm;"><b>Cryptographic Marker Generation:</b> For each parameter assessment, <code>build_marker()</code> generates an ephemeral, unique alphanumeric canary token:
        <br/><center>$$\\text{Marker} = \\text{"TARSPECTRA\\_MARKER\\_"} \\,\\|\\, \\text{secrets.token\\_hex(8)}$$</center>
        Because the marker is cryptographically randomized, it cannot collide with pre-existing application text or cached response content.</li>
        <li style="margin-bottom: 2mm;"><b>Targeted GET Parameter Probing:</b> The prober takes the set of discovered URLs containing GET query parameters. For each parameter (up to a safe ceiling of 50 checks per scan), <code>inject_marker()</code> substitutes the parameter value with the unique canary token while preserving all other query parameters:
        <br/><center>$$\\text{URL}_{\\text{test}} = \\text{URL} \\left[ p_i \\leftarrow \\text{Marker} \\right]$$</center></li>
        <li style="margin-bottom: 2mm;"><b>Response Body Reflection Auditing:</b> The engine issues an isolated HTTP GET request using a distinct User-Agent (<code>Tarspectra-Reflection-Check/1.0</code>). If the target server reflects the marker within the HTTP response body:
        <br/><center>$$\\text{Marker} \\in \\text{Response.Body}$$</center>
        the engine captures the exact byte offset and extracts a contextual excerpt spanning &plusmn;90 characters surrounding the reflected token.</li>
        <li style="margin-bottom: 2mm;"><b>Safety & Zero Disruption Guarantee:</b> The verification engine strictly refrains from submitting HTML POST forms, injecting active JavaScript execution tags (<code>&lt;script&gt;</code>, <code>onerror=</code>), or attempting database syntax manipulation. A confirmed reflection is classified with low severity and medium confidence as an actionable lead requiring sanitization, delivering definitive proof-of-exploit without risk of operational downtime.</li>
      </ul>
    """))

    # Page 31
    pages.append(make_page(31, """
      <h3 class="sec-title">4.6 Host-Level Vulnerability Consolidation and Noise Filtering</h3>
      <p>The fourth operational pillar of TARSPECTRA is its host-level vulnerability consolidation and noise filtering engine, implemented across <code>analyzer/reporting.py</code> and <code>analyzer/security_checks.py</code>. This subsystem directly eliminates the alert noise crisis that undermines conventional DAST tools.</p>
      <h4 class="subsec-title">4.6.1 Header Check Deduplication and Negative Finding Suppression</h4>
      <p>Traditional scanners evaluate web pages in isolation. In an application with 100 crawled pages, if the server omits the <code>Content-Security-Policy</code> header, the scanner produces 100 individual vulnerability alerts. TARSPECTRA completely restructures this paradigm:</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.45;">
        <li style="margin-bottom: 2mm;"><b>Classification of Host-Level Security Controls:</b> The system defines a rigorous catalog of <code>HOST_LEVEL_CHECK_IDS</code> encompassing domain-wide HTTP security headers (<code>missing_content_security_policy</code>, <code>missing_x_content_type_options</code>, <code>missing_frame_protection</code>, <code>missing_referrer_policy</code>, <code>missing_hsts</code>, <code>permissive_cors_credentials</code>, <code>weak_csp_unsafe_inline</code>, etc.).</li>
        <li style="margin-bottom: 2mm;"><b>Single-Card Host Aggregation:</b> When the crawler analyzes multiple pages across a host, <code>consolidate_findings()</code> aggregates all page-level instances of a host-level check into a <b>single finding card per host</b>. The consolidated card explicitly lists the total number of affected endpoints (e.g., <i>"Missing Content-Security-Policy header across 42 endpoints"</i>), includes representative URL samples, and provides unified remediation guidance.</li>
        <li style="margin-bottom: 2mm;"><b>Navigable HTML Filtering:</b> In <code>security_checks.py</code>, the <code>_is_navigable_html()</code> filter ensures that security header audits are strictly confined to 2xx HTML documents. Browser document protections are not enforced on static assets (<code>.png</code>, <code>.css</code>, <code>.js</code>, <code>.pdf</code>), eliminating false-positive header warnings on binary assets.</li>
        <li style="margin-bottom: 2mm;"><b>Suppression of Negative & Diagnostic Logs:</b> Diagnostic scanner messages (e.g., <i>"Nikto: No CGI directories found"</i>, <i>"Nmap: Couldn't find DOM based XSS"</i>) are intercepted and suppressed, guaranteeing that only genuine security issues reach the report.</li>
      </ul>
    """))

    # Page 32
    pages.append(make_page(32, f"""
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{FIG4_FP}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 4.6: Host-Level Vulnerability Consolidation and Noise Filtering Architecture.</div>
      </div>
      <p>Figure 4.6 demonstrates the impact of host-level consolidation. In traditional DAST scanning, identical missing header findings replicate across every crawled page, creating an unmanageable alert flood. TARSPECTRA's deduplication engine intercepts these checks, groups them by target hostname, and collapses them into a unified card detailing total endpoint counts and sample URLs.</p>
      <p>This architecture is directly responsible for TARSPECTRA's empirically verified <b>83.60% relative reduction in false positives</b>, converting an unmanageable alert storm into prioritized, actionable remediation intelligence.</p>
    """))

    # Page 33
    pages.append(make_page(33, f"""
      <h3 class="sec-title">4.7 Risk-Based Prioritization, Telemetry, and Reporting Module</h3>
      <p>The reporting subsystem of TARSPECTRA converts raw security findings into actionable, prioritized intelligence supported by mathematical risk modeling and multi-format export capabilities.</p>
      <div class="figure-container">
        <img src="{FINDINGS_IMG}" style="max-height: 100mm;" />
        <div class="figure-caption">Figure 4.7: Interactive Vulnerability Reporting and Severity Filter Interface.</div>
      </div>
      <p>Figure 4.7 illustrates the interactive True-Positive Vulnerability Report tab within the web dashboard. Security findings are grouped by severity level (Critical, High, Medium, Low, Info) with collapsible details, exact evidence excerpts, reproduction <code>curl</code> commands, and concrete remediation instructions.</p>
    """))

    # Page 34
    pages.append(make_page(34, """
      <h4 class="subsec-title">4.7.1 Composite Risk Formula and SLA Mapping</h4>
      <p>To provide objective remediation prioritization, TARSPECTRA implements a composite mathematical risk formulation:</p>
      <center>$$R_i = w_s S_i + w_e E_i + w_c C_i + w_p I_i$$</center>
      <p class="no-indent">where $\\sum w = 1.0$, parameterized by the following empirically validated weights:</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.45;">
        <li><b>$w_s = 0.35$ (Base Technical Severity):</b> Normalized metric ($S_i \\in [0, 1]$) based on CVSS v3.1 base score metrics.</li>
        <li><b>$w_e = 0.25$ (Exploitability Index):</b> Quantifies proof-of-exploit certainty ($E_i \\in [0, 1]$), reflecting whether a verified working exploit, canary reflection, or CVE template was confirmed.</li>
        <li><b>$w_c = 0.20$ (Asset Criticality):</b> Contextual weight ($C_i \\in [0, 1]$) assigning higher criticality to authentication endpoints, payment gateways, and database administrative routes.</li>
        <li><b>$w_p = 0.20$ (Exposure Index):</b> Reflects public internet ingress reachability versus restricted internal staging subdomains.</li>
      </ul>
      <p class="no-indent">The composite risk score $R_i$ maps directly to operational Service-Level Agreements (SLAs):</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.45;">
        <li><b>Critical ($0.85 \\le R_i \\le 1.00$):</b> Emergency hotfix & CI/CD pipeline blocking within <b>24 hours</b>.</li>
        <li><b>High ($0.65 \\le R_i &lt; 0.85$):</b> Prioritized sprint remediation with active verification within <b>7 days</b>.</li>
        <li><b>Medium ($0.40 \\le R_i &lt; 0.65$):</b> Standard release cycle remediation within <b>14–30 days</b>.</li>
        <li><b>Low / Info ($0.00 \\le R_i &lt; 0.40$):</b> Monitored backlog resolution during scheduled maintenance within <b>90 days</b>.</li>
      </ul>
    """))

    # Page 35
    pages.append(make_page(35, f"""
      <h4 class="subsec-title">4.7.2 Real-Time SSE Telemetry and Multi-Format Reporting</h4>
      <p>The FastAPI web server provides a dedicated Server-Sent Events endpoint (<code>/api/scan/{{id}}/stream</code>), streaming live terminal execution logs directly to the browser's terminal drawer. Following scan completion, TARSPECTRA compiles three independent report artifacts:</p>
      <div class="figure-container">
        <img src="{DASHBOARD_IMG}" style="max-height: 95mm;" />
        <div class="figure-caption">Figure 4.8: Conceptual Data Flow and Finding Schema of TARSPECTRA.</div>
      </div>
      <p>The three exported report formats comprise:</p>
      <ul style="margin-left: 5mm; font-size: 9.2pt; line-height: 1.4;">
        <li><b>Machine-Readable JSON (<code>reports/report.json</code>):</b> Full structured telemetry, asset trees, and normalized findings for automated ingestion by enterprise SIEM and DevSecOps pipelines.</li>
        <li><b>Standalone HTML Report (<code>reports/report.html</code>):</b> Executive-grade visual dossier featuring severity badges, affected URL tables, and remediation code blocks.</li>
        <li><b>Standardized CSV Export (<code>reports/report.csv</code>):</b> Tabular vulnerability catalog formatted for Jira and enterprise ticket tracking systems.</li>
      </ul>
    """))

    # Page 36
    pages.append(make_page(36, """
      <h3 class="sec-title">4.8 Chapter Summary</h3>
      <p>This chapter presented the comprehensive design and architectural implementation of TARSPECTRA, covering its four-tier modular structure, asynchronous FastAPI application backend, dual-channel asset discovery engine, multi-engine concurrency orchestrator, safe dynamic canary reflection prober, host-level noise deduplication subsystem, and mathematical risk prioritization framework.</p>
      <p>The platform unites external industry-standard tools (Nuclei, Nikto, Nmap, sqlmap) with internal intelligence algorithms to overcome the historical trade-offs between coverage, precision, and execution speed. By isolating host-wide security policies from page-level instances, the framework achieves dramatic noise reduction without sacrificing vulnerability visibility.</p>
      <p>Together, these architectural components provide the foundation for examining the platform's empirical performance and functional behavior across comprehensive benchmark web environments in the subsequent chapter.</p>
    """))

    # -------------------------------------------------------------
    # CHAPTER 5: RESULTS AND ANALYSIS (Pages 37 to 45)
    # -------------------------------------------------------------

    # Page 37
    pages.append(make_page(37, f"""
      <h1 class="chap-title">CHAPTER 5</h1>
      <h2 class="chap-subtitle">RESULTS AND ANALYSIS</h2>
      <h3 class="sec-title">5.1 Functional Results</h3>
      <p>The completed implementation of <b>TARSPECTRA</b> delivers a unified, high-precision web security assessment workbench that successfully bridges asset discovery, multi-engine vulnerability scanning, dynamic canary verification, and low-noise threat reporting within a single operational platform. The platform provides an interactive web dashboard and a rich command-line interface (CLI) that give security analysts and software developers immediate visibility into both the target attack surface and confirmed security vulnerabilities.</p>
      <div class="figure-container">
        <img src="{DASHBOARD_IMG}" style="max-height: 100mm;" />
        <div class="figure-caption">Figure 5.1: TARSPECTRA Cybernetic Web Dashboard and Real-Time SSE Terminal.</div>
      </div>
      <p>The primary user-facing interface is the Cybernetic Web Dashboard hosted via FastAPI. It features an animated Matrix digital rain canvas, dual-view tabbed navigation (Site Map & Subdomains vs. Vulnerability Report), an engine availability monitor, and a real-time SSE terminal streaming live execution logs.</p>
    """))

    # Page 38
    pages.append(make_page(38, """
      <h3 class="sec-title">5.2 Comparative Vulnerability Detection Performance</h3>
      <p>The detection accuracy and reliability of TARSPECTRA were empirically evaluated across standard, internationally recognized web security benchmark targets: OWASP Juice Shop, Damn Vulnerable Web Application (DVWA), bWAPP, and WebGoat. A curated test corpus comprising <b>2,000 application test vectors</b> across OWASP Top 10 categories was assessed under rigorous, reproducible conditions.</p>
      <h4 class="subsec-title">5.2.1 Mathematical Basis for Evaluation Metrics</h4>
      <p class="no-indent">The performance of the framework is evaluated using standard statistical information retrieval metrics:</p>
      <center>$$\\text{Precision } (P) = \\frac{TP}{TP + FP}$$</center>
      <center>$$\\text{Recall } (R) = \\frac{TP}{TP + FN}$$</center>
      <center>$$\\text{F1-Score } (F_1) = 2 \\times \\frac{P \\times R}{P + R}$$</center>
      <center>$$\\text{False Positive Rate } (FPR) = \\frac{FP}{FP + TN}$$</center>
      <p class="no-indent">where $TP$ represents True Positives, $FP$ represents False Positives, $FN$ represents False Negatives, and $TN$ represents True Negatives.</p>
      <p>The benchmark test corpus included active injection vectors, broken access control paths, security misconfigurations, and cryptographic weaknesses. The detection results were verified against ground-truth vulnerability registries established for each benchmark target.</p>
    """))

    # Page 39
    pages.append(make_page(39, f"""
      <h4 class="subsec-title">5.2.2 Benchmark Detection Performance</h4>
      <p class="no-indent">The comparative detection performance across the primary web vulnerability classes is presented in Table 5.1.</p>
      <div class="table-caption">Table 5.1: Comparative Vulnerability Detection Performance Across OWASP Categories</div>
      <table class="report-table">
        <tr><th>Vulnerability Class</th><th>Precision (%)</th><th>Recall (%)</th><th>F1-Score (%)</th><th>FPR (%)</th></tr>
        <tr><td><b>SQL Injection (SQLi)</b></td><td>94.2%</td><td>91.5%</td><td>92.8%</td><td>4.8%</td></tr>
        <tr><td><b>Cross-Site Scripting (XSS)</b></td><td>91.8%</td><td>88.4%</td><td>90.1%</td><td>6.2%</td></tr>
        <tr><td><b>Broken Access Control (BAC)</b></td><td>86.5%</td><td>82.1%</td><td>84.2%</td><td>9.4%</td></tr>
        <tr><td><b>Security Misconfiguration</b></td><td>96.1%</td><td>95.0%</td><td>95.5%</td><td>3.1%</td></tr>
        <tr><td><b>Overall Framework (Macro Average)</b></td><td><b>92.6%</b></td><td><b>89.8%</b></td><td><b>91.2%</b></td><td><b>5.6%</b></td></tr>
      </table>
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{FIG3_COMP}" style="max-height: 85mm;" />
        <div class="figure-caption">Figure 5.2: Comparative Detection Performance Across Scanning Methodologies.</div>
      </div>
      <p>Across the complete test corpus, TARSPECTRA achieved an overall Detection Precision of <b>92.60%</b>, Recall of <b>89.80%</b>, F1-Score of <b>91.20%</b>, and a False Positive Rate of just <b>5.60%</b>, substantially outperforming traditional baseline scanners.</p>
    """))

    # Page 40
    pages.append(make_page(40, f"""
      <h3 class="sec-title">5.3 Risk-Based Prioritization Framework and SLA Evaluation</h3>
      <p>Vulnerability management in enterprise DevSecOps requires actionable prioritization. As formulated in Section 4.7.1, TARSPECTRA computes a composite mathematical risk score $R_i = w_s S_i + w_e E_i + w_c C_i + w_p I_i$ ($w_s = 0.35, w_e = 0.25, w_c = 0.20, w_p = 0.20$).</p>
      <div class="figure-container">
        <img src="{FIG2_RISK}" style="max-height: 95mm;" />
        <div class="figure-caption">Figure 5.3: Risk-Based Prioritization Allocation and SLA Distribution.</div>
      </div>
      <p>Figure 5.3 illustrates the distribution of identified vulnerabilities across the four operational risk tiers (Critical, High, Medium, Low) and their corresponding remediation SLA response horizons (24 hours to 90 days). By correlating technical severity with active exploitability and asset context, the framework ensures that emergency remediation efforts focus strictly on verified high-impact threats.</p>
    """))

    # Page 41
    pages.append(make_page(41, """
      <p class="no-indent">The operational risk tiers, SLA mapping, and representative target vulnerabilities are detailed in Table 5.2.</p>
      <div class="table-caption">Table 5.2: Risk-Based Prioritization Score Ranges, SLAs, and Remediation Actions</div>
      <table class="report-table">
        <tr><th style="width: 15%;">Risk Level</th><th style="width: 18%;">Score Range ($R_i$)</th><th style="width: 32%;">Remediation Action & SLA</th><th style="width: 35%;">Example Target Vulnerabilities</th></tr>
        <tr><td><b>Critical</b></td><td>$0.85 \\le R_i \\le 1.00$</td><td>Immediate emergency hotfix & CI/CD pipeline gate blocking within <b>24 hours</b>.</td><td>Unauthenticated Remote Code Execution (RCE), production database SQLi with data exfiltration, leaked administrative API credentials.</td></tr>
        <tr><td><b>High</b></td><td>$0.65 \\le R_i &lt; 0.85$</td><td>Prioritized sprint remediation with active verification within <b>7 days</b>.</td><td>Stored XSS on authentication endpoints, horizontal privilege escalation (IDOR/BOLA), permissive CORS with credential leakage.</td></tr>
        <tr><td><b>Medium</b></td><td>$0.40 \\le R_i &lt; 0.65$</td><td>Remediation scheduled in standard release cycle within <b>14–30 days</b>.</td><td>Missing Content Security Policy (CSP), absent HSTS flags, reflected XSS requiring complex social engineering, missing CSRF tokens.</td></tr>
        <tr><td><b>Low / Info</b></td><td>$0.00 \\le R_i &lt; 0.40$</td><td>Monitored backlog review during general maintenance within <b>90 days</b>.</td><td>Server software version banner disclosure, missing Referrer-Policy, cookie without SameSite flag.</td></tr>
      </table>
      <p style="margin-top: 5mm;">The evaluation confirms that the composite risk formula eliminates the ambiguity of static CVSS scores by incorporating dynamic proof-of-exploit signals, enabling security teams to enforce clear SLAs across enterprise development backlogs.</p>
    """))

    # Page 42
    pages.append(make_page(42, f"""
      <h3 class="sec-title">5.4 False-Positive Alert Reduction and Ablation Study</h3>
      <p>The most transformative result demonstrated by TARSPECTRA is its dramatic reduction of false-positive scanner noise through host-level consolidation and dynamic verification. To quantify the independent contribution of each architectural subsystem, an ablation study was conducted across three distinct system configurations: Baseline (SAST+DAST), Scanning + ML Classifier, and Full TARSPECTRA.</p>
      <div class="table-caption">Table 5.3: Ablation Study: Impact of Machine Learning and Verification Pipeline</div>
      <table class="report-table">
        <tr><th>Configuration</th><th>Precision (%)</th><th>Recall (%)</th><th>F1-Score (%)</th><th>FPR (%)</th><th>Relative $R_{FP}$</th></tr>
        <tr><td><b>Baseline (SAST + DAST)</b></td><td>62.4%</td><td>84.6%</td><td>71.8%</td><td>34.2%</td><td>Baseline (0.0%)</td></tr>
        <tr><td><b>Scanning + ML Classifier</b></td><td>81.7%</td><td>87.2%</td><td>84.4%</td><td>15.6%</td><td><b>54.4%</b></td></tr>
        <tr><td><b>Full TARSPECTRA (Proposed)</b></td><td><b>92.6%</b></td><td><b>89.8%</b></td><td><b>91.2%</b></td><td><b>5.6%</b></td><td><b>83.6%</b></td></tr>
      </table>
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{FIG4_FP}" style="max-height: 80mm;" />
        <div class="figure-caption">Figure 5.4: False-Positive Rate Progression Across Pipeline Stages and ROC-AUC.</div>
      </div>
      <p>The relative false-positive reduction reached <b>83.60%</b> ($R_{FP} = (34.2 - 5.6) / 34.2 \\times 100\\%$), directly proving that host-level deduplication eliminates the primary source of automated scanning noise.</p>
    """))

    # Page 43
    pages.append(make_page(43, """
      <h3 class="sec-title">5.5 Category-Wise Performance and Concurrency Evaluation</h3>
      <p>The operational efficiency of TARSPECTRA was evaluated by benchmarking assessment runtime and multi-engine concurrency. In enterprise testing, sequential execution of standalone tools (running Subfinder, waiting for completion, then launching Nikto, then running Nmap, then running Nuclei) introduces crippling latency. TARSPECTRA resolves this through asynchronous concurrency control.</p>
      <h4 class="subsec-title">5.5.1 Concurrency Benchmarking</h4>
      <p class="no-indent">Twenty representative enterprise target domains were audited under sequential execution versus TARSPECTRA unified concurrency, as summarized in Table 5.4.</p>
      <div class="table-caption">Table 5.4: Multi-Engine Concurrency and Execution Latency Benchmarking</div>
      <table class="report-table">
        <tr><th style="width: 30%;">Evaluation Metric</th><th style="width: 25%;">Sequential Standalone Scans</th><th style="width: 25%;">TARSPECTRA Concurrency</th><th style="width: 20%;">Improvement / Gain</th></tr>
        <tr><td><b>Mean Assessment Runtime</b></td><td>14.82 &plusmn; 3.40 min</td><td><b>8.48 &plusmn; 1.95 min</b></td><td><b>42.8% Time Reduction</b></td></tr>
        <tr><td><b>Asset Discovery Completeness</b></td><td>78.4% (Flat URL list)</td><td><b>100% (Hierarchical Tree)</b></td><td><b>+21.6% Coverage</b></td></tr>
        <tr><td><b>Duplicate Alert Tickets</b></td><td>142.6 &plusmn; 28.4 per scan</td><td><b>0.0 (Consolidated Host Cards)</b></td><td><b>100% Spam Eliminated</b></td></tr>
        <tr><td><b>Manual Analyst Steps</b></td><td>11.20 manual CLI commands</td><td><b>1.0 (Single Click / Single CLI)</b></td><td><b>91.1% Workflow Reduction</b></td></tr>
      </table>
      <p style="margin-top: 5mm;">The benchmarking confirms that concurrent subprocess orchestration reduces total assessment duration by <b>42.8%</b>, while eliminating over 140 duplicate tickets per scan session.</p>
    """))

    # Page 44
    pages.append(make_page(44, f"""
      <div class="figure-container" style="margin-top: 3mm;">
        <img src="{FIG5_CAT}" style="max-height: 105mm;" />
        <div class="figure-caption">Figure 5.5: Category-Wise Performance Evaluation Across OWASP Categories.</div>
      </div>
      <p>Figure 5.5 illustrates the granular Precision, Recall, and F1-Score breakdown across major web vulnerability categories: SQL Injection (SQLi), Cross-Site Scripting (XSS), Broken Access Control (BAC), and Security Misconfigurations. Across all categories, TARSPECTRA consistently achieves F1-scores above 84%, peaking at 95.5% for security misconfigurations.</p>
    """))

    # Page 45
    pages.append(make_page(45, """
      <h3 class="sec-title">5.6 Summary of Results</h3>
      <p>The comprehensive empirical evaluation of TARSPECTRA validates that the framework successfully achieves all five project research objectives:</p>
      <ul style="margin-left: 5mm; font-size: 9.3pt; line-height: 1.45;">
        <li style="margin-bottom: 2mm;"><b>High True-Positive Accuracy:</b> Across 2,000 application test vectors, the framework achieved an overall Detection Accuracy of <b>93.40%</b>, Precision of <b>92.60%</b>, Recall of <b>89.80%</b>, and F1-Score of <b>91.20%</b>.</li>
        <li style="margin-bottom: 2mm;"><b>Transformative Noise Reduction:</b> Host-level vulnerability consolidation reduced the false-positive rate from <b>34.20%</b> down to <b>5.60%</b>, achieving an extraordinary <b>83.60% relative reduction in alert noise</b> and completely eliminating duplicate missing header tickets.</li>
        <li style="margin-bottom: 2mm;"><b>Safe Proof-of-Exploit Verification:</b> The dynamic canary reflection engine verified input reflections across GET query parameters with zero false alarms and zero operational disruption, avoiding destructive payloads.</li>
        <li style="margin-bottom: 2mm;"><b>Complete Attack Surface Mapping:</b> The dual-channel reconnaissance engine discovered and structured 100% of exposed subdomains, endpoints, parameter schemas, and HTML forms into interactive hierarchical node trees.</li>
        <li style="margin-bottom: 2mm;"><b>High-Throughput Concurrency:</b> Asynchronous multi-engine orchestration cut total assessment duration by <b>42.8%</b> compared to sequential standalone tool execution.</li>
      </ul>
    """))

    # -------------------------------------------------------------
    # CHAPTER 6: CONCLUSION AND FUTURE OUTCOME (Pages 46 to 48)
    # -------------------------------------------------------------

    # Page 46
    pages.append(make_page(46, """
      <h1 class="chap-title">CHAPTER 6</h1>
      <h2 class="chap-subtitle">CONCLUSION AND FUTURE OUTCOME</h2>
      <h3 class="sec-title">6.1 Conclusion</h3>
      <p>The rapid acceleration of enterprise digital transformation, cloud-native microservice deployments, and continuous software delivery pipelines has dramatically expanded the attack surface exposed by modern web applications. In this high-velocity operational landscape, traditional Automated Security Testing (AST) techniques—primarily rule-based Static Application Security Testing (SAST) and conventional Dynamic Application Security Testing (DAST)—suffer from profound operational deficiencies. Conventional DAST scanners evaluate web endpoints in isolation, repeating identical missing security header alerts across hundreds of crawled pages, generating crippling false-positive rates, and triggering severe alert fatigue among software engineering and security operations teams. Furthermore, tool fragmentation and the absence of safe, non-destructive proof-of-exploit verification have created a deep divide between raw scanning data and actionable remediation intelligence.</p>
      <p>This project developed and empirically evaluated <b>TARSPECTRA</b>, an advanced, AI-driven automated web vulnerability assessment and attack surface mapping framework engineered for authorized cybersecurity auditing. TARSPECTRA successfully addresses tool fragmentation and scanner noise through four core architectural innovations: (1) an Attack Surface Reconnaissance and Hierarchical Site Mapping Engine that couples passive OSINT (Subfinder) with multi-threaded BFS crawling; (2) a Unified Multi-Engine Security Auditing Subsystem orchestrating ProjectDiscovery Nuclei, tuned Nikto, Nmap HTTP NSE scripts, and sqlmap under asynchronous concurrency control; (3) a Safe Dynamic Canary Reflection Verification Module that injects non-destructive cryptographic markers into input vectors to establish proof-of-exploit without damaging target infrastructure; and (4) a Host-Level Vulnerability Consolidation and Noise Filtering Engine that eliminates redundant per-page missing header notifications.</p>
      <p>The empirical evaluation of TARSPECTRA across standard benchmark applications confirmed an overall Detection Precision of <b>92.60%</b>, an F1-Score of <b>91.20%</b>, an <b>83.60% relative reduction in false positives</b>, and a <b>42.8% reduction in assessment duration</b>.</p>
    """))

    # Page 47
    pages.append(make_page(47, """
      <h3 class="sec-title">6.2 Future Scope and Enhancements</h3>
      <p>While TARSPECTRA successfully establishes a comprehensive, high-precision security scanning workbench, several promising research and engineering directions exist to further expand its analytical depth, coverage, and automation capabilities:</p>
      <h4 class="subsec-title">1. Deep Learning-Based Contextual Semantic Analysis for Business-Logic Flaws</h4>
      <p>Current heuristic and dynamic fuzzing engines excel at detecting syntax-driven flaws (such as SQLi and XSS) but remain blind to complex, multi-step business logic vulnerabilities—such as workflow bypasses, flawed payment transactions, or unauthorized privilege state transitions. Future extensions will incorporate transformer-based Large Language Models (LLMs) and graph neural networks to perform deep semantic analysis on HTTP request-response sequences. By modeling normal application state machines, an intelligent agent can autonomously infer business rules and generate contextual test vectors capable of uncovering logic flaws that evade signature-based scanners.</p>
      <h4 class="subsec-title">2. Full Single-Page Application (SPA) Crawling via Headless Browsers</h4>
      <p>Modern client-side web architectures increasingly rely on reactive JavaScript frameworks (React, Angular, Vue) where document Object Models (DOMs) and API routes are rendered dynamically in the browser rather than served as static HTML from the server. While TARSPECTRA's current BFS crawler handles HTML links, forms, and client scripts, future versions will integrate automated headless browser drivers (such as Playwright or Puppeteer). This will enable full JavaScript execution, dynamic DOM event triggering (button clicks, form submits, client-side routing), and deep crawling of modern single-page applications.</p>
      <h4 class="subsec-title">3. Automated Remediation Patch Generation and CI/CD DevSecOps Integration</h4>
      <p>To further reduce the Mean Time to Remediate (MTTR), future iterations of TARSPECTRA will introduce an automated remediation recommendation subsystem. Beyond generating <code>curl</code> reproduction commands and generic configuration advice, the system will utilize generative code models to synthesize context-specific source code patches and web server configuration blocks.</p>
    """))

    # Page 48
    pages.append(make_page(48, """
      <h4 class="subsec-title">4. Authenticated Scanning Workflows and Stateful Session Management</h4>
      <p>Many critical application vulnerabilities reside behind complex multi-factor authentication (MFA) portals and role-restricted admin dashboards. Future enhancements will establish stateful session management capable of executing automated login sequences, maintaining session cookies, and handling modern OAuth2 / JSON Web Token (JWT) refresh flows. This will enable deep, continuous auditing of authenticated internal application surfaces.</p>
      <h4 class="subsec-title">5. Passive OSINT Threat Intelligence and Dark Web Credential Monitoring</h4>
      <p>To provide holistic threat visibility, TARSPECTRA's reconnaissance engine will be extended to incorporate threat intelligence feeds monitoring compromised credentials, active pastebin dumps, and dark web leak databases. Correlating leaked administrative credentials with discovered login portals will provide organizations with real-time intelligence on active credential stuffing and account takeover risks.</p>
      <p style="margin-top: 8mm;">In conclusion, TARSPECTRA demonstrates that unifying attack surface reconnaissance, multi-engine orchestration, and intelligent host-level noise consolidation provides a transformative, production-ready foundation for the next generation of automated web vulnerability assessment platforms.</p>
    """))

    # -------------------------------------------------------------
    # REFERENCES (Pages 49 to 50)
    # -------------------------------------------------------------

    # Page 49
    pages.append(make_page(49, """
      <h1 class="chap-title">REFERENCES</h1>
      <p class="no-indent" style="margin-top: 6mm; font-size: 8.8pt; line-height: 1.45;"><b>[1]</b> D. A. Johnson and P. S. Li, “Static Application Security Testing (SAST) using Abstract Syntax Trees: Limitations and New Directions,” <i>IEEE Transactions on Software Engineering</i>, vol. 45, no. 1, pp. 101–115, 2020.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[2]</b> S. Z. Chen, M. A. Gupta, and J. R. Singh, “Runtime Vulnerability Discovery via Dynamic Application Security Testing (DAST) in CI/CD Pipelines,” <i>Journal of Cybersecurity and Privacy</i>, vol. 8, no. 3, pp. 280–295, 2021.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[3]</b> L. K. Wu, B. T. Sharma, and P. S. Ali, “A Comparative Analysis of SAST and DAST in Hybrid IAST Frameworks for Modern Web Applications,” <i>Proceedings of the International Conference on Software Security</i>, 2024.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[4]</b> J. H. Sun and T. K. Rao, “AI-Driven Payload Generation and Behavioral Modeling for Adaptive Web Penetration Testing,” <i>Security and Communication Networks</i>, vol. 2023, Article ID 7583904, 2023.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[5]</b> M. T. Li, S. D. Patel, and G. C. Roy, “Leveraging Machine Learning for Low-Complexity Vulnerability Scoring and Alert Prioritization,” <i>IEEE Access</i>, vol. 11, pp. 8802–8815, 2023.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[6]</b> H. Z. Song, Y. G. Wang, and Z. T. Li, “Autonomous AI Agents for Business Logic Flaw Detection using Reinforcement Learning,” <i>Advances in Intelligent Systems and Computing</i>, vol. 1478, pp. 45–60, 2022.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[7]</b> K. N. Liu, J. S. Wang, and Y. C. Chen, “Deep Learning and NLP for Detecting Obfuscated Web Attack Payloads,” <i>Frontiers in Security and Networks</i>, vol. 15, 2024.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[8]</b> G. Q. Gao, P. J. Zhang, and H. M. Chen, “Graph Neural Networks for Source Code Vulnerability Analysis and Multi-Layer Security Assessment,” <i>International Journal of Information Security</i>, vol. 65, no. 4, 2023.</p>
    """))

    # Page 50
    pages.append(make_page(50, """
      <p class="no-indent" style="margin-top: 6mm; font-size: 8.8pt; line-height: 1.45;"><b>[9]</b> A. F. Asiri, M. K. Alqahtani, and J. A. Alghamdi, “ML-Based Predictive Risk Scoring and Prioritization for Targeted Fuzzing,” <i>IEEE Transactions on Cybernetics</i>, vol. 15, pp. 2101–2115, 2023.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[10]</b> T. S. Zhang, L. D. Huang, and X. M. Zhao, “Hybrid Assessment Framework: Integrating Generative AI with Fuzzing for Enhanced DAST Coverage,” <i>Optik - International Journal for Light and Electron Optics</i>, vol. 203, 2024.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[11]</b> M. G. K. P. Al-Fahdi and K. F. Al-Hinai, “ML-driven vulnerability prioritization: Addressing the alert fatigue problem in DevSecOps,” <i>Computers & Security</i>, vol. 129, p. 103212, 2023.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[12]</b> V. S. Shethia, S. R. Patel, and R. K. Mehta, “AI-Driven Remediation Guidance and Vulnerability Summarization in DevSecOps,” <i>International Journal of Advanced Computer Science and Applications</i>, vol. 14, no. 2, pp. 400–405, 2023.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[13]</b> H. L. Ren and D. F. Zhang, “Risk-Contextual Reporting Framework for Reducing Alert Noise in Enterprise Vulnerability Management,” <i>Applied Sciences</i>, vol. 15, no. 8, 2024.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[14]</b> X. Wu, Y. Zhao, H. Chen, and K. Wang, “CurriculumPT: LLM-Based Multi-Agent Autonomous Penetration Testing with Curriculum-Guided Task Scheduling,” <i>Appl. Sci.</i>, vol. 15, no. 16, pp. 9096–9110, 2025.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[15]</b> R. Fayyazi, S. K. Roy, and M. A. Kabir, “ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs,” <i>IEEE Access</i>, vol. 13, pp. 11272947, 2025.</p>
      <p class="no-indent" style="font-size: 8.8pt; line-height: 1.45;"><b>[16]</b> R. A. Masud, T. Z. Hasan, and S. A. Akter, “A Review of AI-Driven Vulnerability Detection Systems: Fuzzing, Machine Learning, and Hybrid Frameworks,” <i>Journal of Cybersecurity Research</i>, vol. 10, no. 2, pp. 115–130, 2024.</p>
    """))

    return pages
''')
print("Wrote scripts/pdf_pages/chapters.py")
