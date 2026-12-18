# scripts/report_sections/annexure1.py

def get_annexure1():
    return """
<div style="page-break-after: always;"></div>

---

<div align="center">
<br/><br/><br/><br/><br/><br/><br/><br/>

# **ANNEXURE - 1**

<br/><br/><br/><br/><br/><br/><br/><br/>
</div>

<div style="page-break-after: always;"></div>

---

<div align="center">

### **Survey of TARSPECTRA: Automated Web Vulnerability Assessment and Attack Surface Mapping Framework**
**Priyanshu Pramanik, Veer Bhan Singh, R. Harivardhan Reddy, Sai Dhanush K Raju, Prof. V. John Peter, Dr. Madhumala R.B**  
*1DT23IC030, 1DT23IC060, 1DT23IC033, 1DT23IC040*  
`prynsu99@gmail.com, veerbhan98singh@gmail.com, harivardhanreddy401@gmail.com, dhanushraju498@gmail.com, dr.madhumala-cse@dsatm.edu.in, john-icb@dsatm.edu.in`  
**Department of Computer Science – ICB, Dayananda Sagar Academy of Technology and Management, Bangalore**

</div>

<br/>

### **Paper 1**
**Title:** Static Application Security Testing (SAST) using Abstract Syntax Trees: Limitations and New Directions  
**Authors:** D. A. Johnson, P. S. Li  
**Summary:**  
This paper investigates the theoretical and practical mechanics of Static Application Security Testing (SAST) using Abstract Syntax Trees (ASTs) and Control Flow Graphs (CFGs). The authors analyze how static code analyzers parse source code into hierarchical syntax trees to detect data flow anomalies, tainted variable paths, and insecure API method invocations in non-execution development environments. The primary benefit of AST-based static testing is its ability to perform comprehensive code-level logic evaluation early in the software development life cycle without deploying live application services. However, the study identifies a major systemic limitation: SAST tools exhibit a severe false-positive rate (often exceeding 40%) due to an absence of runtime operational context. Static analyzers are incapable of determining whether tainted paths are sanitized by runtime web application firewalls (WAFs), protected by framework-level filters, or neutralized by deployment configurations. For TARSPECTRA, this paper provides foundational academic justification for moving beyond static code heuristics toward dynamic runtime verification, validating the need for black-box crawling and dynamic canary reflection testing to establish genuine exploitability.

<div style="page-break-after: always;"></div>

---

### **Paper 2**
**Title:** Runtime Vulnerability Discovery via Dynamic Application Security Testing (DAST) in CI/CD Pipelines  
**Authors:** S. Z. Chen, M. A. Gupta, J. R. Singh  
**Summary:**  
This paper evaluates the deployment of Dynamic Application Security Testing (DAST) frameworks within continuous integration and continuous deployment (CI/CD) pipelines. The authors present an automated testing model that examines fully running web applications and APIs externally via HTTP/HTTPS transactions. By simulating adversarial HTTP requests, observing status codes, and auditing response headers, DAST accurately uncovers runtime misconfigurations, transport layer security flaws, missing HTTP security policies, and active injection vulnerabilities that remain invisible to static analyzers. The study demonstrates that DAST reports significantly fewer false positives than SAST. However, the authors emphasize major operational bottlenecks: conventional DAST engines suffer from coverage deficits, frequently fail to maintain application state across complex multi-step workflows, and introduce high execution latency. For TARSPECTRA, this paper directly guides the design of the active crawling and HTTP analysis pipeline, highlighting the necessity of combining connection pooling with multi-engine concurrency to minimize assessment duration in continuous deployment workflows.

<div style="page-break-after: always;"></div>

---

### **Paper 3**
**Title:** A Comparative Analysis of SAST and DAST in Hybrid IAST Frameworks for Modern Web Applications  
**Authors:** L. K. Wu, B. T. Sharma, P. S. Ali  
**Summary:**  
This paper presents an extensive comparative evaluation of Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST) within modern Interactive Application Security Testing (IAST) frameworks. The authors evaluate detection accuracy, resource utilization, and vulnerability coverage across complex enterprise web environments. The empirical results show that while SAST provides broad source-code coverage, it inundates security teams with non-exploitable theoretical findings; conversely, DAST provides high-confidence runtime validation but struggles with deep application state coverage and parameter discovery. The authors propose an interactive hybrid architecture that bridges the two paradigms by correlating external HTTP observations with application context. This comparative study establishes the core design philosophy of TARSPECTRA: unifying external dynamic engine orchestration (Nuclei, Nikto, Nmap, sqlmap) with contextual response metadata profiling to achieve high true-positive detection without alert fatigue.

<div style="page-break-after: always;"></div>

---

### **Paper 4**
**Title:** AI-Driven Payload Generation and Behavioral Modeling for Adaptive Web Penetration Testing  
**Authors:** J. H. Sun, T. K. Rao  
**Summary:**  
This paper introduces an innovative automated vulnerability assessment model that combines machine learning algorithms with application behavioral modeling. The authors address the brittleness of traditional rule-based scanners, whose static payload dictionaries are routinely blocked by signature-matching intrusion detection systems. By tokenizing HTTP request-response pairs, analyzing parameter reflection, and modeling differential response timing, the proposed AI system autonomously learns application input handling patterns and mutates attack vectors dynamically. The empirical evaluation demonstrates superior detection accuracy for subtle SQL Injection (SQLi) and Cross-Site Scripting (XSS) vulnerabilities compared to legacy scanners. For TARSPECTRA, this research inspires the parameter profiling and response reflection architecture, proving that behavioral analysis of input parameters is essential for high-precision, low-noise vulnerability assessment.

<div style="page-break-after: always;"></div>

---

### **Paper 5**
**Title:** Leveraging Machine Learning for Low-Complexity Vulnerability Scoring and Alert Prioritization  
**Authors:** M. T. Li, S. D. Patel, G. C. Roy  
**Summary:**  
This research addresses the severe alert fatigue experienced by DevSecOps and security operations teams by proposing a low-complexity machine learning scoring architecture for vulnerability prioritization. The authors observe that traditional vulnerability scanners assign generic severity ratings (e.g., CVSS base scores) that ignore the operational context and exploitability of the target application. Li et al. develop an ensemble feature classifier that evaluates scanner outputs alongside HTTP response characteristics, parameter exposure, and environmental criticality. By filtering out unexploitable scanner noise, the system dramatically reduces triaging overhead for security teams. This paper provides direct theoretical and mathematical guidance for TARSPECTRA’s risk-based prioritization formula ($R_i = w_s S_i + w_e E_i + w_c C_i + w_p I_i$), demonstrating the practical necessity of weighting exploitability and asset exposure when assigning remediation SLAs.

<div style="page-break-after: always;"></div>

---

### **Paper 6**
**Title:** Autonomous AI Agents for Business Logic Flaw Detection using Reinforcement Learning  
**Authors:** H. Z. Song, Y. G. Wang, Z. T. Li  
**Summary:**  
This paper proposes an autonomous vulnerability detection architecture based on deep reinforcement learning (RL) agents designed to discover complex business logic flaws. Unlike syntactic vulnerabilities (such as buffer overflows or standard SQL injection), business logic errors involve multi-step workflow violations—such as skipping payment verification or escalating privileges across sequential API transactions—which cannot be detected by standard regex fuzzers. The authors model the target web application as a finite state machine, allowing the autonomous agent to explore application states, observe state transitions, and identify exploit paths. While highly effective, the authors note that unrestricted reinforcement learning introduces substantial computational complexity and requires strict containment boundaries to prevent accidental system destruction. This study directly motivates TARSPECTRA’s safe execution containment principles, reinforcing the decision to restrict automated active verification to non-destructive cryptographic canary tokens.

<div style="page-break-after: always;"></div>

---

### **Paper 7**
**Title:** Deep Learning and NLP for Detecting Obfuscated Web Attack Payloads  
**Authors:** K. N. Liu, J. S. Wang, Y. C. Chen  
**Summary:**  
This paper addresses the detection of advanced, evasive web attack vectors disguised via polymorphic encoding, character transposition, and nested hexadecimal encapsulation. Traditional security filters and regex parsers frequently fail to recognize heavily obfuscated attack scripts. The authors propose a deep learning model combining character-level convolutional neural networks (CNNs) and transformer-based Natural Language Processing (NLP) embeddings to learn structural representations of malicious payloads. Evaluated on large-scale real-world HTTP traffic datasets, the proposed architecture achieved high detection accuracy and demonstrated exceptional resilience against zero-day evasion techniques. For TARSPECTRA, this paper provides critical insights into payload representation, sanitization analysis, and the necessity of parsing encoded response bodies during reflection and injection verification.

<div style="page-break-after: always;"></div>

---

### **Paper 8**
**Title:** Graph Neural Networks for Source Code Vulnerability Analysis and Multi-Layer Security Assessment  
**Authors:** G. Q. Gao, P. J. Zhang, H. M. Chen  
**Summary:**  
This research explores structural vulnerability analysis by representing software systems as interconnected graph structures evaluated via Graph Neural Networks (GNNs). By transforming code syntax, abstract syntax trees, and inter-procedural control-flow dependencies into unified directed graphs, the GNN model captures complex data dependencies across microservice boundaries. The authors demonstrate that graph representations capture multi-layer vulnerability paths far more effectively than linear sequential models. However, the study acknowledges that graph construction and GNN inference entail substantial computational overhead, limiting its feasibility for rapid automated scanning. In TARSPECTRA, this graph-theoretic perspective is adapted to the web attack surface, informing the hierarchical tree modeling of apex domains, subdomains, endpoints, and input parameters.

<div style="page-break-after: always;"></div>

---

### **Paper 9**
**Title:** ML-Based Predictive Risk Scoring and Prioritization for Targeted Fuzzing  
**Authors:** A. F. Asiri, M. K. Alqahtani, J. A. Alghamdi  
**Summary:**  
This paper addresses the severe resource constraints and high network overhead of brute-force web fuzzing by developing a machine learning-based predictive risk scoring and prioritization system. The authors observe that uniform fuzzing across every accessible endpoint wastes bandwidth and triggers defensive rate limits. Asiri et al. propose a predictive classifier that ranks target endpoints based on historical vulnerability indicators, parameter complexity, and input sanitization depth. By prioritizing high-risk attack surfaces for intensive testing, the system maximizes vulnerability yield while cutting testing time by over 40%. This paper directly validates TARSPECTRA’s targeted probing methodology, supporting the architecture of focusing safe canary reflection checks on high-priority GET query parameters rather than uniformly hammering all endpoints.

<div style="page-break-after: always;"></div>

---

### **Paper 10**
**Title:** Hybrid Assessment Framework: Integrating Generative AI with Fuzzing for Enhanced DAST Coverage  
**Authors:** T. S. Zhang, L. D. Huang, X. M. Zhao  
**Summary:**  
This paper investigates the integration of generative artificial intelligence with dynamic security fuzzing engines to maximize vulnerability coverage in modern web applications. The authors demonstrate that traditional DAST tools struggle with edge-case parameter discovery because their fixed payload lists fail to trigger deep input validation branches. By incorporating generative AI models capable of generating framework-specific boundary inputs tailored to target application signatures, the hybrid framework significantly expanded test coverage across complex input forms. The experimental results confirmed enhanced discovery rates for input validation and injection flaws. This study provides strong academic justification for TARSPECTRA’s multi-engine orchestration model, proving that combining diverse scanning methodologies yields vastly superior results compared to standalone tools.

<div style="page-break-after: always;"></div>

---

### **Paper 11**
**Title:** ML-driven vulnerability prioritization: Addressing the alert fatigue problem in DevSecOps  
**Authors:** M. G. K. P. Al-Fahdi, K. F. Al-Hinai  
**Summary:**  
This paper focuses specifically on solving the alert fatigue epidemic that paralyzes enterprise DevSecOps pipelines. The authors conduct an empirical investigation into automated scanner outputs across commercial software organizations, revealing that up to 70% of generated alert tickets represent non-exploitable low-risk warnings or repetitive configuration notifications. Al-Fahdi and Al-Hinai propose a machine learning-driven prioritization framework that correlates scanner findings with real-time asset reachability, network exposure, and historical exploitability data. The model successfully suppresses non-actionable noise, reducing developer triage backlog by over 50%. This work serves as a cornerstone reference for TARSPECTRA’s host-level deduplication engine, providing empirical evidence that eliminating repetitive alerts is mandatory for operational security effectiveness.

<div style="page-break-after: always;"></div>

---

### **Paper 12**
**Title:** AI-Driven Remediation Guidance and Vulnerability Summarization in DevSecOps  
**Authors:** V. S. Shethia, S. R. Patel, R. K. Mehta  
**Summary:**  
This paper investigates the transformation of raw vulnerability scanner outputs into actionable remediation intelligence for software developers. The authors argue that conventional scanners output cryptic diagnostic logs and CVE numbers without providing clear, developer-friendly remediation instructions, leading to protracted remediation cycles. Shethia et al. develop an AI-driven summarization engine that synthesizes raw scanner findings, extracts reproducible proof-of-exploit commands, and generates context-specific remediation code patches and web server configuration blocks. Their evaluation demonstrates a measurable reduction in Mean Time to Remediate (MTTR). For TARSPECTRA, this paper directly inspires the design of actionable vulnerability cards, complete with exact `curl` reproduction commands, affected endpoint tallies, and concrete Nginx/Apache configuration guidance.

<div style="page-break-after: always;"></div>

---

### **Paper 13**
**Title:** Risk-Contextual Reporting Framework for Reducing Alert Noise in Enterprise Vulnerability Management  
**Authors:** H. L. Ren, D. F. Zhang  
**Summary:**  
This paper introduces an enterprise-grade risk-contextual reporting framework designed to suppress redundant scanner noise through intelligent asset-threat correlation. The authors identify that modern multi-page web applications and cloud microservices share global security policies; consequently, assessing each page independently causes massive finding inflation. Ren and Zhang develop an aggregation algorithm that groups related vulnerabilities by hosting infrastructure, domain apex, and shared middleware, transforming fragmented vulnerability lists into consolidated threat portfolios. Their framework demonstrated an 80% reduction in ticket volume without compromising risk visibility. This research directly underpins TARSPECTRA’s host-level finding consolidation (`consolidate_findings()`), which collapses repetitive per-page missing header findings into a single actionable record per host.

<div style="page-break-after: always;"></div>

---

### **Paper 14**
**Title:** CurriculumPT: LLM-Based Multi-Agent Autonomous Penetration Testing with Curriculum-Guided Task Scheduling  
**Authors:** X. Wu, Y. Zhao, H. Chen, K. Wang  
**Summary:**  
This paper proposes *CurriculumPT*, an advanced autonomous penetration testing architecture that coordinates multiple specialized Large Language Model (LLM) agents using curriculum-guided task scheduling. The authors address the complexity of automated cyber attacks by decomposing penetration testing into structured, progressive phases: target reconnaissance, service fingerprinting, vulnerability identification, and exploit validation. Specialized agents execute discrete responsibilities under an overarching coordinator agent that manages shared memory and task dependencies. The experimental results show that structured multi-agent coordination achieves significantly higher success rates on complex penetration benchmarks than single-agent architectures. For TARSPECTRA, this paper informs the asynchronous orchestration layer, supporting the disciplined, multi-stage progression from passive reconnaissance and crawling to multi-engine auditing and dynamic verification.

<div style="page-break-after: always;"></div>

---

### **Paper 15**
**Title:** ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs  
**Authors:** R. Fayyazi, S. K. Roy, M. A. Kabir  
**Summary:**  
This paper presents *ProveRAG*, a rigorous framework that integrates software execution provenance graphs with retrieval-augmented large language models (RAG) for automated vulnerability analysis. Recognizing that generative AI models frequently suffer from hallucinations and produce speculative vulnerability claims, the authors ground the LLM reasoning process in verified execution traces, API call graphs, and dynamic execution evidence. The system achieved high precision by requiring every reported vulnerability to possess a mathematically traceable provenance chain. For TARSPECTRA, this research reinforces the core architectural principle that security findings must be grounded in verified empirical evidence—such as exact canary reflection excerpts and tool matcher outputs—rather than speculative keyword heuristics.

<div style="page-break-after: always;"></div>

---

### **Paper 16**
**Title:** A Review of AI-Driven Vulnerability Detection Systems: Fuzzing, Machine Learning, and Hybrid Frameworks  
**Authors:** R. A. Masud, T. Z. Hasan, S. A. Akter  
**Summary:**  
This paper provides an exhaustive state-of-the-art literature review synthesizing recent developments across AI-driven vulnerability detection, intelligent fuzzing engines, and hybrid security frameworks. The authors categorize and comparatively evaluate static analyzers, dynamic scanners, deep learning classifiers, and agentic penetration testing tools across key performance dimensions: detection accuracy, computational overhead, false-positive rates, and scalability. The survey concludes that while pure machine learning models demonstrate impressive benchmark performance, real-world deployment requires hybrid frameworks that combine industry-proven deterministic scanning engines with intelligent noise-reduction filters and dynamic verification layers. This comprehensive review firmly establishes the academic context of TARSPECTRA, positioning it as an advanced hybrid realization of the next generation of low-noise, high-precision web security assessment workbenches.
"""
