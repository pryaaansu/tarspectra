# scripts/pdf_pages/front_matter.py

def get_front_matter_pages(DSATM_LOGO, DSATM_SHIELD):
    pages = []

    # 1. Cover Page
    pages.append(f"""
    <div class="page" style="padding: 10mm 12mm;">
      <div class="page-border">
        <div>
          <h2 style="color: #8b0000; font-size: 15pt; margin: 0; line-height: 1.25;">DAYANANDA SAGAR ACADEMY OF TECHNOLOGY AND MANAGEMENT</h2>
          <p class="no-indent" style="font-size: 8pt; margin: 4px 0 0 0; color: #333;">(Affiliated to Visvesvaraya Technological University, Belagavi and Approved by AICTE, New Delhi) (Accredited by NBA, New Delhi)</p>
        </div>
        <div>
          <img src="{DSATM_LOGO}" style="height: 38mm; object-fit: contain;" />
        </div>
        <div>
          <p class="no-indent" style="font-size: 11pt; margin: 0 0 4px 0; font-style: italic;">A Project Report On</p>
          <h1 style="color: #002060; font-size: 15pt; margin: 0; font-weight: bold; line-height: 1.25;">TARSPECTRA — Automated Web Vulnerability Assessment and Attack Surface Mapping Framework</h1>
          <p class="no-indent" style="font-size: 9pt; margin: 8px 0 0 0; font-style: italic; color: #222;">A Project report submitted in partial fulfillment of the requirements for the VII Semester degree of <b>Bachelor of Engineering in CSE-IOT, CYBER SECURITY INCLUDING BLOCKCHAIN</b> of Visvesvaraya Technological University, Belagavi.</p>
        </div>
        <div style="width: 100%;">
          <p class="no-indent" style="font-size: 10pt; font-weight: bold; margin: 0 0 4px 0;">Submitted by</p>
          <table style="width: 85%; max-width: 480px; margin: 0 auto; border-collapse: collapse; font-size: 9.5pt; color: #c00000; font-weight: bold;">
            <tr><td style="text-align: left; padding: 2.5px 10px; white-space: nowrap;">PRIYANSHU PRAMANIK</td><td style="text-align: right; padding: 2.5px 10px; white-space: nowrap;">1DT23IC030</td></tr>
            <tr><td style="text-align: left; padding: 2.5px 10px; white-space: nowrap;">VEER BHAN SINGH</td><td style="text-align: right; padding: 2.5px 10px; white-space: nowrap;">1DT23IC060</td></tr>
            <tr><td style="text-align: left; padding: 2.5px 10px; white-space: nowrap;">R. HARIVARDHAN REDDY</td><td style="text-align: right; padding: 2.5px 10px; white-space: nowrap;">1DT23IC033</td></tr>
            <tr><td style="text-align: left; padding: 2.5px 10px; white-space: nowrap;">SAI DHANUSH K RAJU</td><td style="text-align: right; padding: 2.5px 10px; white-space: nowrap;">1DT23IC040</td></tr>
          </table>
        </div>
        <div>
          <p class="no-indent" style="font-size: 9.5pt; font-weight: bold; margin: 0 0 2px 0;">Under the Guidance of</p>
          <p class="no-indent" style="font-size: 9.5pt; margin: 0; font-weight: bold;">Prof. V. John Peter</p>
          <p class="no-indent" style="font-size: 8.5pt; margin: 1px 0 0 0; color: #333;">Assistant Professor, Dept. of CSE-ICB</p>
          <p class="no-indent" style="font-size: 8pt; margin: 0; color: #444;">Dayananda Sagar Academy of Technology & Management</p>
        </div>
        <div>
          <img src="{DSATM_SHIELD}" style="height: 20mm; object-fit: contain;" />
        </div>
        <div>
          <p class="no-indent" style="color: #c00000; font-size: 9pt; font-weight: bold; margin: 0;">DEPARTMENT OF CSE-IOT, CYBER SECURITY INCLUDING BLOCKCHAIN</p>
          <p class="no-indent" style="color: #c00000; font-size: 9.5pt; font-weight: bold; margin: 1px 0;">DAYANANDA SAGAR ACADEMY OF TECHNOLOGY AND MANAGEMENT</p>
          <p class="no-indent" style="font-size: 8pt; margin: 0;">Udayapura, Kanakapura Road, Bangalore-560082 (Accredited by NBA, New Delhi)</p>
          <p class="no-indent" style="font-size: 9.5pt; font-weight: bold; margin: 3px 0 0 0;">2026-2027</p>
        </div>
      </div>
    </div>
    """)

    # 2. Certificate Page
    pages.append(f"""
    <div class="page" style="padding: 10mm 12mm;">
      <div class="page-border">
        <div>
          <h2 style="color: #8b0000; font-size: 14pt; margin: 0; line-height: 1.25;">DAYANANDA SAGAR ACADEMY OF TECHNOLOGY AND MANAGEMENT</h2>
          <p class="no-indent" style="font-size: 8pt; margin: 3px 0 0 0; color: #333;">(Affiliated to Visvesvaraya Technological University, Belagavi and Approved by AICTE, New Delhi) (Accredited by NBA, New Delhi)</p>
          <p class="no-indent" style="font-size: 8pt; margin: 1px 0 0 0; color: #333;">Udayapura, Kanakapura Main Road, Opp. Art of Living, Bangalore-560082 (Accredited by NAAC with A+ Grade)</p>
          <p class="no-indent" style="color: #002060; font-size: 9pt; font-weight: bold; margin: 6px 0 0 0;">DEPARTMENT OF CSE-IOT, CYBER SECURITY INCLUDING BLOCKCHAIN</p>
          <h3 style="color: #c00000; font-size: 13pt; margin: 8px 0 0 0; text-decoration: underline;">CERTIFICATE</h3>
        </div>
        <div>
          <img src="{DSATM_LOGO}" style="height: 30mm; object-fit: contain;" />
        </div>
        <div style="font-size: 9pt; line-height: 1.45; text-align: justify; padding: 0 4mm;">
          <p>This is to certify that the project report entitled <b>“TARSPECTRA — Automated Web Vulnerability Assessment and Attack Surface Mapping Framework”</b> is a bonafide work carried out by <b>Priyanshu Pramanik (1DT23IC030)</b>, <b>Veer Bhan Singh (1DT23IC060)</b>, <b>R. Harivardhan Reddy (1DT23IC033)</b>, and <b>Sai Dhanush K Raju (1DT23IC040)</b> in the partial fulfilment of the requirement for the award of degree in <b>Bachelor of Engineering in CSE-IoT, Cybersecurity including Blockchain</b> in <b>Dayananda Sagar Academy of Technology and Management</b> for <b>Visvesvaraya Technological University, Belagavi</b>, for the year <b>2026-2027</b>. It is certified that all corrections/ suggestions indicated for the internal assessment have been incorporated in the report. This report has been approved as it satisfies the academic requirements in respect of project work prescribed for Bachelor Of Engineering Degree.</p>
        </div>
        <div style="width: 100%; display: flex; justify-content: space-between; padding: 0 6mm; text-align: left; font-size: 8.5pt;">
          <div>
            <p class="no-indent">_____________________________</p>
            <p class="no-indent"><b>Prof. V. John Peter</b><br/>Assistant Professor & Guide<br/>Dept. of CSE-ICB, DSATM</p>
          </div>
          <div>
            <p class="no-indent">_____________________________</p>
            <p class="no-indent"><b>Dr. Madhumala R B</b><br/>Professor & HoD<br/>Dept. of CSE-ICB, DSATM</p>
          </div>
          <div style="text-align: right;">
            <p class="no-indent">_____________________________</p>
            <p class="no-indent"><b>Dr. M Ravishankar</b><br/>Principal<br/>DSATM, Bangalore</p>
          </div>
        </div>
        <div style="width: 100%; padding: 0 6mm;">
          <p class="no-indent" style="text-align: left; font-size: 8.5pt; font-weight: bold; margin: 0 0 2px 0;">External Examiners</p>
          <table style="width: 100%; border-collapse: collapse; font-size: 8pt;">
            <tr style="background: #f0f0f0;"><th style="border: 1px solid #666; width: 12%; padding: 3px;">Sl no.</th><th style="border: 1px solid #666; width: 48%; padding: 3px;">Name</th><th style="border: 1px solid #666; width: 40%; padding: 3px;">Signature with Date</th></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 6px;">1.</td><td style="border: 1px solid #666;"></td><td style="border: 1px solid #666;"></td></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 6px;">2.</td><td style="border: 1px solid #666;"></td><td style="border: 1px solid #666;"></td></tr>
          </table>
        </div>
      </div>
    </div>
    """)

    # 3. Declaration Page
    pages.append(f"""
    <div class="page" style="padding: 10mm 12mm;">
      <div class="page-border">
        <div>
          <h2 style="color: #8b0000; font-size: 14pt; margin: 0; line-height: 1.25;">DAYANANDA SAGAR ACADEMY OF TECHNOLOGY AND MANAGEMENT</h2>
          <p class="no-indent" style="font-size: 8pt; margin: 3px 0 0 0; color: #333;">(Affiliated to Visvesvaraya Technological University, Belagavi and Approved by AICTE, New Delhi) (Accredited by NBA, New Delhi)</p>
          <p class="no-indent" style="font-size: 8pt; margin: 1px 0 0 0; color: #333;">Udayapura, Kanakapura Main Road, Opp. Art of Living, Bangalore-560082 (Accredited by NAAC with A+ Grade)</p>
          <p class="no-indent" style="color: #002060; font-size: 9pt; font-weight: bold; margin: 6px 0 0 0;">DEPARTMENT OF CSE-IOT, CYBER SECURITY INCLUDING BLOCKCHAIN</p>
          <h3 style="color: #c00000; font-size: 13pt; margin: 8px 0 0 0; text-decoration: underline;">DECLARATION</h3>
        </div>
        <div>
          <img src="{DSATM_LOGO}" style="height: 32mm; object-fit: contain;" />
        </div>
        <div style="font-size: 9.5pt; line-height: 1.45; text-align: justify; padding: 0 4mm;">
          <p>We, <b>Priyanshu Pramanik [USN: 1DT23IC030]</b>, <b>Veer Bhan Singh [USN: 1DT23IC060]</b>, <b>R. Harivardhan Reddy [USN: 1DT23IC033]</b> and <b>Sai Dhanush K Raju [USN: 1DT23IC040]</b>, students of VII Semester B.E., Computer Science and Engineering in IoT, Cybersecurity including Blockchain, Dayananda Sagar Academy of Technology & Management hereby declare that the Project entitled <b>“TARSPECTRA — Automated Web Vulnerability Assessment and Attack Surface Mapping Framework”</b> has been carried out by us and submitted in partial fulfillment of the requirements for the VII Semester degree of Bachelor of Engineering in Computer Science and Engineering in IoT, Cybersecurity including Blockchain of Visvesvaraya Technological University, Belagavi during academic year <b>2026-2027</b>.</p>
        </div>
        <div style="width: 100%; padding: 0 6mm;">
          <table style="width: 100%; border-collapse: collapse; font-size: 8.5pt;">
            <tr style="background: #f0f0f0;"><th style="border: 1px solid #666; width: 12%; padding: 4px;">SL. NO.</th><th style="border: 1px solid #666; width: 40%; padding: 4px;">Name</th><th style="border: 1px solid #666; width: 24%; padding: 4px;">USN</th><th style="border: 1px solid #666; width: 24%; padding: 4px;">Signature with date</th></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 8px;">1</td><td style="border: 1px solid #666; font-weight: bold;">Priyanshu Pramanik</td><td style="border: 1px solid #666; text-align: center;">1DT23IC030</td><td style="border: 1px solid #666;"></td></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 8px;">2</td><td style="border: 1px solid #666; font-weight: bold;">Veer Bhan Singh</td><td style="border: 1px solid #666; text-align: center;">1DT23IC060</td><td style="border: 1px solid #666;"></td></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 8px;">3</td><td style="border: 1px solid #666; font-weight: bold;">R. Harivardhan Reddy</td><td style="border: 1px solid #666; text-align: center;">1DT23IC033</td><td style="border: 1px solid #666;"></td></tr>
            <tr><td style="border: 1px solid #666; text-align: center; padding: 8px;">4</td><td style="border: 1px solid #666; font-weight: bold;">Sai Dhanush K Raju</td><td style="border: 1px solid #666; text-align: center;">1DT23IC040</td><td style="border: 1px solid #666;"></td></tr>
          </table>
        </div>
        <div style="font-size: 8pt; color: #555;">
          <p class="no-indent">Dayananda Sagar Academy of Technology and Management, Bangalore-560082</p>
        </div>
      </div>
    </div>
    """)

    # 4. Institution Vision & Mission Page
    pages.append(f"""
    <div class="page">
      <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1.5px solid #000; padding-bottom: 3mm; margin-bottom: 6mm;">
        <div style="display: flex; align-items: center; gap: 8px;">
          <img src="{DSATM_LOGO}" style="height: 16mm;" />
          <div>
            <h3 style="font-size: 11pt; margin: 0; font-weight: bold;">Dayananda Sagar Academy of Technology & Management</h3>
            <p class="no-indent" style="font-size: 7.5pt; margin: 0; color: #555;">(Autonomous Institute under VTU)</p>
          </div>
        </div>
        <div style="text-align: right; font-size: 7.5pt; color: #333; line-height: 1.2;">
          Affiliated to VTU Approved by AICTE<br/>
          Accredited by NAAC with A+ Grade<br/>
          6 Programs Accredited by NBA(CSE, ISE, ECE, EEE, MECH, CV)
        </div>
      </div>
      <div class="content" style="height: 240mm;">
        <h2 style="text-align: center; font-size: 13pt; text-decoration: underline; margin-bottom: 10mm;">INSTITUTION VISION AND MISSION</h2>
        <h3 style="font-size: 11pt; font-weight: bold; margin-bottom: 3mm;">Vision of the Institution:</h3>
        <p style="font-size: 10pt; line-height: 1.5; margin-bottom: 8mm;">To strive at creating the institution a center of highest caliber of learning, so as to create an overall intellectual atmosphere with each deriving strength from the other to be the best of engineers, scientists with management & design skills.</p>
        <h3 style="font-size: 11pt; font-weight: bold; margin-bottom: 3mm;">Mission of the Institution:</h3>
        <ul style="font-size: 10pt; line-height: 1.55; margin-left: 5mm;">
          <li style="margin-bottom: 4mm;">To serve its region, state, the nation and globally by preparing students to make meaningful contributions in an increasing complex global society challenges.</li>
          <li style="margin-bottom: 4mm;">To encourage, reflection on and evaluation of emerging needs and priorities with state of art infrastructure at institution.</li>
          <li style="margin-bottom: 4mm;">To support research and services establishing enhancements in technical, health, economic, human and cultural development.</li>
          <li style="margin-bottom: 4mm;">To establish inter disciplinary center of excellence, supporting/ promoting student’s implementation.</li>
          <li style="margin-bottom: 4mm;">To increase the number of Doctorate holders to promote research culture on campus.</li>
          <li style="margin-bottom: 4mm;">To establish IIPC, IPR, EDC, innovation cells with functional MOU’s supporting student’s quality growth.</li>
        </ul>
      </div>
    </div>
    """)

    # 5. Department Vision & Mission Page
    pages.append(f"""
    <div class="page">
      <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1.5px solid #000; padding-bottom: 3mm; margin-bottom: 6mm;">
        <div style="display: flex; align-items: center; gap: 8px;">
          <img src="{DSATM_LOGO}" style="height: 16mm;" />
          <div>
            <h3 style="font-size: 11pt; margin: 0; font-weight: bold;">Dayananda Sagar Academy of Technology & Management</h3>
            <p class="no-indent" style="font-size: 7.5pt; margin: 0; color: #555;">(Autonomous Institute under VTU)</p>
          </div>
        </div>
        <div style="text-align: right; font-size: 7.5pt; color: #333; line-height: 1.2;">
          Affiliated to VTU Approved by AICTE<br/>
          Accredited by NAAC with A+ Grade<br/>
          6 Programs Accredited by NBA(CSE, ISE, ECE, EEE, MECH, CV)
        </div>
      </div>
      <div class="content" style="height: 240mm;">
        <h2 style="text-align: center; font-size: 13pt; text-decoration: underline; margin-bottom: 10mm;">DEPARTMENT VISION AND MISSION</h2>
        <h3 style="font-size: 11pt; font-weight: bold; margin-bottom: 3mm;">Vision of the Department:</h3>
        <p style="font-size: 10pt; line-height: 1.5; margin-bottom: 8mm;">To be frontier to provide the center of Excellence in the field of IoT, Cybersecurity and Blockchain.</p>
        <h3 style="font-size: 11pt; font-weight: bold; margin-bottom: 3mm;">Mission of the Department:</h3>
        <ul style="font-size: 10pt; line-height: 1.55; margin-left: 5mm;">
          <li style="margin-bottom: 4mm;">Cutting-edge technology to the students to develop and innovate in IoT & Cybersecurity including Blockchain which proves to be an essential part for any organization.</li>
          <li style="margin-bottom: 4mm;">Impart value based technical education of global standards.</li>
          <li style="margin-bottom: 4mm;">Inculcate the entrepreneurship, technical knowledge and lifelong learning in theory and practice of Computer Science and Engineering in IoT & Cyber security including Blockchain.</li>
          <li style="margin-bottom: 4mm;">To strengthen the alumni and industrial association for development of students leading to technical and socio-economic growth.</li>
        </ul>
      </div>
    </div>
    """)

    # 6. Acknowledgement Page (i)
    pages.append(f"""
    <div class="page">
      <div class="content" style="height: 250mm; display: flex; flex-direction: column; justify-content: space-between;">
        <div>
          <h2 style="text-align: center; font-size: 13pt; font-weight: bold; margin-bottom: 8mm;">ACKNOWLEDGEMENT</h2>
          <p style="line-height: 1.55; margin-bottom: 5mm;">We express our profound gratitude to <b>Dr. M. Ravishankar</b>, Principal, DSATM, Bangalore, for providing the necessary facilities and an ambient environment to work.</p>
          <p style="line-height: 1.55; margin-bottom: 5mm;">We would like to express our deepest gratitude and sincere thanks to <b>Dr. Madhumala R B</b>, Professor and HOD, Department of Computer Science and Engineering in IoT, Cybersecurity including Blockchain, DSATM, Bangalore, for her constant administrative support, valuable encouragement, and leadership throughout the progress of this project.</p>
          <p style="line-height: 1.55; margin-bottom: 5mm;">We convey our profound gratitude and heartfelt thanks to our Project Guide <b>Prof. V. John Peter</b>, Assistant Professor, Department of Computer Science and Engineering in IoT, Cybersecurity including Blockchain, DSATM, Bangalore, whose insightful technical suggestions, constant academic mentorship, and rigorous reviews enabled us to design, develop, and realize this project into reality.</p>
          <p style="line-height: 1.55; margin-bottom: 5mm;">We would like to thank all the faculty and staff members of the <b>Department of Computer Science and Engineering in IoT, Cybersecurity including Blockchain</b>, DSATM, Bangalore, for their kind support and encouragement during the course of this project work.</p>
          <p style="line-height: 1.55; margin-bottom: 5mm;">Definitely most, we would like to thank our parents, all our family members and friends, without whose help and encouragement this project would have been impossible.</p>
        </div>
        <div style="text-align: right; font-size: 9pt; font-weight: bold; color: #111; line-height: 1.4;">
          <p class="no-indent">PRIYANSHU PRAMANIK (1DT23IC030)</p>
          <p class="no-indent">VEER BHAN SINGH (1DT23IC060)</p>
          <p class="no-indent">R. HARIVARDHAN REDDY (1DT23IC033)</p>
          <p class="no-indent">SAI DHANUSH K RAJU (1DT23IC040)</p>
        </div>
      </div>
      <div style="position: absolute; bottom: 8mm; left: 0; right: 0; text-align: center; font-size: 9pt;">i</div>
    </div>
    """)

    # 7. Abstract Page (ii)
    pages.append(f"""
    <div class="page">
      <div class="content" style="height: 250mm;">
        <h2 style="text-align: center; font-size: 13pt; font-weight: bold; margin-bottom: 6mm;">ABSTRACT</h2>
        <p style="line-height: 1.5; margin-bottom: 4mm;">Modern software architectures increasingly rely on distributed web applications and complex API ecosystems, creating an expanding attack surface characterized by client-side single-page applications, multi-cloud hosting, and microservice interdependencies. Traditional Automated Security Testing (AST) methodologies—specifically rule-based Static Application Security Testing (SAST) and conventional Dynamic Application Security Testing (DAST)—suffer from critical operational limitations: repetitive alert noise, high false positive rates, severe alert fatigue, and an inability to validate exploitability safely without service disruption.</p>
        <p style="line-height: 1.5; margin-bottom: 4mm;">This report presents <b>TARSPECTRA</b>, an advanced, AI-driven automated web vulnerability assessment and attack surface mapping framework engineered for authorized cybersecurity auditing. TARSPECTRA resolves tool fragmentation and scanner noise by combining four core architectural pillars: (1) an Attack Surface Reconnaissance and Hierarchical Site Mapping Engine that couples passive OSINT (Subfinder) with multi-threaded Breadth-First Search (BFS) web crawling; (2) a Unified Multi-Engine Security Auditing Subsystem orchestrating ProjectDiscovery Nuclei, Nikto, Nmap HTTP NSE scripts, and sqlmap under asynchronous concurrency control; (3) a Safe Dynamic Canary Reflection Verification Module that injects non-destructive cryptographic markers into input vectors to establish proof-of-exploit without damaging target infrastructure; and (4) a Host-Level Vulnerability Consolidation and Noise Filtering Engine that eliminates redundant per-page missing header notifications.</p>
        <p style="line-height: 1.5; margin-bottom: 4mm;">The empirical evaluation of TARSPECTRA was conducted across standard benchmark web environments (DVWA, OWASP Juice Shop, bWAPP, and WebGoat) utilizing a comprehensive corpus of 2,000 application test vectors. Across extensive comparative evaluations, TARSPECTRA achieved an overall Detection Accuracy of <b>93.40%</b>, a Precision of <b>92.60%</b>, a Recall of <b>89.80%</b>, and an F1-Score of <b>91.20%</b> across OWASP Top 10 categories. Host-level noise consolidation reduced the false positive rate from <b>34.20%</b> (baseline) to <b>5.60%</b>, yielding a relative false-positive reduction of <b>83.60%</b>. Furthermore, multi-engine parallel orchestration delivered a <b>42.8%</b> reduction in total assessment duration. All assessment telemetry and hierarchical subdomain trees are exposed via a cybernetic web dashboard featuring real-time Server-Sent Events (SSE) terminal streaming and multi-format reporting (JSON, HTML, CSV). The results demonstrate the feasibility, precision, and operational viability of unified, low-noise web vulnerability assessment.</p>
      </div>
      <div style="position: absolute; bottom: 8mm; left: 0; right: 0; text-align: center; font-size: 9pt;">ii</div>
    </div>
    """)

    # 8. Table of Contents (iii)
    pages.append(f"""
    <div class="page">
      <div class="content" style="height: 250mm;">
        <h2 style="text-align: center; font-size: 13pt; font-weight: bold; margin-bottom: 4mm;">TABLE OF CONTENTS</h2>
        <table class="report-table toc-table" style="font-size: 7.2pt; line-height: 1.15; margin: 0; width: 100%;">
          <tr style="background: #f0f0f0;">
            <th style="width: 18%; padding: 3px 4px;">CHAPTER NO.</th>
            <th style="width: 67%; padding: 3px 4px;">TITLE</th>
            <th style="width: 15%; padding: 3px 4px;">PAGE NO.</th>
          </tr>
          <tr><td style="text-align: center;"></td><td>Acknowledgement</td><td style="text-align: center;">i</td></tr>
          <tr><td style="text-align: center;"></td><td>Abstract</td><td style="text-align: center;">ii</td></tr>
          <tr><td style="text-align: center;"></td><td>Table of Contents</td><td style="text-align: center;">iii</td></tr>
          <tr><td style="text-align: center;"></td><td>List of Figures</td><td style="text-align: center;">iv</td></tr>
          <tr><td style="text-align: center;"></td><td>List of Tables & Abbreviations</td><td style="text-align: center;">v</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>1</b></td><td><b>Introduction</b></td><td style="text-align: center;"><b>1</b></td></tr>
          <tr><td style="text-align: center;"></td><td>1.1 Background and Evolution of Web Security Testing</td><td style="text-align: center;">1</td></tr>
          <tr><td style="text-align: center;"></td><td>1.2 Problem Statement & Industry Challenges</td><td style="text-align: center;">2</td></tr>
          <tr><td style="text-align: center;"></td><td>1.3 Project Objectives & Methodology Overview</td><td style="text-align: center;">3</td></tr>
          <tr><td style="text-align: center;"></td><td>1.4 Scope and Report Organization</td><td style="text-align: center;">5</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>2</b></td><td><b>Literature Survey</b></td><td style="text-align: center;"><b>6</b></td></tr>
          <tr><td style="text-align: center;"></td><td>2.1 DAST and SAST Engine Architectures</td><td style="text-align: center;">6</td></tr>
          <tr><td style="text-align: center;"></td><td>2.2 Attack Surface Mapping & OSINT Crawling</td><td style="text-align: center;">7</td></tr>
          <tr><td style="text-align: center;"></td><td>2.3 Non-Destructive Canary Probing Protocols</td><td style="text-align: center;">8</td></tr>
          <tr><td style="text-align: center;"></td><td>2.4 Multi-Engine Orchestration & Deduplication</td><td style="text-align: center;">9</td></tr>
          <tr><td style="text-align: center;"></td><td>2.5 Comparative Analysis & Synthesis Matrix</td><td style="text-align: center;">11</td></tr>
          <tr><td style="text-align: center;"></td><td>2.6 Research Gaps in Contemporary Web AST</td><td style="text-align: center;">13</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>3</b></td><td><b>Objectives and Problem Statement</b></td><td style="text-align: center;"><b>16</b></td></tr>
          <tr><td style="text-align: center;"></td><td>3.1 Problem Statement & Core Engineering Objectives</td><td style="text-align: center;">16</td></tr>
          <tr><td style="text-align: center;"></td><td>3.2 Functional & Non-Functional Requirements</td><td style="text-align: center;">18</td></tr>
          <tr><td style="text-align: center;"></td><td>3.3 System Modeling (Use Cases & Sequence Telemetry)</td><td style="text-align: center;">20</td></tr>
          <tr><td style="text-align: center;"></td><td>3.4 Data Flow Modeling (Level 0 and Level 1 DFDs)</td><td style="text-align: center;">22</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>4</b></td><td><b>Design and Implementation</b></td><td style="text-align: center;"><b>21</b></td></tr>
          <tr><td style="text-align: center;"></td><td>4.1 Tiered Architectural Model & Technology Stack</td><td style="text-align: center;">21</td></tr>
          <tr><td style="text-align: center;"></td><td>4.2 Passive OSINT & Hierarchical Sitemap Generation</td><td style="text-align: center;">24</td></tr>
          <tr><td style="text-align: center;"></td><td>4.3 High-Throughput Asynchronous Web Crawler Engine</td><td style="text-align: center;">26</td></tr>
          <tr><td style="text-align: center;"></td><td>4.4 Multi-Engine Scanning Subsystem (Nuclei, Nikto, Nmap)</td><td style="text-align: center;">28</td></tr>
          <tr><td style="text-align: center;"></td><td>4.5 Safe Dynamic Canary Reflection Verification</td><td style="text-align: center;">30</td></tr>
          <tr><td style="text-align: center;"></td><td>4.6 Host-Level Vulnerability Consolidation Engine</td><td style="text-align: center;">31</td></tr>
          <tr><td style="text-align: center;"></td><td>4.7 Composite Risk Scoring Formula & SSE Telemetry</td><td style="text-align: center;">34</td></tr>
          <tr><td style="text-align: center;"></td><td>4.8 Production Containerization & Deployment Pipeline</td><td style="text-align: center;">36</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>5</b></td><td><b>Results and Analysis</b></td><td style="text-align: center;"><b>37</b></td></tr>
          <tr><td style="text-align: center;"></td><td>5.1 Functional Results & Cybernetic Web Dashboard</td><td style="text-align: center;">37</td></tr>
          <tr><td style="text-align: center;"></td><td>5.2 Benchmark Vulnerability Detection Performance</td><td style="text-align: center;">38</td></tr>
          <tr><td style="text-align: center;"></td><td>5.3 Composite Risk Prioritization & Remediation SLAs</td><td style="text-align: center;">40</td></tr>
          <tr><td style="text-align: center;"></td><td>5.4 False-Positive Alert Reduction & Ablation Study</td><td style="text-align: center;">42</td></tr>
          <tr><td style="text-align: center;"></td><td>5.5 Concurrency Speedup & WAF Bypass Evaluation</td><td style="text-align: center;">43</td></tr>
          <tr><td style="text-align: center;"></td><td>5.6 Commercial AST Tool Comparison & Validity Threats</td><td style="text-align: center;">45</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"><b>6</b></td><td><b>Conclusion and Future Outcome</b></td><td style="text-align: center;"><b>46</b></td></tr>
          <tr><td style="text-align: center;"></td><td>6.1 Conclusion & Architectural Synthesis</td><td style="text-align: center;">46</td></tr>
          <tr><td style="text-align: center;"></td><td>6.2 Future Enhancements & Societal Relevance</td><td style="text-align: center;">48</td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"></td><td><b>References [1]–[16]</b></td><td style="text-align: center;"><b>49</b></td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"></td><td><b>Annexure-1: Literature Survey Summaries (16 Papers)</b></td><td style="text-align: center;"><b>51</b></td></tr>
          <tr style="background: #fafafa;"><td style="text-align: center;"></td><td><b>Annexure-2: Production Code Listings (9 Listings)</b></td><td style="text-align: center;"><b>67</b></td></tr>
        </table>
      </div>
      <div style="position: absolute; bottom: 8mm; left: 0; right: 0; text-align: center; font-size: 9pt;">iii</div>
    </div>
    """)

    # 9. List of Figures (iv)
    pages.append(f"""
    <div class="page">
      <div class="content" style="height: 250mm;">
        <h2 style="text-align: center; font-size: 13pt; font-weight: bold; margin-bottom: 5mm;">LIST OF FIGURES</h2>
        <table class="report-table" style="font-size: 8.5pt;">
          <tr style="background: #f0f0f0;">
            <th style="width: 18%; padding: 4px;">FIGURE NO.</th>
            <th style="width: 67%; padding: 4px;">TITLE</th>
            <th style="width: 15%; padding: 4px;">PAGE NO.</th>
          </tr>
          <tr><td style="text-align: center;">1.1</td><td>An Overview of the TARSPECTRA Security Assessment Platform</td><td style="text-align: center;">3</td></tr>
          <tr><td style="text-align: center;">1.2</td><td>Integrated Reconnaissance-to-Reporting Workflow in TARSPECTRA</td><td style="text-align: center;">4</td></tr>
          <tr><td style="text-align: center;">2.1</td><td>Classification of Research Areas Relevant to Web Security Assessment</td><td style="text-align: center;">8</td></tr>
          <tr><td style="text-align: center;">2.2</td><td>Relationship Between Existing Research Areas and Integration Gap</td><td style="text-align: center;">13</td></tr>
          <tr><td style="text-align: center;">4.1</td><td>Overall System Architecture of TARSPECTRA</td><td style="text-align: center;">22</td></tr>
          <tr><td style="text-align: center;">4.2</td><td>Integrated Vulnerability Assessment and Scanning Workflow</td><td style="text-align: center;">23</td></tr>
          <tr><td style="text-align: center;">4.3</td><td>Technology Stack of TARSPECTRA</td><td style="text-align: center;">25</td></tr>
          <tr><td style="text-align: center;">4.4</td><td>Hierarchical Site Map and Subdomain Discovery Interface</td><td style="text-align: center;">27</td></tr>
          <tr><td style="text-align: center;">4.5</td><td>Multi-Engine Concurrency Orchestration Workflow</td><td style="text-align: center;">29</td></tr>
          <tr><td style="text-align: center;">4.6</td><td>Host-Level Vulnerability Consolidation and Noise Filtering Architecture</td><td style="text-align: center;">31</td></tr>
          <tr><td style="text-align: center;">4.7</td><td>Interactive Vulnerability Reporting and Severity Filter Interface</td><td style="text-align: center;">33</td></tr>
          <tr><td style="text-align: center;">4.8</td><td>Conceptual Data Flow and Finding Schema of TARSPECTRA</td><td style="text-align: center;">35</td></tr>
          <tr><td style="text-align: center;">5.1</td><td>TARSPECTRA Cybernetic Web Dashboard and Real-Time SSE Terminal</td><td style="text-align: center;">37</td></tr>
          <tr><td style="text-align: center;">5.2</td><td>Comparative Detection Performance Across Scanning Methodologies</td><td style="text-align: center;">39</td></tr>
          <tr><td style="text-align: center;">5.3</td><td>Risk-Based Prioritization Allocation and SLA Distribution</td><td style="text-align: center;">40</td></tr>
          <tr><td style="text-align: center;">5.4</td><td>False-Positive Rate Progression Across Pipeline Stages and ROC-AUC</td><td style="text-align: center;">42</td></tr>
          <tr><td style="text-align: center;">5.5</td><td>Category-Wise Performance Evaluation Across OWASP Categories</td><td style="text-align: center;">44</td></tr>
        </table>
      </div>
      <div style="position: absolute; bottom: 8mm; left: 0; right: 0; text-align: center; font-size: 9pt;">iv</div>
    </div>
    """)

    # 10. List of Tables (v)
    pages.append(f"""
    <div class="page">
      <div class="content" style="height: 250mm;">
        <h2 style="text-align: center; font-size: 12.5pt; font-weight: bold; margin-bottom: 3mm;">LIST OF TABLES</h2>
        <table class="report-table" style="font-size: 8.2pt; margin-bottom: 4mm;">
          <tr style="background: #f0f0f0;">
            <th style="width: 16%; padding: 3px;">TABLE NO.</th>
            <th style="width: 70%; padding: 3px;">TITLE / DESCRIPTION</th>
            <th style="width: 14%; padding: 3px;">PAGE NO.</th>
          </tr>
          <tr><td style="text-align: center;">1.1</td><td>Major Components and Functional Responsibilities of TARSPECTRA</td><td style="text-align: center;">4</td></tr>
          <tr><td style="text-align: center;">2.1</td><td>Summary of Related Research and Their Relevance to TARSPECTRA</td><td style="text-align: center;">14-15</td></tr>
          <tr><td style="text-align: center;">4.1</td><td>Technology Stack and Functional Responsibilities</td><td style="text-align: center;">24</td></tr>
          <tr><td style="text-align: center;">5.1</td><td>Comparative Vulnerability Detection Performance Across OWASP Categories</td><td style="text-align: center;">39</td></tr>
          <tr><td style="text-align: center;">5.2</td><td>Risk-Based Prioritization Score Ranges, SLAs, and Remediation Actions</td><td style="text-align: center;">41</td></tr>
          <tr><td style="text-align: center;">5.3</td><td>Ablation Study: Impact of Machine Learning and Verification Pipeline</td><td style="text-align: center;">42</td></tr>
          <tr><td style="text-align: center;">5.4</td><td>Multi-Engine Concurrency and Execution Latency Benchmarking</td><td style="text-align: center;">43</td></tr>
          <tr><td style="text-align: center;">5.5</td><td>WAF Detection and Heuristic Bypass Success Rates</td><td style="text-align: center;">44</td></tr>
        </table>

        <h2 style="text-align: center; font-size: 12.5pt; font-weight: bold; margin-top: 2mm; margin-bottom: 3mm;">LIST OF ABBREVIATIONS AND ACRONYMS</h2>
        <table class="report-table" style="font-size: 8pt; line-height: 1.2;">
          <tr style="background: #f0f0f0;">
            <th style="width: 22%; padding: 3px;">ACRONYM</th>
            <th style="width: 78%; padding: 3px;">EXPANSION / TECHNICAL DEFINITION</th>
          </tr>
          <tr><td><b>AST</b></td><td>Application Security Testing (Encompassing SAST, DAST, and IAST)</td></tr>
          <tr><td><b>DAST</b></td><td>Dynamic Application Security Testing (Black-Box Runtime Web Assessment)</td></tr>
          <tr><td><b>SAST</b></td><td>Static Application Security Testing (Non-Execution Syntax Tree Code Analysis)</td></tr>
          <tr><td><b>IAST</b></td><td>Interactive Application Security Testing (Hybrid Agent Runtime Analysis)</td></tr>
          <tr><td><b>WAF</b></td><td>Web Application Firewall (Rule-Based Application Layer Traffic Filtering)</td></tr>
          <tr><td><b>XSS</b></td><td>Cross-Site Scripting (Client-Side Injected Script Execution Vulnerability)</td></tr>
          <tr><td><b>SQLi</b></td><td>Structured Query Language Injection (Relational Database Payload Infiltration)</td></tr>
          <tr><td><b>CORS</b></td><td>Cross-Origin Resource Sharing (Browser HTTP Header Security Protocol)</td></tr>
          <tr><td><b>CSP</b></td><td>Content Security Policy (Client-Side Resource Ingestion Restriction Policy)</td></tr>
          <tr><td><b>HSTS</b></td><td>HTTP Strict Transport Security (Forced HTTPS Protocol Downgrade Defense)</td></tr>
          <tr><td><b>OSINT</b></td><td>Open-Source Intelligence (Passive Asset Discovery via Public Records)</td></tr>
          <tr><td><b>SSE</b></td><td>Server-Sent Events (Unidirectional HTTP Live Telemetry Data Streaming)</td></tr>
          <tr><td><b>CVSS</b></td><td>Common Vulnerability Scoring System (Standardized Threat Metric Metric)</td></tr>
          <tr><td><b>SLA</b></td><td>Service Level Agreement (Contractual Vulnerability Remediation Window)</td></tr>
          <tr><td><b>FPR</b></td><td>False Positive Rate ($FP / (FP + TN)$ Statistical Noise Metric)</td></tr>
          <tr><td><b>ROC-AUC</b></td><td>Receiver Operating Characteristic &ndash; Area Under Curve Classification Metric</td></tr>
        </table>
      </div>
      <div style="position: absolute; bottom: 8mm; left: 0; right: 0; text-align: center; font-size: 9pt;">v</div>
    </div>
    """)

    return pages
