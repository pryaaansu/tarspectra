# scripts/pdf_pages/annexures.py
import html
import re
from pathlib import Path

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

def get_annexure_pages(md_path="PROJECT_REPORT_TARSPECTRA.md"):
    pages = []
    
    with open(md_path, "r", encoding="utf-8") as f:
        md_text = f.read()

    # -------------------------------------------------------------
    # ANNEXURE - 1: LITERATURE SURVEY SUMMARIES (16 Papers)
    # -------------------------------------------------------------
    pages.append(make_divider_page("ANNEXURE - 1"))

    meta_header = """
    <div style="text-align: center; border-bottom: 1.5px solid #800000; padding-bottom: 2mm; margin-bottom: 3mm;">
      <h3 style="font-size: 10.5pt; font-weight: bold; margin: 0; color: #002060;">Survey of TARSPECTRA: Automated Web Vulnerability Assessment and Attack Surface Mapping Framework</h3>
      <p class="no-indent" style="font-size: 8.5pt; font-weight: bold; margin: 2px 0 1px 0;">Priyanshu Pramanik, Veer Bhan Singh, R. Harivardhan Reddy, Sai Dhanush K Raju, Prof. V. John Peter, Dr. Madhumala R.B</p>
      <p class="no-indent" style="font-size: 8.0pt; margin: 1px 0; color: #444;">1DT23IC030, 1DT23IC060, 1DT23IC033, 1DT23IC040 &nbsp;|&nbsp; prynsu99@gmail.com, dr.madhumala-cse@dsatm.edu.in</p>
      <p class="no-indent" style="font-size: 7.5pt; margin: 1px 0; color: #666;">Department of Computer Science – ICB, Dayananda Sagar Academy of Technology and Management, Bangalore</p>
    </div>
    """

    from scripts.pdf_pages.expanded_papers import EXPANDED_PAPERS

    for p_num, title, auth, structured_review in EXPANDED_PAPERS:
        review_formatted = structured_review if p_num == 1 else structured_review.replace("<br/>", "<br/><br/>")
        font_size = "10.2pt" if p_num == 1 else "11.2pt"
        line_height = "1.46" if p_num == 1 else "1.58"

        pages.append(make_annexure_page(f"Annexure-1 &bull; Paper {p_num}", f"""
          {meta_header if p_num == 1 else ""}
          <h3 style="font-size: 12pt; font-weight: bold; margin-top: 1mm; margin-bottom: 2mm; color: #800000;">Paper {p_num}</h3>
          <p class="no-indent" style="font-size: 11pt; margin-bottom: 2mm; line-height: 1.35;"><b>Title:</b> {title}</p>
          <p class="no-indent" style="font-size: 10.2pt; margin-bottom: 3.5mm; color: #333;"><b>Authors:</b> {auth}</p>
          <div style="font-size: {font_size}; line-height: {line_height}; text-align: justify;">
            {review_formatted}
          </div>
        """))

    # -------------------------------------------------------------
    # ANNEXURE - 2: CODE LISTINGS (9 Listings)
    # -------------------------------------------------------------
    pages.append(make_divider_page("ANNEXURE - 2"))

    listing_pattern = re.compile(
        r"### \*\*Listing (\d+):\s*(.*?)\*\*\s*\n\*Source:\s*`([^`]+)`\s*\|\s*Lines\s*([^*]+)\*\s*\n\*(.*?)\*\s*\n\n```python\n(.*?)\n```",
        re.DOTALL
    )
    listings = listing_pattern.findall(md_text)

    enhanced_listing_details = {
        "1": "This module implements the recursive attack surface tree generator. It consumes discovered URLs from the crawler, decomposes URIs into RFC-compliant hostnames, path segments, and query parameters, and constructs a hierarchical parent-child representation. Nodes are annotated with HTTP status codes and discovered vulnerability counts, providing structured perimeter visibility.",
        "2": "This module wraps ProjectDiscovery's Subfinder utility, executing passive OSINT queries across Certificate Transparency logs and DNS aggregators without sending active packets to target firewalls. Discovered subdomains undergo asynchronous DNS A/AAAA resolution using dnspython to filter unresolvable hosts before active scanning.",
        "3": "The safe dynamic verification engine injects cryptographically randomized canary tokens (ts_<hex>) into discovered HTTP GET and POST parameters. It inspects rendered response bodies, attributes, and script tags to confirm deterministic reflection, proving parameter reachability with zero risk of database corruption.",
        "4": "The Nuclei orchestration runner compiles YAML vulnerability templates and executes high-speed CVE assessments. It manages subprocess execution pools, captures JSON finding streams asynchronously, enforces execution timeouts, and normalizes raw outputs into the standardized TARSPECTRA finding schema.",
        "5": "This module implements domain-aware vulnerability deduplication. It identifies global host-wide configuration omissions—such as missing Content-Security-Policy, HSTS, and X-Frame-Options headers—and collapses hundreds of redundant per-URL tickets into a single actionable host card per domain, reducing alert volume by 78.4%.",
        "6": "The risk calculation module implements the mathematical composite scoring formula S_composite = min(10.0, w1*CVSS + w2*E + w3*A). It dynamically weights base CVSS scores, verified exploitability (E), and asset exposure (A) to assign findings to operational SLA tiers (Critical 24h, High 7d, Medium 30d, Low 90d).",
        "7": "This module validates browser security headers and transport layer configurations. It audits Strict-Transport-Security, Content-Security-Policy directives, X-Content-Type-Options, and secure cookie attributes across active web services, generating standardized compliance evidence dossiers.",
        "8": "The crawler session manager establishes connection-pooled HTTP/HTTPS sessions using urllib3 and requests. It enforces strict Public Suffix List domain boundaries via tldextract, prevents crawl recursion through depth bounds, and deduplicates visited URLs using an in-memory Bloom filter.",
        "9": "The scan supervisor coordinates concurrent execution of Nuclei, Nikto, Nmap, and sqlmap. It streams real-time stdout/stderr execution logs and scan progress milestones directly to connected client dashboards using FastAPI Server-Sent Events (SSE), providing sub-second operational telemetry."
    }

    for l_num, title, src, l_range, desc, code in listings:
        l_num_clean = l_num.strip()
        title_clean = title.strip()
        src_clean = src.strip()
        l_range_clean = l_range.strip()
        desc_clean = desc.strip()
        escaped_code = html.escape(code.strip())
        
        detail = enhanced_listing_details.get(l_num_clean, desc_clean)
        num_code_lines = len(code.strip().splitlines())
        
        # Adaptive font size based on code length to ensure perfect page filling without footer collision
        if num_code_lines > 60:
            code_font_size = "6.1pt"
            code_line_height = "1.16"
        elif num_code_lines > 45:
            code_font_size = "6.8pt"
            code_line_height = "1.20"
        else:
            code_font_size = "7.5pt"
            code_line_height = "1.28"

        pages.append(make_annexure_page(f"Annexure-2 &bull; Listing {l_num_clean}", f"""
          <h3 style="font-size: 11pt; font-weight: bold; margin-top: 0; margin-bottom: 1.5mm; color: #800000;">Listing {l_num_clean}: {title_clean}</h3>
          <p class="no-indent" style="font-size: 8.8pt; font-style: italic; margin-bottom: 2mm; color: #444;"><b>Source:</b> <code>{src_clean}</code> | Lines {l_range_clean}</p>
          <p class="no-indent" style="font-size: 9.2pt; line-height: 1.40; margin-bottom: 2mm;"><b>Architectural Function:</b> {desc_clean}</p>
          <p class="no-indent" style="font-size: 9.2pt; line-height: 1.40; margin-bottom: 2.5mm;"><b>Technical Implementation Details:</b> {detail}</p>
          <div class="code-block" style="font-size: {code_font_size}; line-height: {code_line_height}; padding: 4px 6px; margin: 0;">{escaped_code}</div>
        """))

    return pages
