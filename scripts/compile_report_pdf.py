#!/usr/bin/env python3
"""
compile_report_pdf.py
Assembles all front matter, chapters, and annexures into a single A4 HTML document
and compiles it into a publication-grade PDF using headless Google Chrome.
"""

import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import base64
import subprocess

from scripts.pdf_pages.styles import CSS_STYLES
from scripts.pdf_pages.front_matter import get_front_matter_pages
from scripts.pdf_pages.chapters import get_chapter_pages
from scripts.pdf_pages.annexures import get_annexure_pages

def get_base64_data_url(path: str) -> str:
    """Read a local image and convert to base64 data URL."""
    p = Path(path)
    if not p.exists():
        print(f"Warning: Image file not found: {path}", file=sys.stderr)
        return ""
    mime = "image/png" if p.suffix.lower() == ".png" else "image/jpeg"
    with open(p, "rb") as f:
        encoded = base64.b64encode(f.read()).decode("ascii")
    return f"data:{mime};base64,{encoded}"

def main():
    print("[1/5] Loading and encoding assets as base64 data URLs...")
    dsatm_logo = get_base64_data_url("extracted_media/dsatm_logo_clean.png")
    dsatm_shield = get_base64_data_url("extracted_media/dsatm_logo_clean.png")

    images = {
        "FIG1_ARCH": get_base64_data_url("output/paper_figures/Fig1_framework_architecture.png"),
        "FIG2_RISK": get_base64_data_url("output/paper_figures/Fig2_risk_prioritization.png"),
        "FIG3_COMP": get_base64_data_url("output/paper_figures/Fig3_comparative_performance.png"),
        "FIG4_FP": get_base64_data_url("output/paper_figures/Fig4_false_positive_reduction.png"),
        "FIG5_CAT": get_base64_data_url("output/paper_figures/Fig5_category_evaluation.png"),
        "DASHBOARD_IMG": get_base64_data_url("extracted_media/ppt/media/image3.jpg"),
        "SITEMAP_IMG": get_base64_data_url("extracted_media/ppt/media/image4.jpeg"),
        "FINDINGS_IMG": get_base64_data_url("extracted_media/ppt/media/image5.jpeg"),
        "SYS_ARCH_IMG": get_base64_data_url("output/paper_figures/Fig1_framework_architecture.png"),
        "SYS_PPT_IMG": get_base64_data_url("output/paper_figures/Fig2_risk_prioritization.png"),
    }

    print("[2/5] Generating page HTML streams...")
    front_pages = get_front_matter_pages(dsatm_logo, dsatm_shield)
    print(f"  Front matter: {len(front_pages)} pages")

    chapter_pages = get_chapter_pages(images)
    print(f"  Chapters 1-6 & References: {len(chapter_pages)} pages")

    annexure_pages = get_annexure_pages("PROJECT_REPORT_TARSPECTRA.md")
    print(f"  Annexures: {len(annexure_pages)} pages")

    total_pages = len(front_pages) + len(chapter_pages) + len(annexure_pages)
    print(f"  Total pages assembled: {total_pages}")

    all_pages_html = "\n".join(front_pages + chapter_pages + annexure_pages)

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TARSPECTRA: Automated Web Vulnerability Assessment and Attack Surface Mapping Framework</title>
  <style>
{CSS_STYLES}
  </style>
</head>
<body>
{all_pages_html}
</body>
</html>
"""

    html_file = "tarspectra_project_report.html"
    print(f"[3/5] Writing assembled HTML to {html_file}...")
    with open(html_file, "w", encoding="utf-8") as f:
        f.write(full_html)
    print(f"  HTML file size: {os.path.getsize(html_file) / (1024*1024):.2f} MB")

    pdf_file = "TARSPECTRA_Project_Report.pdf"
    chrome_binary = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    print(f"[4/5] Compiling PDF via Headless Google Chrome...")
    cmd = [
        chrome_binary,
        "--headless",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_file}",
        html_file
    ]

    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        print(f"Error compiling PDF: {res.stderr}", file=sys.stderr)
        sys.exit(1)

    print(f"[5/5] PDF compilation successful!")
    print(f"  Output PDF: {pdf_file}")
    print(f"  File size: {os.path.getsize(pdf_file) / (1024*1024):.2f} MB")

if __name__ == "__main__":
    main()
