#!/usr/bin/env python3
"""
scripts/make_pdf.py
Generates the complete, authentic VTU Bachelor of Engineering Project Report PDF:
TARSPECTRA: Automated Web Vulnerability Assessment and Attack Surface Mapping Framework
Conforming strictly to the B6 project report structure, academic depth, and visual design.
"""

import base64
import os
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path("/Users/priyanshu/Documents/tarspectra web")
OUTPUT_HTML = BASE_DIR / "tarspectra_project_report.html"
OUTPUT_PDF = BASE_DIR / "TARSPECTRA_Project_Report.pdf"
CHROME_BIN = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

def b64_img(rel_path):
    p = BASE_DIR / rel_path
    if not p.exists():
        print(f"Warning: {p} does not exist")
        return ""
    ext = p.suffix.lower().replace(".", "")
    if ext == "jpg": ext = "jpeg"
    with open(p, "rb") as f:
        data = base64.b64encode(f.read()).decode("utf-8")
    return f"data:image/{ext};base64,{data}"

print("Encoding image assets...")
DSATM_LOGO = b64_img("extracted_media/ppt/media/image1.png")
DSATM_SHIELD = b64_img("extracted_media/ppt/media/image2.png")
FIG1_ARCH = b64_img("output/paper_figures/Fig1_framework_architecture.png")
FIG2_RISK = b64_img("output/paper_figures/Fig2_risk_prioritization.png")
FIG3_COMP = b64_img("output/paper_figures/Fig3_comparative_performance.png")
FIG4_FP = b64_img("output/paper_figures/Fig4_false_positive_reduction.png")
FIG5_CAT = b64_img("output/paper_figures/Fig5_category_evaluation.png")
DASHBOARD_IMG = b64_img("extracted_media/ppt/media/image3.jpg")
SITEMAP_IMG = b64_img("extracted_media/ppt/media/image4.jpeg")
FINDINGS_IMG = b64_img("extracted_media/ppt/media/image5.jpeg")
SYS_ARCH_IMG = b64_img("system_architecture.png")
SYS_PPT_IMG = b64_img("system_architecture_ppt.png")

print("Building pages...")
