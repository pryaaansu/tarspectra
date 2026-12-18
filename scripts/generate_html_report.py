# scripts/generate_html_report.py
import base64
import os
from pathlib import Path

def b64_img(path):
    if not os.path.exists(path):
        return ""
    ext = os.path.splitext(path)[1].lower().replace(".", "")
    if ext == "jpg": ext = "jpeg"
    with open(path, "rb") as f:
        data = base64.b64encode(f.read()).decode("utf-8")
    return f"data:image/{ext};base64,{data}"

DSATM_LOGO_B64 = b64_img("extracted_media/ppt/media/image1.png")
DSATM_SHIELD_B64 = b64_img("extracted_media/ppt/media/image2.png")
FIG1_B64 = b64_img("output/paper_figures/Fig1_framework_architecture.png")
FIG2_B64 = b64_img("output/paper_figures/Fig2_risk_prioritization.png")
FIG3_B64 = b64_img("output/paper_figures/Fig3_comparative_performance.png")
FIG4_B64 = b64_img("output/paper_figures/Fig4_false_positive_reduction.png")
FIG5_B64 = b64_img("output/paper_figures/Fig5_category_evaluation.png")
DASHBOARD_B64 = b64_img("extracted_media/ppt/media/image3.jpg")
SITEMAP_B64 = b64_img("extracted_media/ppt/media/image4.jpeg")
FINDINGS_B64 = b64_img("extracted_media/ppt/media/image5.jpeg")
ARCH_PPT_B64 = b64_img("system_architecture_ppt.png")
ARCH_SYS_B64 = b64_img("system_architecture.png")

print("Base64 assets ready.")
