#!/usr/bin/env python3
"""
build_full_report.py
Assembles all sections into PROJECT_REPORT_TARSPECTRA.md
"""

from pathlib import Path
from scripts.report_sections.front_matter import get_front_matter
from scripts.report_sections.chapter1 import get_chapter1
from scripts.report_sections.chapter2 import get_chapter2
from scripts.report_sections.chapter3 import get_chapter3
from scripts.report_sections.chapter4 import get_chapter4
from scripts.report_sections.chapter5 import get_chapter5
from scripts.report_sections.chapter6 import get_chapter6
from scripts.report_sections.references import get_references
from scripts.report_sections.annexure1 import get_annexure1
from scripts.report_sections.annexure2 import get_annexure2

OUTPUT_PATH = Path("/Users/priyanshu/Documents/tarspectra web/PROJECT_REPORT_TARSPECTRA.md")

def assemble():
    print("Assembling TARSPECTRA Project Report...")
    parts = [
        get_front_matter(),
        get_chapter1(),
        get_chapter2(),
        get_chapter3(),
        get_chapter4(),
        get_chapter5(),
        get_chapter6(),
        get_references(),
        get_annexure1(),
        get_annexure2()
    ]
    full_text = "\n\n".join(parts)
    OUTPUT_PATH.write_text(full_text, encoding="utf-8")
    print(f"Successfully generated {OUTPUT_PATH} (Length: {len(full_text)} characters, {len(full_text.splitlines())} lines)")

if __name__ == "__main__":
    assemble()
