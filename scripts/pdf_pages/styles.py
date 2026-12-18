# scripts/pdf_pages/styles.py

CSS_STYLES = """
@page {
  size: 210mm 297mm;
  margin: 0;
}
* {
  box-sizing: border-box;
}
html, body {
  margin: 0;
  padding: 0;
  width: 210mm;
  background: #ffffff;
  color: #111111;
  font-family: 'Times New Roman', Times, 'Liberation Serif', serif;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
.page {
  width: 210mm;
  height: 297mm;
  padding: 20mm 20mm 18mm 20mm;
  position: relative;
  page-break-after: always;
  page-break-inside: avoid;
  overflow: hidden;
  box-sizing: border-box;
}
.page-border {
  border: 3.5px double #000000;
  padding: 8mm 10mm;
  height: 100%;
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  align-items: center;
  text-align: center;
}
.page-header {
  position: absolute;
  top: 8mm;
  left: 20mm;
  right: 20mm;
  height: 7.5mm;
  border-bottom: 1.2px solid #800000;
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  font-size: 9pt;
  font-weight: bold;
  color: #222222;
}
.page-footer {
  position: absolute;
  bottom: 7mm;
  left: 20mm;
  right: 20mm;
  height: 7.5mm;
  border-top: 1.2px solid #800000;
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 8.8pt;
  color: #222222;
}
.content {
  margin-top: 2mm;
  height: 250mm;
  font-size: 11.6pt;
  line-height: 1.44;
  text-align: justify;
}
.content-divider {
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
  height: 250mm;
  text-align: center;
}
.content-divider h1 {
  font-size: 28pt;
  font-weight: bold;
  letter-spacing: 2px;
}
h1.chap-title {
  text-align: left;
  font-size: 14pt;
  margin-top: 0;
  margin-bottom: 3px;
  font-weight: bold;
}
h2.chap-subtitle {
  text-align: center;
  font-size: 12.5pt;
  margin-top: 0;
  margin-bottom: 10px;
  font-weight: bold;
}
h3.sec-title {
  font-size: 11.2pt;
  font-weight: bold;
  margin-top: 8px;
  margin-bottom: 3px;
  text-align: left;
}
h4.subsec-title {
  font-size: 10.5pt;
  font-weight: bold;
  margin-top: 6px;
  margin-bottom: 2px;
  text-align: left;
}
p {
  margin-top: 4px;
  margin-bottom: 7px;
  text-indent: 1.5em;
}
p.no-indent {
  text-indent: 0;
}
ul, ol {
  margin-top: 3px;
  margin-bottom: 5px;
  padding-left: 5mm;
}
li {
  margin-bottom: 3px;
  line-height: 1.45;
}
table.report-table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 5px;
  margin-bottom: 5px;
  font-size: 8.8pt;
  line-height: 1.38;
}
table.report-table th, table.report-table td {
  border: 1px solid #444;
  padding: 6px 7px;
}
table.toc-table th, table.toc-table td {
  padding: 1.8px 4px !important;
}
table.report-table th {
  background: #f0f0f0;
  font-weight: bold;
  text-align: center;
}
.figure-container {
  text-align: center;
  margin-top: 4px;
  margin-bottom: 4px;
}
.figure-container img {
  max-width: 95%;
  max-height: 75mm;
  object-fit: contain;
  border: 1px solid #ddd;
}
.figure-caption {
  font-size: 8.8pt;
  font-weight: bold;
  margin-top: 3px;
  text-align: center;
}
.table-caption {
  font-size: 8.8pt;
  font-weight: bold;
  margin-bottom: 3px;
  text-align: center;
}
.code-block {
  background: #f8f9fa;
  border: 1px solid #ccc;
  border-left: 3px solid #800000;
  padding: 6px 9px;
  font-family: 'Courier New', Courier, monospace;
  font-size: 7.4pt;
  line-height: 1.30;
  white-space: pre-wrap;
  margin-top: 4px;
  margin-bottom: 4px;
  border-radius: 2px;
}
"""
