"""Gemini AI security analyst and interactive bug chatbot for Tarspectra."""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import requests

from analyzer.reporting import _is_informational_finding

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"
DEFAULT_GEMINI_MODEL = "gemini-flash-latest"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class GeminiConfigError(ValueError):
    """Raised when Gemini API credentials or request parameters are invalid."""


class GeminiAPIError(RuntimeError):
    """Raised when the upstream Gemini API returns an error or invalid payload."""


def load_dotenv(env_path: Path = DEFAULT_ENV_PATH) -> None:
    """Load simple KEY=VALUE pairs from .env without overriding existing env vars."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if (value.startswith('"') and value.endswith('"')) or (
                value.startswith("'") and value.endswith("'")
            ):
                value = value[1:-1]
            if key:
                os.environ.setdefault(key, value)
    except OSError:
        return


def get_gemini_config(
    api_key_override: str | None = None,
    model_override: str | None = None,
) -> tuple[str, str]:
    """Return (api_key, model) using override, environment variables, or .env."""
    load_dotenv()
    api_key = (api_key_override or "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    model = (model_override or "").strip() or os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
    if model.startswith("models/"):
        model = model[len("models/") :]
    return api_key, model


def _finding_title(finding: dict[str, Any]) -> str:
    return str(finding.get("title") or finding.get("type") or "Security Signal").strip()


def _finding_url(finding: dict[str, Any]) -> str:
    return str(finding.get("url") or finding.get("uri") or "").strip()


def _compact_finding(finding: dict[str, Any], index: int) -> dict[str, Any]:
    return {
        "index": index,
        "title": _finding_title(finding),
        "severity": str(finding.get("severity") or "low").lower(),
        "source": str(finding.get("source") or "passive"),
        "confidence": str(finding.get("confidence") or "Medium"),
        "scope": str(finding.get("scope") or "Audited Resource"),
        "url": _finding_url(finding),
        "method": finding.get("method", ""),
        "evidence": str(finding.get("evidence") or "")[:600],
        "remediation": str(finding.get("remediation") or "")[:600],
        "curl_command": str(finding.get("curl_command") or "")[:400],
        "references": finding.get("references", ""),
    }


def build_scan_context(
    scan: dict[str, Any],
    finding_index: int | None = None,
    max_groups: int = 40,
) -> str:
    """Serialize scan metadata, sitemap highlights, and consolidated findings for Gemini."""
    findings = scan.get("consolidated_findings") or []
    summary = scan.get("summary") or {}
    progress = scan.get("progress") or {}
    sitemap = scan.get("sitemap") or {}

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for idx, f in enumerate(findings):
        if _is_informational_finding(f):
            continue
        title = _finding_title(f)
        sev = str(f.get("severity") or "low").lower()
        src = str(f.get("source") or "passive").lower()
        key = (sev, src, title)
        candidate_urls = []
        for u in (f.get("affected_urls") or f.get("sample_urls") or []):
            if u:
                candidate_urls.append(str(u))
        url = _finding_url(f)
        if url:
            candidate_urls.append(url)

        if key not in grouped:
            grouped[key] = {
                "first_index": idx,
                "title": title,
                "severity": sev,
                "source": src,
                "confidence": f.get("confidence", "Medium"),
                "scope": f.get("scope", "Audited Resource"),
                "occurrences": 0,
                "sample_urls": [],
                "evidence": str(f.get("evidence") or "")[:500],
                "remediation": str(f.get("remediation") or "")[:500],
                "curl_command": str(f.get("curl_command") or "")[:300],
                "references": f.get("references", ""),
            }
        entry = grouped[key]
        entry["occurrences"] += max(1, int(f.get("affected_count") or 1)) if len(candidate_urls) > 1 and not entry["sample_urls"] else 1
        for u in candidate_urls:
            if u not in entry["sample_urls"] and len(entry["sample_urls"]) < 10:
                entry["sample_urls"].append(u)

    ordered_groups = sorted(
        grouped.values(),
        key=lambda g: (SEVERITY_RANK.get(g["severity"], 9), -g["occurrences"], g["title"]),
    )[:max_groups]

    subdomains_map = sitemap.get("subdomains") or {}
    sub_names = list(subdomains_map.keys())[:25]
    notable_endpoints = []
    for host, info in subdomains_map.items():
        for ep in info.get("endpoints") or []:
            if ep.get("forms_count", 0) > 0 or (ep.get("params") or []):
                notable_endpoints.append(
                    {
                        "host": host,
                        "path": ep.get("path_with_query") or ep.get("path") or "/",
                        "forms_count": ep.get("forms_count", 0),
                        "params": ep.get("params") or [],
                        "status_code": ep.get("status_code"),
                    }
                )
            if len(notable_endpoints) >= 25:
                break
        if len(notable_endpoints) >= 25:
            break

    digest: dict[str, Any] = {
        "scan_id": scan.get("id"),
        "target": scan.get("target"),
        "status": scan.get("status"),
        "generated_at": scan.get("finished_at") or scan.get("started_at"),
        "metrics": {
            "subdomains_found": progress.get("subdomains_found", len(subdomains_map)),
            "pages_found": progress.get("pages_found", sitemap.get("total_endpoints", 0)),
            "pages_scanned": progress.get("pages_scanned", summary.get("total_pages", 0)),
            "total_findings": len(findings),
        },
        "summary": {
            "by_severity": summary.get("by_severity") or {},
            "by_source": summary.get("by_source") or {},
        },
        "sitemap_highlights": {
            "root_domain": sitemap.get("root_domain"),
            "total_subdomains": sitemap.get("total_subdomains", len(subdomains_map)),
            "total_endpoints": sitemap.get("total_endpoints", 0),
            "subdomains_sample": sub_names,
            "notable_endpoints_with_forms_or_params": notable_endpoints,
        },
        "grouped_findings_count": len(grouped),
        "findings": ordered_groups,
    }

    if finding_index is not None and 0 <= finding_index < len(findings):
        digest["focused_finding"] = _compact_finding(findings[finding_index], finding_index)

    return json.dumps(digest, indent=2)


def _extract_reply_text(data: dict[str, Any]) -> str:
    candidates = data.get("candidates") or []
    if not candidates:
        block_reason = (data.get("promptFeedback") or {}).get("blockReason")
        if block_reason:
            raise GeminiAPIError(f"Gemini blocked the prompt ({block_reason}).")
        raise GeminiAPIError("Gemini returned no response candidates.")

    content = candidates[0].get("content") or {}
    parts = content.get("parts") or []
    visible_texts = [
        str(part["text"])
        for part in parts
        if isinstance(part, dict) and part.get("text") and not part.get("thought")
    ]
    if not visible_texts:
        visible_texts = [
            str(part["text"]) for part in parts if isinstance(part, dict) and part.get("text")
        ]
    reply = "\n".join(visible_texts).strip()
    if not reply:
        finish_reason = candidates[0].get("finishReason", "UNKNOWN")
        raise GeminiAPIError(f"Gemini returned an empty response (finishReason={finish_reason}).")
    return reply


def call_gemini(
    contents: list[dict[str, Any]],
    system_instruction: str,
    *,
    api_key: str | None = None,
    model: str | None = None,
    temperature: float = 0.25,
    max_output_tokens: int = 4096,
    timeout: int = 90,
) -> tuple[str, str]:
    """Send a generateContent request to the Gemini API and return (text, model)."""
    resolved_key, resolved_model = get_gemini_config(api_key, model)
    if not resolved_key:
        raise GeminiConfigError(
            "Gemini API key is not configured. Set GEMINI_API_KEY in .env or provide a key in the AI panel."
        )

    url = f"{GEMINI_API_BASE}/{resolved_model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": contents,
        "generationConfig": {
            "temperature": temperature,
            "maxOutputTokens": max_output_tokens,
        },
    }

    resp = None
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            resp = requests.post(
                url,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": resolved_key,
                },
                json=payload,
                timeout=timeout,
            )
        except requests.RequestException as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(1.5)
                continue
            raise GeminiAPIError(f"Failed to reach Gemini API: {exc}") from exc

        if resp.status_code in {429, 500, 502, 503, 504} and attempt == 0:
            time.sleep(1.5)
            continue
        break

    assert resp is not None

    if resp.status_code >= 400:
        detail = ""
        try:
            err_json = resp.json()
            detail = (err_json.get("error") or {}).get("message") or resp.text[:300]
        except ValueError:
            detail = resp.text[:300]
        raise GeminiAPIError(f"Gemini API error ({resp.status_code}): {detail}")

    try:
        data = resp.json()
    except ValueError as exc:
        raise GeminiAPIError("Gemini API returned non-JSON output.") from exc

    return _extract_reply_text(data), resolved_model


def generate_report_summary(
    scan: dict[str, Any],
    *,
    api_key: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Generate a structured AI executive summary and remediation roadmap for a scan."""
    scan_context = build_scan_context(scan)
    system_instruction = (
        "You are Tarspectra AI, a senior application security engineer analyzing a web vulnerability scan report.\n"
        "Ground every claim strictly in the provided scan JSON. Do not invent findings, CVEs, or endpoints that are not in the data.\n"
        "Provide clear, defensive, actionable engineering guidance and code/server configuration remediations.\n\n"
        f"SCAN REPORT DATA:\n{scan_context}"
    )
    prompt = (
        "Analyze this complete scan report and produce a concise, well-structured Markdown report with these exact sections:\n"
        "## Executive Risk Summary\n"
        "- Overall risk posture, target scope, subdomains/endpoints coverage, and severity breakdown.\n\n"
        "## Top Findings & Attack Surface Observations\n"
        "- Group related findings (e.g., repeated cookie/header issues vs tool-verified findings like Nuclei/Nikto/Nmap/sqlmap/Shodan) and explain real-world impact.\n\n"
        "## Prioritized Remediation Plan\n"
        "- Organize into **Immediate (P0/P1)**, **Short-Term (P2)**, and **Defense-in-Depth Hardening (P3)**.\n"
        "- Include concrete configuration or code snippets (e.g., Nginx/Apache security headers, cookie flags, TLS cipher configuration, CSRF tokens, input/SQL parameterization) tailored to the findings present.\n\n"
        "## Verification & Next Steps\n"
        "- Safe verification checks (such as non-destructive curl header/TLS checks) to confirm each fix after deployment."
    )

    text, used_model = call_gemini(
        [{"role": "user", "parts": [{"text": prompt}]}],
        system_instruction,
        api_key=api_key,
        model=model,
        temperature=0.2,
        max_output_tokens=8192,
    )
    return {
        "summary_markdown": text,
        "model": used_model,
    }


def chat_about_scan(
    scan: dict[str, Any],
    messages: list[dict[str, Any]],
    *,
    finding_index: int | None = None,
    api_key: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Answer multi-turn user questions about the scan report or a specific finding."""
    if not isinstance(messages, list) or not messages:
        raise GeminiConfigError("Provide at least one chat message.")

    normalized_contents: list[dict[str, Any]] = []
    for msg in messages[-20:]:
        if not isinstance(msg, dict):
            continue
        raw_role = str(msg.get("role") or "user").lower()
        role = "model" if raw_role in {"model", "assistant"} else "user"
        text = str(msg.get("text") or msg.get("content") or "").strip()
        if not text:
            continue
        normalized_contents.append({"role": role, "parts": [{"text": text[:4000]}]})

    if not normalized_contents or normalized_contents[-1]["role"] != "user":
        raise GeminiConfigError("The latest message must be a non-empty user message.")

    scan_context = build_scan_context(scan, finding_index=finding_index)
    findings = scan.get("consolidated_findings") or []
    focused_meta = None
    if finding_index is not None and 0 <= finding_index < len(findings):
        focused_meta = _compact_finding(findings[finding_index], finding_index)

    focus_note = (
        f"The user is currently asking specifically about focused_finding #{finding_index} "
        f"({focused_meta['title']}). Prioritize explaining its root cause, evidence, false-positive likelihood, "
        "safe verification steps, and concrete remediation."
        if focused_meta
        else "Answer in the context of the full scan report, referencing specific findings, endpoints, or tools when relevant."
    )

    system_instruction = (
        "You are Tarspectra AI, an embedded cybersecurity assistant inside the Tarspectra Web Vulnerability Scanner UI.\n"
        "Rules:\n"
        "1. Base your answers strictly on the provided SCAN REPORT DATA and general defensive security engineering knowledge.\n"
        "2. Never fabricate findings, URLs, CVEs, or evidence not present in the scan data.\n"
        "3. Provide defensive, educational, and non-destructive verification guidance (e.g., safe curl header inspection, configuration review, code-level fixes). Do not generate weaponized exploit payloads.\n"
        "4. Use concise, scannable Markdown with fenced code blocks for remediation configs or safe verification commands.\n"
        f"5. {focus_note}\n\n"
        f"SCAN REPORT DATA:\n{scan_context}"
    )

    reply, used_model = call_gemini(
        normalized_contents,
        system_instruction,
        api_key=api_key,
        model=model,
        temperature=0.3,
        max_output_tokens=4096,
    )
    return {
        "reply": reply,
        "model": used_model,
        "focused_finding": focused_meta,
    }
