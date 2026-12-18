import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from webapp import ai_assistant, server


SAMPLE_SCAN = {
    "id": "scan_test_01",
    "target": "https://example.test",
    "status": "completed",
    "started_at": "2026-12-06T00:00:00+00:00",
    "finished_at": "2026-12-06T00:01:00+00:00",
    "progress": {
        "subdomains_found": 2,
        "pages_found": 5,
        "pages_scanned": 5,
        "total_findings": 3,
    },
    "summary": {
        "total_pages": 5,
        "total_findings": 3,
        "by_severity": {"high": 1, "medium": 1, "low": 1},
        "by_source": {"nuclei": 1, "passive_check": 2},
    },
    "consolidated_findings": [
        {
            "source": "nuclei",
            "title": "[Nuclei] Exposed .env File",
            "uri": "https://example.test/.env",
            "severity": "high",
            "confidence": "VERIFIED",
            "evidence": "Matched DB_PASSWORD=secret",
            "remediation": "Block access to dotfiles and rotate exposed credentials.",
            "curl_command": "curl -i https://example.test/.env",
        },
        {
            "id": "cookie_without_secure",
            "type": "Cookie missing Secure attribute",
            "severity": "medium",
            "confidence": "medium",
            "evidence": "Cookie 'session' lacks Secure.",
            "remediation": "Set Secure on session cookies.",
            "source": "passive_check",
            "url": "https://example.test/",
        },
        {
            "id": "cookie_without_secure",
            "type": "Cookie missing Secure attribute",
            "severity": "medium",
            "confidence": "medium",
            "evidence": "Cookie 'session' lacks Secure.",
            "remediation": "Set Secure on session cookies.",
            "source": "passive_check",
            "url": "https://example.test/login",
        },
        {
            "id": "cookie_without_samesite",
            "type": "Cookie missing SameSite attribute",
            "severity": "low",
            "confidence": "medium",
            "evidence": "Cookie 'session' lacks SameSite.",
            "remediation": "Set SameSite=Lax on session cookies.",
            "source": "passive_check",
            "url": "https://example.test/",
        },
    ],
    "sitemap": {
        "root_domain": "example.test",
        "total_subdomains": 2,
        "total_endpoints": 5,
        "subdomains": {
            "example.test": {
                "endpoints": [
                    {"path": "/login", "path_with_query": "/login", "forms_count": 1, "params": ["next"], "status_code": 200}
                ]
            }
        },
    },
    "ai_summary": None,
}


class AiAssistantTests(unittest.TestCase):
    def test_build_scan_context_groups_duplicates_and_includes_focused_finding(self):
        ctx_raw = ai_assistant.build_scan_context(SAMPLE_SCAN, finding_index=0)
        ctx = json.loads(ctx_raw)

        self.assertEqual(ctx["target"], "https://example.test")
        self.assertEqual(ctx["grouped_findings_count"], 2)
        self.assertEqual(ctx["findings"][0]["severity"], "high")
        self.assertEqual(ctx["findings"][1]["occurrences"], 2)
        self.assertEqual(ctx["findings"][1]["title"], "Cookie missing Secure attribute")
        self.assertNotIn("SameSite", ctx_raw)
        self.assertEqual(ctx["focused_finding"]["index"], 0)
        self.assertEqual(ctx["focused_finding"]["url"], "https://example.test/.env")

    def test_consolidate_findings_drops_informational_and_keeps_all_affected_urls(self):
        from analyzer.reporting import consolidate_findings
        from analyzer.security_checks import run_passive_security_checks

        pages = []
        for i in range(15):
            resp = {
                "url": f"https://example.test/p{i}",
                "status_code": 200,
                "content_type": "text/html",
                "headers": {
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "strict-origin",
                    "Permissions-Policy": "geolocation=()",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Set-Cookie": "sid=abc; HttpOnly",
                },
                "forms_detail": [],
            }
            pages.append({"url": resp["url"], "passive_findings": run_passive_security_checks(resp)})

        consolidated = consolidate_findings(pages)
        ids = {f.get("id") for f in consolidated}
        self.assertNotIn("cookie_without_samesite", ids)
        self.assertEqual(len(consolidated), 1)
        self.assertEqual(consolidated[0]["id"], "cookie_without_secure")
        self.assertEqual(consolidated[0]["affected_count"], 15)
        self.assertEqual(len(consolidated[0]["affected_urls"]), 15)

    def test_load_dotenv_and_get_gemini_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text('GEMINI_API_KEY="test-key-123"\nGEMINI_MODEL=models/gemini-flash-latest\n', encoding="utf-8")
            with patch.dict("os.environ", {}, clear=True):
                ai_assistant.load_dotenv(env_file)
                key, model = ai_assistant.get_gemini_config()
                self.assertEqual(key, "test-key-123")
                self.assertEqual(model, "gemini-flash-latest")

    def test_extract_reply_text_skips_thought_parts(self):
        payload = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {"text": "internal thought", "thought": True},
                            {"text": "## Executive Summary\nFix the exposed .env file."},
                        ]
                    }
                }
            ]
        }
        self.assertEqual(ai_assistant._extract_reply_text(payload), "## Executive Summary\nFix the exposed .env file.")

    @patch("webapp.ai_assistant.requests.post")
    def test_chat_about_scan_posts_to_gemini_and_returns_reply(self, mock_post):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": "Restrict access to /.env immediately."}]}}]
        }
        mock_post.return_value = mock_resp

        with patch.dict("os.environ", {"GEMINI_API_KEY": "unit-key", "GEMINI_MODEL": "gemini-flash-latest"}, clear=True):
            result = ai_assistant.chat_about_scan(
                SAMPLE_SCAN,
                [{"role": "user", "text": "How do I fix finding 0?"}],
                finding_index=0,
            )

        self.assertEqual(result["reply"], "Restrict access to /.env immediately.")
        self.assertEqual(result["model"], "gemini-flash-latest")
        self.assertEqual(result["focused_finding"]["index"], 0)
        call_kwargs = mock_post.call_args.kwargs
        self.assertEqual(call_kwargs["headers"]["x-goog-api-key"], "unit-key")

    def test_server_ai_endpoints_status_summary_caching_and_chat(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            with patch.object(server, "REPORT_ROOT", tmp_root):
                test_store = server.ScanStore()
                scan_id = "abc123def456"
                with test_store._lock:
                    test_store._items[scan_id] = json.loads(json.dumps(SAMPLE_SCAN))
                    test_store._items[scan_id]["id"] = scan_id

                with patch.object(server, "STORE", test_store), patch.dict(
                    "os.environ", {"GEMINI_API_KEY": "srv-key", "GEMINI_MODEL": "gemini-flash-latest"}, clear=True
                ):
                    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.DashboardHandler)
                    port = httpd.server_address[1]
                    t = threading.Thread(target=httpd.serve_forever, daemon=True)
                    t.start()
                    try:
                        conn = HTTPConnection("127.0.0.1", port, timeout=10)
                        conn.request("GET", "/api/ai/status")
                        res = conn.getresponse()
                        status_data = json.loads(res.read().decode("utf-8"))
                        self.assertEqual(res.status, 200)
                        self.assertTrue(status_data["configured"])
                        self.assertEqual(status_data["model"], "gemini-flash-latest")
                        self.assertNotIn("srv-key", json.dumps(status_data))

                        with patch("webapp.server.generate_report_summary") as mock_gen:
                            mock_gen.return_value = {
                                "summary_markdown": "## Executive Risk Summary\nHigh risk .env exposure.",
                                "model": "gemini-flash-latest",
                            }
                            conn.request("POST", f"/api/scans/{scan_id}/ai-summary", body="{}", headers={"Content-Type": "application/json", "Content-Length": "2"})
                            res1 = conn.getresponse()
                            body1 = json.loads(res1.read().decode("utf-8"))
                            self.assertEqual(res1.status, 200)
                            self.assertFalse(body1["cached"])
                            self.assertIn("Executive Risk Summary", body1["ai_summary"]["summary_markdown"])

                            # Second call should return cached summary without calling Gemini again
                            conn.request("POST", f"/api/scans/{scan_id}/ai-summary", body="{}", headers={"Content-Type": "application/json", "Content-Length": "2"})
                            res2 = conn.getresponse()
                            body2 = json.loads(res2.read().decode("utf-8"))
                            self.assertEqual(res2.status, 200)
                            self.assertTrue(body2["cached"])
                            self.assertEqual(mock_gen.call_count, 1)

                        with patch("webapp.server.chat_about_scan") as mock_chat:
                            mock_chat.return_value = {
                                "reply": "Block dotfiles in Nginx.",
                                "model": "gemini-flash-latest",
                                "focused_finding": {"index": 0, "title": "[Nuclei] Exposed .env File"},
                            }
                            chat_payload = json.dumps({"messages": [{"role": "user", "text": "Fix this"}], "finding_index": 0})
                            conn.request(
                                "POST",
                                f"/api/scans/{scan_id}/ai-chat",
                                body=chat_payload,
                                headers={"Content-Type": "application/json", "Content-Length": str(len(chat_payload))},
                            )
                            res_chat = conn.getresponse()
                            chat_body = json.loads(res_chat.read().decode("utf-8"))
                            self.assertEqual(res_chat.status, 200)
                            self.assertEqual(chat_body["reply"], "Block dotfiles in Nginx.")

                        for route in ("/", "/home", "/scan", "/report", "/sitemap", "/ai-report", "/history"):
                            conn.request("GET", route)
                            page_res = conn.getresponse()
                            html = page_res.read().decode("utf-8")
                            self.assertEqual(page_res.status, 200, f"Route {route} failed")
                            self.assertIn('id="page-home"', html)
                            self.assertIn('id="page-ai-report"', html)
                            self.assertIn('id="ai-fab-btn"', html)
                    finally:
                        httpd.shutdown()
                        httpd.server_close()


if __name__ == "__main__":
    unittest.main()
