"""Live VM integration tests exercising real FastAPI HTTP routes, real
sandboxed subprocess execution, and real loopback HTTP server interactions.

Runs directly on the VM with zero mocks for FastAPI, Starlette, Pydantic,
cryptography, POSIX subprocess rlimits, and HTTP networking (loopback only).
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HUMAN_TOKEN = "live-human-token-9f8e7d6c5b4a3210"
MCP_TOKEN = "live-mcp-token-0123456789abcdef"


class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):
        if self.path == "/admin-redirect":
            # Simulates a 403 endpoint that redirects on dot-slash to a 200 login page
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"Forbidden")
        elif self.path == "/admin-redirect/.":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
        elif self.path == "/login":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Login Page")
        elif self.path == "/admin-real-bypass":
            if self.headers.get("X-Original-URL") == "/admin-real-bypass":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SECRET_ADMIN_PANEL_CONTENT")
            else:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"Forbidden")
        elif self.path == "/redirect-target":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class TestLiveVmIntegration(unittest.TestCase):
    """Real live execution on the VM."""

    def test_live_fastapi_http_security_routes(self):
        from fastapi.testclient import TestClient

        env = {
            "MASTER_API_TOKEN": HUMAN_TOKEN,
            "MCP_API_TOKEN": MCP_TOKEN,
            "POSTGRES_PASSWORD": "live-test-pg-pass-987654321",
            "REDIS_PASSWORD": "live-test-redis-pass-123456",
            "PG_DSN": "postgresql://localhost/test",
            "REDIS_URL": "redis://localhost:6379/0",
            "WORKFLOWS_DIR": os.path.abspath("workflows"),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            # Import master.api cleanly with stubbed asyncpg/redis if absent
            if "asyncpg" not in sys.modules:
                sys.modules["asyncpg"] = mock.MagicMock()
            if "redis" not in sys.modules:
                r_mod = mock.MagicMock()
                sys.modules["redis"] = r_mod
                sys.modules["redis.asyncio"] = r_mod.asyncio

            import importlib
            from master import api as api_mod
            importlib.reload(api_mod)
            app = api_mod.create_app()

            # Bypass DB/Redis startup lifespan; test live HTTP routes directly
            client = TestClient(app)

            # 1. /healthz live 200
            r = client.get("/healthz")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json(), {"status": "alive"})

            # 2. / dashboard sets unique per-request CSP nonce + Cache-Control: no-store
            r1 = client.get("/")
            r2 = client.get("/")
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.headers.get("cache-control"), "no-store")
            self.assertEqual(r1.headers.get("x-frame-options"), "DENY")
            self.assertIn("script-src 'nonce-", r1.headers.get("content-security-policy", ""))
            self.assertNotEqual(
                r1.headers.get("content-security-policy"),
                r2.headers.get("content-security-policy"),
            )

            # 3a. Fail-closed 503 before settings initialized
            self.assertEqual(client.get("/api/v1/workflows").status_code, 503)
            from common.config import load_settings
            api_mod.STATE["settings"] = load_settings()
            # 3b. Auth gate: missing/bad token -> 401, valid token -> 200 on /api/v1/workflows
            self.assertEqual(client.get("/api/v1/workflows").status_code, 401)
            r_wf = client.get(
                "/api/v1/workflows",
                headers={"X-API-Token": HUMAN_TOKEN},
            )
            self.assertEqual(r_wf.status_code, 200)
            self.assertIn("focused", r_wf.json().get("workflows", []))

            # 4. Workflow path traversal blocked with 422 by Pydantic validator
            r_trav = client.post(
                "/api/v1/scans",
                headers={"X-API-Token": HUMAN_TOKEN},
                json={"program": "demo", "workflow": "../../etc/passwd", "targets": ["example.com"]},
            )
            self.assertEqual(r_trav.status_code, 422)

            # 5. Pillar B: MCP token denied 403 on human-only triage endpoint
            r_mcp = client.patch(
                "/api/v1/findings/00000000-0000-0000-0000-000000000001/triage",
                headers={"X-API-Token": MCP_TOKEN},
                json={"validated_by": "bot", "notes": "auto"},
            )
            self.assertEqual(r_mcp.status_code, 403)

    def test_live_executor_sandboxed_subprocess(self):
        from worker.executor import Executor
        from worker.tools.base import ToolContext
        from worker.tools.registry import resolve_tool

        ex = Executor(max_output_bytes=65536)
        tool = resolve_tool("builtin.noop", ["builtin.noop"])
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ToolContext(
                task_id="live-exec-1", scan_id="s1", program_id="p1",
                step_name="noop", target="example.com", params={},
                attempt=1, timeout_secs=10, max_output_bytes=65536,
                workdir=tmp, rate_limit_rps=10.0,
            )
            argv = tool.build_argv(ctx)
            res = ex.run(argv, ctx)
            self.assertTrue(res.ok, f"Executor failed: rc={res.return_code}, stderr={res.stderr}")
            self.assertEqual(res.return_code, 0)
            findings = tool.parse(res, ctx)
            self.assertIsInstance(findings, list)

    def test_live_loopback_bypass403_no_redirect_and_real_bypass(self):
        from worker.tools.routing_tools import Bypass403Tool, _BYPASS403_SCRIPT
        from worker.tools.base import ExecResult, ToolContext
        from worker.tools.drivers import interactsh as drv

        server = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Verify interactsh._get does NOT follow 302 redirects
            status = drv._fetch_no_raise(f"http://127.0.0.1:{port}/redirect-target", timeout=5)
            # urllib raises HTTPError(302) when _NoRedirect returns None -> _fetch_no_raise returns None
            self.assertIsNone(status)

            # 2. Live execute _BYPASS403_SCRIPT against both endpoints
            with tempfile.TemporaryDirectory() as tmp:
                inp = os.path.join(tmp, "urls.txt")
                with open(inp, "w", encoding="utf-8") as fh:
                    fh.write(f"http://127.0.0.1:{port}/admin-redirect\n")
                    fh.write(f"http://127.0.0.1:{port}/admin-real-bypass\n")
                proc = subprocess.run(
                    [sys.executable, "-c", _BYPASS403_SCRIPT, inp],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ctx = ToolContext(
                    task_id="live-403", scan_id="s1", program_id="p1",
                    step_name="bypass403", target="127.0.0.1", params={},
                    attempt=1, timeout_secs=15, max_output_bytes=65536,
                    workdir=tmp, rate_limit_rps=10.0, input_file=inp,
                )
                findings = Bypass403Tool().parse(
                    ExecResult(proc.returncode, proc.stdout, proc.stderr, 10), ctx
                )
                # /admin-redirect (302->200) MUST NOT appear!
                matched_urls = [f["matched_at"] for f in findings]
                self.assertNotIn(f"http://127.0.0.1:{port}/admin-redirect", matched_urls)
                # /admin-real-bypass (403->200 via X-Original-URL) MUST appear!
                self.assertIn(f"http://127.0.0.1:{port}/admin-real-bypass", matched_urls)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
