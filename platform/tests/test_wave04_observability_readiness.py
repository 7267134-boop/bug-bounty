"""Wave 04 observability, secret log redaction, readiness 503, Prometheus & pre-flight tests."""

from __future__ import annotations

import importlib
import json
import logging
import os
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

HUMAN_TOKEN = "w4-live-human-token-abcdef1234567890"
MCP_TOKEN = "w4-live-mcp-token-0987654321fedcba"


class TestWave04ObservabilityAndReadiness(unittest.TestCase):
    """Verifies Wave 04 logging redaction, X-Request-ID, /readyz 503, /metrics/prometheus & preflight."""

    def test_json_formatter_redacts_sensitive_keys_and_secret_patterns(self):
        from common.logging_setup import JsonFormatter, reset_request_id, set_request_id

        fmt = JsonFormatter()
        tok = set_request_id("req-trace-42")
        try:
            rec = logging.LogRecord(
                name="master.test",
                level=logging.ERROR,
                pathname=__file__,
                lineno=1,
                msg="auth failed Bearer supersecret99999999 on postgresql://admin:S3cr3tPass@db:5432/bb and AKIAIOSFODNN7EXAMPLE",
                args=(),
                exc_info=None,
            )
            rec.api_token = "raw-token-value"
            rec.nested = {"password": "my-db-password", "safe": "ok"}
            out = json.loads(fmt.format(rec))
        finally:
            reset_request_id(tok)

        self.assertEqual(out["request_id"], "req-trace-42")
        self.assertEqual(out["api_token"], "<REDACTED>")
        self.assertEqual(out["nested"]["password"], "<REDACTED>")
        self.assertEqual(out["nested"]["safe"], "ok")
        self.assertNotIn("supersecret99999999", out["msg"])
        self.assertNotIn("S3cr3tPass", out["msg"])
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out["msg"])
        self.assertIn("<REDACTED>", out["msg"])
        self.assertIn("<REDACTED_AWS_KEY>", out["msg"])

    def test_live_fastapi_readyz_503_request_id_and_prometheus_scrape(self):
        from fastapi.testclient import TestClient

        env = {
            "MASTER_API_TOKEN": HUMAN_TOKEN,
            "MCP_API_TOKEN": MCP_TOKEN,
            "POSTGRES_PASSWORD": "w4-pg-password-987654",
            "REDIS_PASSWORD": "w4-redis-password-123456",
            "PG_DSN": "postgresql://localhost/test",
            "REDIS_URL": "redis://localhost:6379/0",
            "WORKFLOWS_DIR": os.path.abspath("workflows"),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            if "asyncpg" not in sys.modules:
                sys.modules["asyncpg"] = mock.MagicMock()
            if "redis" not in sys.modules:
                r_mod = mock.MagicMock()
                sys.modules["redis"] = r_mod
                sys.modules["redis.asyncio"] = r_mod.asyncio

            from common.config import load_settings
            from master import api as api_mod

            importlib.reload(api_mod)
            app = api_mod.create_app()
            api_mod.STATE["settings"] = load_settings()
            client = TestClient(app)

            # 1. X-Request-ID echoes valid ID and replaces unsafe/CRLF ID
            r_ok = client.get("/healthz", headers={"X-Request-ID": "trace-abc-123"})
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(r_ok.headers.get("x-request-id"), "trace-abc-123")

            r_bad = client.get("/healthz", headers={"X-Request-ID": "bad<script>id"})
            self.assertEqual(r_bad.status_code, 200)
            self.assertNotEqual(r_bad.headers.get("x-request-id"), "bad<script>id")
            self.assertRegex(r_bad.headers.get("x-request-id", ""), r"^[a-f0-9]{24}$")

            # 2. /readyz returns 503 when pool/queue unavailable or ping raises
            api_mod.STATE["pool"] = None
            api_mod.STATE["queue"] = mock.AsyncMock(ping=mock.AsyncMock(side_effect=RuntimeError("redis down")))
            r_deg = client.get("/readyz")
            self.assertEqual(r_deg.status_code, 503)
            self.assertEqual(r_deg.json()["status"], "degraded")

            # 3. /readyz returns 200 when both PostgreSQL & Redis respond healthy
            api_mod.STATE["pool"] = mock.AsyncMock(fetchval=mock.AsyncMock(return_value=1))
            api_mod.STATE["queue"] = mock.AsyncMock(ping=mock.AsyncMock(return_value=True))
            r_ready = client.get("/readyz")
            self.assertEqual(r_ready.status_code, 200)
            self.assertEqual(r_ready.json()["status"], "ok")

            # 4. /metrics/prometheus returns native text/plain 0.0.4 with escaped labels
            fake_snap = {
                "workers_alive": 2,
                "findings_total": 10,
                "findings_new": 3,
                "findings_unvalidated": 1,
                "scans": {'ok"quoted': 4},
                "tasks": {"running": 1},
            }
            with mock.patch.object(api_mod.database, "metrics_snapshot", new=mock.AsyncMock(return_value=fake_snap)):
                r_unauth = client.get("/metrics/prometheus")
                self.assertEqual(r_unauth.status_code, 401)

                r_prom = client.get("/metrics/prometheus", headers={"X-API-Token": HUMAN_TOKEN})
                self.assertEqual(r_prom.status_code, 200)
                self.assertIn("text/plain", r_prom.headers.get("content-type", ""))
                self.assertIn("bb_workers_alive 2", r_prom.text)
                self.assertIn('bb_scans{status="ok\\"quoted"} 4', r_prom.text)

    def test_preflight_cli_blocks_placeholders_and_passes_valid_env(self):
        script = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "preflight_check.py"
        self.assertTrue(script.is_file())

        # Missing / placeholder secrets -> exit 1
        bad_env = {
            "PATH": os.environ.get("PATH", ""),
            "POSTGRES_PASSWORD": "changeme",
            "REDIS_PASSWORD": "changeme",
            "MASTER_API_TOKEN": "same-token-123456",
            "MCP_API_TOKEN": "same-token-123456",
            "WORKER_DB_PASSWORD": "changeme",
        }
        res_bad = subprocess.run(
            [sys.executable, str(script), "--json"],
            env=bad_env, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(res_bad.returncode, 1)
        payload_bad = json.loads(res_bad.stdout)
        self.assertFalse(payload_bad["ok"])

        # Valid production secrets -> exit 0
        good_env = {
            "PATH": os.environ.get("PATH", ""),
            "POSTGRES_PASSWORD": "prod-pg-strong-password-998877",
            "REDIS_PASSWORD": "prod-redis-strong-password-776655",
            "MASTER_API_TOKEN": HUMAN_TOKEN,
            "MCP_API_TOKEN": MCP_TOKEN,
            "WORKER_DB_PASSWORD": "prod-worker-strong-password-554433",
        }
        res_good = subprocess.run(
            [sys.executable, str(script), "--json"],
            env=good_env, capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(res_good.returncode, 0, res_good.stdout + res_good.stderr)
        payload_good = json.loads(res_good.stdout)
        self.assertTrue(payload_good["ok"])

    def test_production_runbook_exists(self):
        runbook = pathlib.Path(__file__).resolve().parents[2] / "docs" / "PRODUCTION_RUNBOOK.md"
        self.assertTrue(runbook.is_file())
        text = runbook.read_text(encoding="utf-8")
        self.assertIn("preflight_check.py", text)
        self.assertIn("/metrics/prometheus", text)
        self.assertIn("503", text)


if __name__ == "__main__":
    unittest.main()
