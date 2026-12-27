"""Wave 02 (P1) Hardening & Regression Test Suite.

Covers:
  - NET-01: Downstream rate_limit_rps propagation in _READY_TASKS_SQL and
            _dispatch_ready_tasks(), plus per-program TokenBucket enforcement.
  - NET-02: Interactsh driver correlation-id on /register, verified TLS for
            collaborator endpoints, and real list-shaped /poll decryption.
  - BLD-01: master/Dockerfile includes docs/tool_docs/he.json; worker/Dockerfile
            has zero duplicate go install lines, zero @latest pins, includes amass,
            and exposes opt-in browser/corsy build args.
  - REP-01: master/reporting.py to_html() preserves full cors_misconfig PoC cURL
            (does not truncate to Origin header).
  - TOOL-01: Active tool parameter clamping (ffuf/arjun/sqlmap/trufflehog/dalfox/
             gowitness/katana/nuclei/corsy/wpscan), wpscan API token kept out of
             argv, bypass403 400/401/402 false-positive elimination, worker
             mkdtemp cleanup, out-of-scope finding filtering, and focused.yaml
             sqli_validation dependency on crawl_urls.

100% offline, unittest & pytest compatible, zero sys.modules pollution.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import pathlib
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

_STUBBED_MODULES: dict[str, types.ModuleType | None] = {}


def _install_offline_stubs() -> None:
    """Install minimal stubs only for optional third-party packages absent offline."""
    global _STUBBED_MODULES

    def _stub(name: str, mod: types.ModuleType) -> None:
        if name not in sys.modules:
            _STUBBED_MODULES[name] = None
            sys.modules[name] = mod

    try:
        import asyncpg  # noqa: F401
    except ModuleNotFoundError:
        m = types.ModuleType("asyncpg")
        m.Pool = object
        _stub("asyncpg", m)

    try:
        import redis  # noqa: F401
    except ModuleNotFoundError:
        r_pkg = types.ModuleType("redis")
        r_async = types.ModuleType("redis.asyncio")
        r_async.Redis = object
        r_pkg.asyncio = r_async
        _stub("redis", r_pkg)
        _stub("redis.asyncio", r_async)

    try:
        import fastapi  # noqa: F401
    except ModuleNotFoundError:
        fa = types.ModuleType("fastapi")

        class _HTTPException(Exception):
            def __init__(self, status_code: int = 500, detail: str = ""):
                super().__init__(detail)
                self.status_code = status_code
                self.detail = detail

        class _FastAPI:
            def __init__(self, *a, **kw):
                self.routes = []

            def _dec(self, *a, **kw):
                return lambda fn: fn

            get = post = patch = put = delete = middleware = _dec

        fa.FastAPI = _FastAPI
        fa.Depends = lambda fn=None: fn
        fa.Header = lambda default="": default
        fa.HTTPException = _HTTPException
        fa.Request = object
        resp_mod = types.ModuleType("fastapi.responses")
        resp_mod.HTMLResponse = lambda *a, **kw: (a, kw)
        resp_mod.JSONResponse = lambda *a, **kw: (a, kw)
        resp_mod.PlainTextResponse = lambda *a, **kw: (a, kw)
        _stub("fastapi", fa)
        _stub("fastapi.responses", resp_mod)

    try:
        import pydantic  # noqa: F401
    except ModuleNotFoundError:
        pm = types.ModuleType("pydantic")

        class _BaseModel:
            def __init__(self, **kw):
                for k, v in kw.items():
                    setattr(self, k, v)

            @classmethod
            def model_validate(cls, data):
                return cls(**data)

        pm.BaseModel = _BaseModel
        pm.Field = lambda default=None, **kw: default
        pm.field_validator = lambda *a, **kw: (lambda fn: fn)
        _stub("pydantic", pm)


def setUpModule() -> None:
    _install_offline_stubs()


def tearDownModule() -> None:
    for name in list(_STUBBED_MODULES):
        sys.modules.pop(name, None)
    _STUBBED_MODULES.clear()


# ========================================================================= #
# NET-01: Downstream rate_limit_rps propagation & worker enforcement        #
# ========================================================================= #
class TestNet01RateLimitPropagation(unittest.TestCase):
    def test_ready_tasks_sql_selects_program_max_rate_rps(self) -> None:
        from common import db as database

        sql = database._READY_TASKS_SQL.lower()
        self.assertIn("join programs", sql)
        self.assertIn("max_rate_rps", sql)

    def test_dispatch_ready_tasks_propagates_rate_limit_rps(self) -> None:
        from master import api as master_api

        fake_rows = [
            {
                "task_id": "11111111-1111-1111-1111-111111111111",
                "idempotency_key": "k1",
                "scan_id": "22222222-2222-2222-2222-222222222222",
                "program_id": "33333333-3333-3333-3333-333333333333",
                "step_name": "probe_web",
                "tool": "httpx",
                "payload": {"target": "app.example.com", "threads": 5},
                "max_attempts": 2,
                "max_rate_rps": 3.5,
            }
        ]
        enqueued: list[dict] = []

        class _FakeQueue:
            async def enqueue_many(self, msgs):
                enqueued.extend(msgs)

        with mock.patch.object(
            master_api.database, "ready_tasks", create=True, new=mock.AsyncMock(return_value=fake_rows)
        ), mock.patch.object(
            master_api.database, "mark_dispatched", create=True, new=mock.AsyncMock()
        ):
            count = asyncio.run(master_api._dispatch_ready_tasks(object(), _FakeQueue()))

        self.assertEqual(count, 1)
        self.assertEqual(len(enqueued), 1)
        self.assertEqual(enqueued[0].get("rate_limit_rps"), 3.5)

    def test_worker_enforces_per_program_rate_bucket(self) -> None:
        from common.events import TaskMessage
        from common.testing import make_test_settings
        from worker.main import Worker

        w = object.__new__(Worker)
        w.settings = make_test_settings(worker_rate_rps=50.0)
        w._program_buckets = {}

        class _DummyTool:
            rate_limit_rps = 40.0

        msg = TaskMessage(
            task_id="t1", idempotency_key="k1", scan_id="s1",
            program_id="prog-strict", step_name="probe_web", tool="httpx",
            target="app.example.com", rate_limit_rps=2.5,
        )
        eff = w._effective_rate(_DummyTool(), msg)
        self.assertEqual(eff, 2.5)
        bucket = w._program_bucket(msg.program_id, eff)
        self.assertEqual(bucket.rate, 2.5)


# ========================================================================= #
# NET-02: Interactsh protocol, correlation-id, TLS & list poll shape        #
# ========================================================================= #
class TestNet02InteractshProtocol(unittest.TestCase):
    def test_register_includes_correlation_id_and_uses_verified_tls(self) -> None:
        from worker.tools.drivers import interactsh as drv

        src = pathlib.Path(drv.__file__).read_text(encoding="utf-8")
        # _post_json must NOT use _UNVERIFIED_SSL
        post_fn = src.split("def _post_json", 1)[1].split("def _get", 1)[0]
        self.assertNotIn("_UNVERIFIED_SSL", post_fn)
        # /register payload must include correlation-id
        self.assertIn('"correlation-id"', src)

    def test_poll_handles_real_server_list_of_encrypted_items(self) -> None:
        from worker.tools.drivers import interactsh as drv

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
            fh.write("https://app.example.com/search?q=1\n")
            inpath = fh.name

        reg_bodies: list[dict] = []
        poll_urls: list[str] = []

        def fake_post(url, body, timeout):
            reg_bodies.append(body)
            return 200, {"message": "registration successful"}

        def fake_get(url, headers=None, timeout=10.0, verify_tls=True, **kwargs):
            poll_urls.append(url)
            self.assertTrue(verify_tls, "Collaborator /poll must verify TLS")
            return 200, json.dumps({
                "aes_key": "fake-key",
                "data": ["enc-item-1"],
            })

        def fake_decrypt(priv, aes_key_b64, data_b64):
            # Real interactsh server returns one JSON object per data[] entry
            nonce = captured_tokens[0]
            return json.dumps({
                "protocol": "dns",
                "unique-id": f"cid{nonce}",
                "remote-address": "1.2.3.4",
                "timestamp": "2026-12-27T00:00:00Z",
            }).encode("utf-8")

        captured_tokens: list[str] = []
        orig_plan = drv.build_probe_plan

        def spy_plan(cands, cid, host, max_urls):
            p = orig_plan(cands, cid, host, max_urls)
            captured_tokens.extend(t for _, t, _ in p)
            return p

        ticks = iter([0.0, 0.5, 5.0])
        try:
            with mock.patch.object(drv, "generate_keys", return_value=(object(), b"-----BEGIN PUBLIC KEY-----\nPUB\n-----END PUBLIC KEY-----\n")), \
                 mock.patch.object(drv, "_post_json", side_effect=fake_post), \
                 mock.patch.object(drv, "_get", side_effect=fake_get), \
                 mock.patch.object(drv, "_fetch_no_raise", return_value=200), \
                 mock.patch.object(drv, "decrypt_poll_response", side_effect=fake_decrypt), \
                 mock.patch.object(drv, "build_probe_plan", side_effect=spy_plan):
                import io
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = drv.run(
                        inpath, server="oast.pro", duration_secs=2, max_urls=5,
                        request_timeout=3, poll_interval=1.0,
                        _clock=lambda: next(ticks, 10.0), _sleep=lambda _: None,
                    )
        finally:
            os.unlink(inpath)

        self.assertEqual(rc, drv.EXIT_OK)
        self.assertEqual(len(reg_bodies), 2)  # /register + /deregister
        self.assertIn("correlation-id", reg_bodies[0])
        self.assertEqual(len(reg_bodies[0]["correlation-id"]), drv.CORRELATION_ID_LENGTH)
        out_lines = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(out_lines), 1)
        self.assertTrue(out_lines[0]["found"])
        self.assertEqual(out_lines[0]["protocol"], "dns")


# ========================================================================= #
# BLD-01: Dockerfiles hygiene, pinned versions & he.json                    #
# ========================================================================= #
class TestBld01Dockerfiles(unittest.TestCase):
    def test_master_dockerfile_copies_tool_docs(self) -> None:
        text = (PLATFORM_ROOT / "master" / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(text, r"COPY\s+docs/tool_docs/?\s+/app/docs/tool_docs/")

    def test_worker_dockerfile_no_duplicates_no_latest_includes_amass(self) -> None:
        text = (PLATFORM_ROOT / "worker" / "Dockerfile").read_text(encoding="utf-8")
        non_comment = "\n".join(
            l for l in text.splitlines() if not l.lstrip().startswith("#")
        )
        # Zero @latest pins
        self.assertNotIn("@latest", non_comment)
        # Zero duplicate go install packages
        pkgs = re.findall(r"go\s+install\s+([^\s\\]+)", non_comment)
        self.assertEqual(len(pkgs), len(set(pkgs)), f"Duplicate go installs: {pkgs}")
        # amass included
        self.assertRegex(non_comment, r"\bamass\b")
        # Opt-in build arg for browser tools
        self.assertIn("INSTALL_BROWSER_TOOLS", non_comment)


# ========================================================================= #
# REP-01: HTML report preserves full cors_misconfig PoC                     #
# ========================================================================= #
class TestRep01HtmlCorsPoc(unittest.TestCase):
    def test_to_html_preserves_cors_misconfig_poc_url_and_header(self) -> None:
        from master.reporting import build_report, to_html

        material = {
            "scan": {
                "scan_id": "scan-1",
                "program_name": "acme",
                "workflow": "focused",
                "status": "completed",
                "requested_by": "analyst",
            },
            "findings": [
                {
                    "finding_id": "f-1",
                    "type": "cors_misconfig",
                    "severity": "medium",
                    "name": "CORS Origin Reflection",
                    "value": "https://api.example.com/v1/profile",
                    "matched_at": "https://api.example.com/v1/profile",
                }
            ],
        }
        report = build_report(material)
        html_out = to_html(report)
        self.assertIn("https://api.example.com/v1/profile", html_out)
        self.assertIn("Origin: https://cors-probe.example", html_out)
        self.assertNotIn("curl -sk -i &#x27;Origin:", html_out)


# ========================================================================= #
# TOOL-01: Active tool clamping, wpscan secret hygiene, bypass403, scope    #
# ========================================================================= #
class TestTool01Hardening(unittest.TestCase):
    def _ctx(self, workdir: str, params: dict, inputs: dict | None = None,
             rate: float = 10.0):
        from worker.tools.base import ToolContext

        return ToolContext(
            task_id="t-1", scan_id="s-1", program_id="p-1", step_name="step",
            target="app.example.com", params=params, attempt=1,
            timeout_secs=60, max_output_bytes=100_000, workdir=workdir,
            rate_limit_rps=rate, inputs=inputs or {},
            input_file=os.path.join(workdir, "in.txt"),
        )

    def test_sqlmap_clamps_level_risk_and_max_urls(self) -> None:
        from worker.tools.focused_scan import SqlmapTool

        with tempfile.TemporaryDirectory() as d:
            urls = [f"https://app.example.com/item?id={i}" for i in range(40)]
            ctx = self._ctx(d, {"level": 5, "risk": 3, "max_urls": 50},
                            inputs={"url_param": urls})
            argvs = SqlmapTool().build_argv_batch(ctx)
            self.assertLessEqual(len(argvs), 25)
            # Non-destructive ceiling: level <= 2, risk <= 2
            lvl = int(argvs[0][argvs[0].index("--level") + 1])
            rsk = int(argvs[0][argvs[0].index("--risk") + 1])
            self.assertLessEqual(lvl, 2)
            self.assertLessEqual(rsk, 2)

            # Explicit small max_urls is respected
            ctx2 = self._ctx(d, {"max_urls": 3}, inputs={"url_param": urls})
            self.assertEqual(len(SqlmapTool().build_argv_batch(ctx2)), 3)

    def test_ffuf_arjun_dalfox_gowitness_katana_clamped(self) -> None:
        from worker.tools.focused_scan import ArjunTool, FfufTool
        from worker.tools.focused import DalfoxTool, GowitnessTool
        from worker.tools.recon_vuln import KatanaTool, NucleiTool
        from worker.tools.base import ToolExecutionError

        with tempfile.TemporaryDirectory() as d:
            wl = os.path.join(d, "wl.txt")
            pathlib.Path(wl).write_text("admin\n", encoding="utf-8")

            from worker.tools import focused_scan as fs_mod
            with mock.patch.object(fs_mod, "ALLOWED_WORDLIST_DIRS", (d,)):
                ffuf_argvs = FfufTool().build_argv_batch(
                    self._ctx(d, {"wordlist": wl, "threads": 500},
                              inputs={"live_host": ["https://app.example.com"]}, rate=5.0)
                )
            t_val = int(ffuf_argvs[0][ffuf_argvs[0].index("-t") + 1])
            self.assertLessEqual(t_val, 50)
            self.assertIn("-rate", ffuf_argvs[0])

            arjun_argv = ArjunTool().build_argv(self._ctx(d, {"threads": 200}))
            self.assertLessEqual(int(arjun_argv[arjun_argv.index("-t") + 1]), 20)

            dalfox_argv = DalfoxTool().build_argv(self._ctx(d, {"workers": 999}))
            self.assertLessEqual(int(dalfox_argv[dalfox_argv.index("--worker") + 1]), 30)

            gw_argv = GowitnessTool().build_argv(self._ctx(d, {"timeout_secs": 999}))
            self.assertLessEqual(int(gw_argv[gw_argv.index("--timeout") + 1]), 60)

            kat_argv = KatanaTool().build_argv(self._ctx(d, {"depth": 99, "concurrency": 999}))
            self.assertLessEqual(int(kat_argv[kat_argv.index("-d") + 1]), 6)
            self.assertLessEqual(int(kat_argv[kat_argv.index("-c") + 1]), 30)

            with self.assertRaises(ToolExecutionError):
                NucleiTool().build_argv(self._ctx(d, {"severity": "high;rm -rf /"}))

    def test_wpscan_token_never_leaked_in_argv(self) -> None:
        from worker.tools.routing_tools import WpscanTool

        with tempfile.TemporaryDirectory() as d:
            ctx = self._ctx(d, {"max_urls": 2},
                            inputs={"wordpress": ["https://wp.example.com"]})
            with mock.patch.dict(os.environ, {"WPSCAN_API_TOKEN": "super-secret-wpscan-tok"}):
                argvs = WpscanTool().build_argv_batch(ctx)
            self.assertEqual(len(argvs), 1)
            joined = " ".join(argvs[0])
            self.assertNotIn("super-secret-wpscan-tok", joined)
            self.assertNotIn("--api-token", argvs[0])
            cfg = pathlib.Path(d) / ".wpscan" / "scan.yml"
            self.assertTrue(cfg.is_file())
            self.assertIn("super-secret-wpscan-tok", cfg.read_text(encoding="utf-8"))

    def test_bypass403_rejects_400_401_402_and_redirects(self) -> None:
        from worker.tools.base import ExecResult
        from worker.tools.routing_tools import Bypass403Tool

        with tempfile.TemporaryDirectory() as d:
            ctx = self._ctx(d, {})
            lines = "\n".join([
                json.dumps({"url": "https://a.example.com/admin", "technique": "dot-slash", "status": 400}),
                json.dumps({"url": "https://a.example.com/admin", "technique": "xff", "status": 401}),
                json.dumps({"url": "https://a.example.com/admin", "technique": "redir", "status": 302}),
                json.dumps({"url": "https://a.example.com/admin", "technique": "x-orig", "status": 200}),
            ])
            findings = Bypass403Tool().parse(ExecResult(0, lines, "", 10), ctx)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["evidence"]["status"], 200)

    def test_worker_filters_out_of_scope_findings_and_cleans_workdir(self) -> None:
        from common.scope import load_entries
        from worker.main import _filter_findings_in_scope

        entries = load_entries([("*.example.com", True), ("admin.example.com", False)])
        raw = [
            {"type": "subdomain", "subdomain": "api.example.com", "value": "api.example.com"},
            {"type": "subdomain", "subdomain": "evil.thirdparty.org", "value": "evil.thirdparty.org"},
            {"type": "url", "value": "https://admin.example.com/panel"},
            {"type": "url", "value": "https://api.example.com/v1/users"},
            {"type": "secret", "value": "secret:AWS:app.js:AKIA12345678"},
        ]
        kept, dropped = _filter_findings_in_scope(raw, entries)
        kept_vals = [f.get("value") for f in kept]
        self.assertIn("api.example.com", kept_vals)
        self.assertIn("https://api.example.com/v1/users", kept_vals)
        self.assertIn("secret:AWS:app.js:AKIA12345678", kept_vals)
        self.assertNotIn("evil.thirdparty.org", kept_vals)
        self.assertNotIn("https://admin.example.com/panel", kept_vals)
        self.assertEqual(dropped, 2)

        # Verify worker/main.py cleans up mkdtemp workdir in a finally block
        src = (PLATFORM_ROOT / "worker" / "main.py").read_text(encoding="utf-8")
        self.assertIn("shutil.rmtree(workdir", src)

    def test_focused_yaml_wires_sqli_validation_to_crawl_urls(self) -> None:
        import yaml

        doc = yaml.safe_load((PLATFORM_ROOT / "workflows" / "focused.yaml").read_text(encoding="utf-8"))
        steps = {s["name"]: s for s in doc["steps"]}
        self.assertIn("crawl_urls", steps["sqli_validation"]["depends_on"])


if __name__ == "__main__":
    unittest.main()


class TestWave02Round2CouncilHardening(unittest.TestCase):
    """Regression tests for all 4-Agent Shabbat Council Round-2 findings."""

    @staticmethod
    def _mk_ctx(tool_name: str, workdir: str, params=None, inputs=None):
        from worker.tools.base import ToolContext
        return ToolContext(
            task_id="t-r2", scan_id="s-r2", program_id="p-r2",
            step_name=tool_name, target="example.com",
            params=params or {}, attempt=1, timeout_secs=60,
            max_output_bytes=1024 * 1024, workdir=workdir,
            rate_limit_rps=10.0, inputs=inputs or {},
            input_file=os.path.join(workdir, "in.txt"),
        )

    def test_interactsh_real_rsa_oaep_aes_ctr_and_cfb_roundtrip(self):
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        from worker.tools.drivers import interactsh as drv

        priv, pub_pem = drv.generate_keys()
        self.assertIn(b"BEGIN PUBLIC KEY", pub_pem)
        reg_b64 = drv.build_registration_payload(pub_pem)
        self.assertEqual(base64.b64decode(reg_b64), pub_pem)

        cid = drv.random_cid()
        self.assertEqual(len(cid), 20)
        self.assertTrue(set(cid).issubset(set("0123456789abcdefghijklmnopqrstuv")))

        aes_key = os.urandom(32)
        wrapped_b64 = base64.b64encode(
            priv.public_key().encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        ).decode("ascii")
        sample = json.dumps({"protocol": "dns", "unique-id": "tok123"}).encode("utf-8")

        for mode_cls in drv._supported_modes():
            iv = os.urandom(16)
            enc = Cipher(algorithms.AES(aes_key), mode_cls(iv)).encryptor()
            ct = enc.update(sample) + enc.finalize()
            data_b64 = base64.b64encode(iv + ct).decode("ascii")
            plain = drv.decrypt_poll_response(priv, wrapped_b64, data_b64)
            self.assertEqual(json.loads(plain.decode("utf-8"))["unique-id"], "tok123")

        with self.assertRaises(drv.InteractshError):
            drv.decrypt_poll_response(priv, "!!!not-base64!!!", "AAAA")

    def test_interactsh_poll_no_auth_header_deregister_and_scheme_block(self):
        from worker.tools.drivers import interactsh as drv

        with self.assertRaises(drv.InteractshError):
            drv._assert_http_url("file:///etc/passwd")

        posted = []
        poll_calls = []

        def fake_post(url, body, timeout=15):
            posted.append((url, body))
            return 200, {"message": "registration successful"}

        def fake_get(url, headers=None, timeout=10, verify_tls=True, max_bytes=512_000, follow_redirects=False):
            poll_calls.append((url, headers, max_bytes))
            return 200, json.dumps({"aes_key": "", "data": []})

        with tempfile.TemporaryDirectory() as tmp:
            inp = os.path.join(tmp, "urls.txt")
            with open(inp, "w", encoding="utf-8") as fh:
                fh.write("https://app.example.com/hook?cb=1\n")
            clock_vals = iter([0.0, 0.0, 1.0, 10.0])
            with mock.patch.object(drv, "_post_json", side_effect=fake_post), \
                 mock.patch.object(drv, "_get", side_effect=fake_get), \
                 mock.patch.object(drv, "_fetch_no_raise", return_value=200):
                rc = drv.run(
                    inp, server="oast.pro", duration_secs=5, max_urls=5,
                    request_timeout=2, poll_interval=1.0,
                    _clock=lambda: next(clock_vals, 99.0), _sleep=lambda _: None,
                )
        self.assertEqual(rc, drv.EXIT_OK)
        self.assertTrue(any(u.endswith("/register") for u, _ in posted))
        self.assertTrue(any(u.endswith("/deregister") for u, _ in posted))
        self.assertEqual(len(poll_calls), 1)
        self.assertIsNone(poll_calls[0][1])
        self.assertEqual(poll_calls[0][2], 10 * 1024 * 1024)

    def test_ffuf_blocks_arbitrary_wordlist_traversal(self):
        from worker.tools.base import ToolExecutionError
        from worker.tools.focused_scan import FfufTool

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ToolExecutionError):
                FfufTool().build_argv_batch(
                    self._mk_ctx("ffuf", tmp, params={"wordlist": "/etc/passwd"},
                                 inputs={"live_host": ["https://a.example.com"]})
                )

    def test_clamp_int_rejects_bool_and_garbage_across_tools(self):
        from worker.tools.base import ToolExecutionError, clamp_int
        from worker.tools.focused import DalfoxTool, GowitnessTool
        from worker.tools.recon_vuln import KatanaTool, UncoverTool
        from worker.tools.routing_tools import CorsyTool, WpscanTool

        with self.assertRaises(ToolExecutionError):
            clamp_int({"threads": True}, "threads", 5, 1, 20)
        with self.assertRaises(ToolExecutionError):
            clamp_int({"threads": "abc"}, "threads", 5, 1, 20)
        self.assertEqual(clamp_int({"threads": 99}, "threads", 5, 1, 20), 20)

        with tempfile.TemporaryDirectory() as tmp:
            for tool, param in [
                (DalfoxTool(), {"workers": True}),
                (GowitnessTool(), {"timeout_secs": False}),
                (KatanaTool(), {"depth": True}),
                (CorsyTool(), {"threads": "bad"}),
                (WpscanTool(), {"enumerate": "vp,INVALID"}),
                (UncoverTool(), {"providers": "shodan;--bad"}),
            ]:
                with self.assertRaises(ToolExecutionError):
                    if tool.batch_mode:
                        tool.build_argv_batch(
                            self._mk_ctx(tool.name, tmp, params=param,
                                         inputs={"wordpress": ["https://a.example.com"]})
                        )
                    else:
                        tool.build_argv(self._mk_ctx(tool.name, tmp, params=param))

    def test_trufflehog_redacts_short_secrets_and_blocks_file_scheme(self):
        from worker.tools.base import ExecResult
        from worker.tools.focused_scan import TrufflehogTool

        tool = TrufflehogTool()
        with tempfile.TemporaryDirectory() as tmp:
            argv = tool.build_argv(self._mk_ctx("trufflehog", tmp))
            driver_src = argv[2]
            self.assertIn("HTTPRedirectHandler", driver_src)
            self.assertIn("('http','https')", driver_src)

            out = json.dumps({
                "DetectorName": "Generic",
                "Raw": "short12345",
                "Verified": True,
                "SourceMetadata": {"Data": {"Filesystem": {"file": "/tmp/a.js"}}},
            }) + "\n" + json.dumps({
                "DetectorName": "AWS",
                "Raw": "AKIAIOSFODNN7EXAMPLE9999",
                "Verified": True,
                "SourceMetadata": {"Data": {"Filesystem": {"file": "/tmp/b.js"}}},
            })
            findings = tool.parse(ExecResult(0, out, "", 10), self._mk_ctx("trufflehog", tmp))
            self.assertEqual(findings[0]["redacted_preview"], "<redacted>")
            self.assertEqual(findings[1]["redacted_preview"], "AKIA...")
            self.assertNotIn("short12345", findings[0]["value"])
            self.assertNotIn("IOSFODNN7", findings[1]["value"])

    def test_uncover_parse_rejects_bool_and_invalid_ports(self):
        from worker.tools.base import ExecResult
        from worker.tools.recon_vuln import UncoverTool

        tool = UncoverTool()
        out = "\n".join([
            json.dumps({"host": "api.example.com", "port": True}),
            json.dumps({"host": "api.example.com", "port": 70000}),
            json.dumps({"host": "api.example.com", "port": 443}),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            findings = tool.parse(ExecResult(0, out, "", 10), self._mk_ctx("uncover", tmp))
        ports = [f["port"] for f in findings if f["type"] == "open_port"]
        self.assertEqual(ports, [443])

    def test_reporting_to_html_escapes_all_fields_and_sanitizes_sev_class(self):
        from master.reporting import to_html

        report = {
            "scan": {"scan_id": "s1", "workflow": "focused", "status": "succeeded"},
            "generated_at": "2026-12-27T00:00:00Z",
            "executive_summary": {
                "headline": "1 finding",
                "posture": "ok",
                "by_severity": {"<script>x</script>": "<img src=x onerror=1>"},
            },
            "findings": [{
                "rank": "<svg/onload=1>",
                "severity": None,
                "name": "Test",
                "type": "vulnerability",
                "cvss_score": "<script>alert(1)</script>",
                "cvss_vector": "CVSS:3.1/AV:N",
                "affected_asset": "https://a.example.com",
                "impact": "high",
                "remediation": "fix",
                "reproduction_steps": [],
            }],
            "timeline": [],
            "limitations": [],
        }
        html_out = to_html(report)
        self.assertNotIn("<script>", html_out)
        self.assertNotIn("<img src=x", html_out)
        self.assertNotIn("<svg/onload=1>", html_out)
        self.assertIn("class='sev-info'", html_out)

    def test_worker_lru_program_buckets_and_expanded_scope_filter(self):
        from collections import OrderedDict
        from common.scope import ScopeEntry
        from worker import main as wm

        w = object.__new__(wm.Worker)
        w._program_buckets = OrderedDict()
        w.settings = mock.Mock(worker_rate_rps=20.0)

        b1 = w._program_bucket("prog-1", 10.0)
        b1._tokens = 0.2
        b2 = w._program_bucket("prog-1", 5.0)
        self.assertIs(b1, b2)
        self.assertLessEqual(b2._tokens, 0.21)
        self.assertEqual(b2.rate, 5.0)

        for i in range(wm._MAX_PROGRAM_BUCKETS + 15):
            w._program_bucket(f"p-{i}", 5.0)
        self.assertLessEqual(len(w._program_buckets), wm._MAX_PROGRAM_BUCKETS)

        from common.scope import load_entries
        entries = load_entries([("*.example.com", True)])
        findings = [
            "not-a-dict",
            {"type": "vulnerability", "value": "v1", "matched_at": "https://evil.com/x"},
            {"type": "vulnerability", "value": "v2", "matched_at": "https://app.example.com/x"},
            {"type": "open_port", "value": "evil.com:443", "host": "evil.com", "port": 443},
            {"type": "open_port", "value": "app.example.com:443", "host": "app.example.com", "port": 443},
        ]
        kept, dropped = wm._filter_findings_in_scope(findings, entries)
        self.assertEqual(dropped, 3)
        self.assertEqual(len(kept), 2)

    def test_worker_dockerfile_verified_pins_and_corsy_perms(self):
        df = pathlib.Path("worker/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("dalfox@v2.9.3", df)
        self.assertNotIn("dalfox@v2.9.5", df)
        self.assertIn("--branch 3.0.5 https://github.com/sensepost/gowitness", df)
        self.assertIn("--branch 1.0-rc https://github.com/s0md3v/Corsy", df)
        self.assertIn("chmod -R a+rX /opt/corsy", df)
