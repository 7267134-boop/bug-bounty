"""Wave 01 (P0) Security & Pipeline Regression Test Suite (Council-Hardened).

Compatible with both `python3 -m unittest` (offline VM) and `pytest` (GitHub CI).
Covers all 6 P0 fixes plus every 4-Agent Shabbat Council hardening control:
  1. Dashboard Stored/DOM XSS escaping + per-request CSP nonce + Cache-Control: no-store +
     HTML report CSP & security headers
  2. Scope Gate hardening (RFC1918, CGNAT, 0.0.0.0/8, NAT64, 6to4, multicast, reserved,
     IPv4-mapped IPv6, metadata hosts, *.localhost, non-canonical IPv4 literals,
     [::1]:8080 URL parsing, leading-dash/wildcard rejection, DNS rebinding fail-closed)
  3. Workflow path traversal prevention (ScanRequest regex + submit_scan confinement)
  4. MassdnsTool (`--filter NOERROR -o Sm`, strict RRTYPE + RFC 1035 hostname parsing)
  5. scripts/import_scope.py strict bool/CSV parsing, SQL missing-program guard,
     empty-file wipe protection, single-quote escaping, and runtime execution
  6. DB least-privilege migration (Pillar B trigger + column grants) + Postgres init script +
     token separation (human vs MCP) + worker `require_api_token=False` +
     placeholder/whitespace secret rejection + loopback bind + compose healthcheck/profile
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, patch

import yaml

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

_INJECTED_MODULES: dict[str, types.ModuleType | None] = {}
_INJECTED_COMMON_ATTRS: dict[str, object] = {}
_SENTINEL = object()

api_mod = None
cfg_mod = None
scope_mod = None
MassdnsTool = None
ExecResult = None
ToolContext = None


def setUpModule() -> None:
    """Stub optional DB/Redis modules ONLY when missing in minimal offline environments,
    and cleanly restore sys.modules in tearDownModule() so CI pytest sessions stay clean."""
    global api_mod, cfg_mod, scope_mod, MassdnsTool, ExecResult, ToolContext
    import common

    optional_deps = {"asyncpg", "redis", "common.db", "common.redis_client"}

    try:
        import common.db  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name not in optional_deps:
            raise
        _INJECTED_MODULES["common.db"] = sys.modules.get("common.db")
        _INJECTED_COMMON_ATTRS["db"] = getattr(common, "db", _SENTINEL)
        db_stub = types.ModuleType("common.db")
        db_stub.triage_finding = AsyncMock(return_value=None)
        db_stub.audit_event = AsyncMock(return_value=None)
        db_stub.get_program_by_name = AsyncMock(return_value=None)
        db_stub.report_material = AsyncMock(return_value=None)
        db_stub.scan_events = AsyncMock(return_value=[])
        sys.modules["common.db"] = db_stub
        setattr(common, "db", db_stub)

    try:
        import common.redis_client  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name not in optional_deps:
            raise
        _INJECTED_MODULES["common.redis_client"] = sys.modules.get("common.redis_client")
        _INJECTED_COMMON_ATTRS["redis_client"] = getattr(common, "redis_client", _SENTINEL)
        rc_stub = types.ModuleType("common.redis_client")

        class _TaskQueue:
            pass

        rc_stub.TaskQueue = _TaskQueue
        rc_stub.new_consumer_name = lambda wid: f"{wid}-stub"
        sys.modules["common.redis_client"] = rc_stub
        setattr(common, "redis_client", rc_stub)

    from common import config as _cfg_mod
    from common import scope as _scope_mod
    from master import api as _api_mod
    from worker.tools.base import ExecResult as _ExecResult
    from worker.tools.base import ToolContext as _ToolContext
    from worker.tools.recon_probe import MassdnsTool as _MassdnsTool

    cfg_mod = _cfg_mod
    scope_mod = _scope_mod
    api_mod = _api_mod
    ExecResult = _ExecResult
    ToolContext = _ToolContext
    MassdnsTool = _MassdnsTool


def tearDownModule() -> None:
    """Restore any offline runtime stubs so other pytest modules are never polluted."""
    import common

    for mod_name, prev in _INJECTED_MODULES.items():
        if prev is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = prev
    _INJECTED_MODULES.clear()

    for attr, prev in _INJECTED_COMMON_ATTRS.items():
        if prev is _SENTINEL:
            if hasattr(common, attr):
                delattr(common, attr)
        else:
            setattr(common, attr, prev)
    _INJECTED_COMMON_ATTRS.clear()


class TestP01DashboardXssAndCsp(unittest.TestCase):
    """P0-1: Dashboard HTML escaping and strict CSP headers."""

    def test_index_html_escapes_dynamic_fields_and_has_zero_inline_handlers(self):
        html = (PLATFORM_ROOT / "master" / "static" / "index.html").read_text(
            encoding="utf-8"
        )
        forbidden_unescaped = [
            "${w.worker_id}",
            "${(w.capabilities || []).join",
            "${e.action}",
            "${e.actor}",
            "${s.scan_id}",
            "${s.workflow}",
            "${s.status}",
            "${s.requested_by}",
            "${x.type}",
            "${x.value}",
            "⚠ ${w}",
        ]
        for snippet in forbidden_unescaped:
            self.assertNotIn(snippet, html, f"Unescaped interpolation present: {snippet}")

        # Zero inline on*= event handler attributes anywhere in HTML markup
        head_and_body = html.split("<script", 1)[0]
        inline_handlers = re.findall(r"\bon[a-z]+\s*=", head_and_body, flags=re.IGNORECASE)
        self.assertEqual(
            inline_handlers,
            [],
            f"Found inline event handlers in index.html: {inline_handlers}",
        )
        self.assertIn('nonce="__CSP_NONCE__"', html)

    def test_root_route_sets_per_request_csp_nonce_no_store_and_headers(self):
        from fastapi.testclient import TestClient

        app = api_mod.create_app()
        client = TestClient(app, raise_server_exceptions=False)
        res = client.get("/")
        self.assertEqual(res.status_code, 200)
        csp = res.headers.get("content-security-policy", "")
        directives = {
            part.strip().split(" ", 1)[0]: part.strip()
            for part in csp.split(";")
            if part.strip()
        }
        self.assertEqual(directives.get("default-src"), "default-src 'none'")
        self.assertEqual(directives.get("frame-ancestors"), "frame-ancestors 'none'")
        script_src = directives.get("script-src", "")
        self.assertNotIn("'unsafe-inline'", script_src)
        m = re.search(r"'nonce-([A-Za-z0-9_-]+)'", script_src)
        self.assertIsNotNone(m, f"Expected CSP nonce in script-src, got: {script_src!r}")
        nonce = m.group(1)
        self.assertIn(f'nonce="{nonce}"', res.text)
        self.assertNotIn("__CSP_NONCE__", res.text)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(res.headers.get("cache-control"), "no-store")

        # Verify distinct nonce per request
        res2 = client.get("/")
        m2 = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", res2.headers.get("content-security-policy", ""))
        self.assertIsNotNone(m2)
        self.assertNotEqual(nonce, m2.group(1))

    def test_html_report_route_sets_strict_scriptless_csp(self):
        from fastapi.testclient import TestClient

        app = api_mod.create_app()
        fake_settings = cfg_mod.Settings(
            pg_password="real-pg-password",
            api_token="human-secret-token-xyz",
            workflows_dir=str(PLATFORM_ROOT / "workflows"),
        )
        old_settings = api_mod.STATE.get("settings")
        old_pool = api_mod.STATE.get("pool")
        old_profile = api_mod.STATE.get("profile")
        api_mod.STATE["settings"] = fake_settings
        api_mod.STATE["pool"] = object()
        api_mod.STATE["profile"] = types.SimpleNamespace(as_dict=lambda: {"mode": "test"})
        fake_reporting = types.ModuleType("master.reporting")
        fake_reporting.build_report = lambda material, mode=None, events=None: {"ok": True}
        fake_reporting.to_html = lambda report: "<html><body>report</body></html>"
        fake_reporting.to_markdown = lambda report: "# report"
        prev_reporting = sys.modules.get("master.reporting")
        sys.modules["master.reporting"] = fake_reporting
        try:
            with patch.object(api_mod.database, "report_material", new=AsyncMock(return_value={"scan": {}})), \
                 patch.object(api_mod.database, "scan_events", new=AsyncMock(return_value=[])):
                client = TestClient(app, raise_server_exceptions=False)
                res = client.get(
                    "/api/v1/scans/00000000-0000-0000-0000-000000000001/report?format=html",
                    headers={"X-API-Token": "human-secret-token-xyz"},
                )
            self.assertEqual(res.status_code, 200)
            csp = res.headers.get("content-security-policy", "")
            self.assertIn("default-src 'none'", csp)
            self.assertNotIn("script-src", csp)
            self.assertEqual(res.headers.get("x-frame-options"), "DENY")
            self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        finally:
            api_mod.STATE["settings"] = old_settings
            api_mod.STATE["pool"] = old_pool
            api_mod.STATE["profile"] = old_profile
            if prev_reporting is None:
                sys.modules.pop("master.reporting", None)
            else:
                sys.modules["master.reporting"] = prev_reporting


class TestP02ScopeGateHardening(unittest.TestCase):
    """P0-2: Scope gate blocks private/mapped/NAT64/6to4/multicast/metadata IPs & DNS rebinding."""

    def setUp(self):
        self.broad_entries = [
            scope_mod.ScopeEntry.parse("0.0.0.0/0", True),
            scope_mod.ScopeEntry.parse("::/0", True),
            scope_mod.ScopeEntry.parse("example.com", True),
            scope_mod.ScopeEntry.parse("198.51.100.0/24", False),
            scope_mod.ScopeEntry.parse("93.184.216.0/24", False),  # explicit public deny CIDR
        ]

    def test_hard_blocked_private_special_nat64_6to4_multicast_networks(self):
        blocked_ips = [
            "10.0.0.1",
            "172.16.0.5",
            "172.31.255.254",
            "192.168.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "169.254.170.2",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "[::1]:8080",
        ]
        for ip in blocked_ips:
            dec = scope_mod.evaluate(ip, self.broad_entries)
            self.assertFalse(dec.allowed, f"Expected hard-block for {ip}, got {dec}")

    def test_ipv4_mapped_ipv6_unwrapped_and_blocked(self):
        mapped_ips = [
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.10",
            "::ffff:172.16.5.5",
            "::ffff:0.0.0.0",
        ]
        for ip in mapped_ips:
            dec = scope_mod.evaluate(ip, self.broad_entries)
            self.assertFalse(dec.allowed, f"Expected hard-block for mapped IP {ip}, got {dec}")

    def test_hard_blocked_metadata_and_localhost_variants(self):
        for host in (
            "metadata.google.internal",
            "metadata.goog",
            "169.254.170.2",
            "localhost",
            "localhost.localdomain",
            "sub.localhost",
            "a.b.localhost",
        ):
            dec = scope_mod.evaluate(host, self.broad_entries)
            self.assertFalse(dec.allowed, f"Expected hard-block for host {host}")

    def test_normalize_rejects_leading_dash_wildcard_and_noncanonical_ipv4(self):
        for bad in (
            "-oG",
            "--help",
            "*.example.com",
            "sub.*.example.com",
            "...",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001",
            "127.1",
            "fe80::1%eth0",
            "foo[bar]baz",
        ):
            with self.assertRaises(scope_mod.InvalidTarget, msg=f"Should reject {bad!r}"):
                scope_mod.normalize_target(bad)

    def test_verify_dns_in_scope_blocks_rebinding_and_denied_cidr(self):
        for evil_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "::ffff:127.0.0.1", "64:ff9b::127.0.0.1"):
            with self.assertRaises(scope_mod.OutOfScopeError):
                scope_mod.verify_dns_in_scope(
                    "rebind.example.com",
                    self.broad_entries,
                    resolver=lambda _h, ip=evil_ip: [ip],
                )
        with self.assertRaises(scope_mod.OutOfScopeError):
            scope_mod.verify_dns_in_scope(
                "denied-ip.example.com",
                self.broad_entries,
                resolver=lambda _h: ["93.184.216.34"],
            )
        with self.assertRaises(scope_mod.OutOfScopeError):
            scope_mod.verify_dns_in_scope(
                "nxdomain.example.com",
                self.broad_entries,
                resolver=lambda _h: [],
            )
        ips = scope_mod.verify_dns_in_scope(
            "app.example.com",
            self.broad_entries,
            resolver=lambda _h: ["1.1.1.1"],
        )
        self.assertEqual(ips, ["1.1.1.1"])

    def test_worker_removes_migrations_uses_no_api_token_and_calls_dns_scope_check(self):
        worker_src = (PLATFORM_ROOT / "worker" / "main.py").read_text(encoding="utf-8")
        self.assertNotIn("database.run_migrations", worker_src)
        self.assertIn("load_settings(require_api_token=False)", worker_src)
        self.assertIn("verify_dns_in_scope", worker_src)


class TestP03WorkflowPathTraversal(unittest.TestCase):
    """P0-3: ScanRequest.workflow rejects traversal and submit_scan enforces confinement."""

    def test_scan_request_rejects_traversal_names(self):
        from pydantic import ValidationError

        bad_names = [
            "../etc/passwd",
            "../../secret",
            "foo/bar",
            "foo\\bar",
            ".hidden",
            "UPPERCASE",
            "a",
            "ab",
            "valid..name",
        ]
        for bad in bad_names:
            with self.assertRaises(ValidationError, msg=f"Should reject workflow {bad!r}"):
                api_mod.ScanRequest(
                    program="demo",
                    workflow=bad,
                    targets=["example.com"],
                    requested_by="tester",
                )

    def test_scan_request_accepts_valid_workflow_name(self):
        req = api_mod.ScanRequest(
            program="demo",
            workflow="recon_full-v2",
            targets=["example.com"],
            requested_by="tester",
        )
        self.assertEqual(req.workflow, "recon_full-v2")

    def test_submit_scan_confinement_blocks_symlink_escape(self):
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = pathlib.Path(tmp) / "workflows"
            wf_dir.mkdir()
            outside = pathlib.Path(tmp) / "outside.yaml"
            outside.write_text("name: evil\nsteps: []\n", encoding="utf-8")
            (wf_dir / "escape_wf.yaml").symlink_to(outside)

            app = api_mod.create_app()
            fake_settings = cfg_mod.Settings(
                pg_password="real-pg-password",
                api_token="human-secret-token-xyz",
                workflows_dir=str(wf_dir),
            )
            old_settings = api_mod.STATE.get("settings")
            old_pool = api_mod.STATE.get("pool")
            api_mod.STATE["settings"] = fake_settings
            api_mod.STATE["pool"] = object()
            try:
                with patch.object(
                    api_mod.database,
                    "get_program_by_name",
                    new=AsyncMock(return_value={"id": "p1", "name": "demo", "enabled": True}),
                ):
                    client = TestClient(app, raise_server_exceptions=False)
                    res = client.post(
                        "/api/v1/scans",
                        headers={"X-API-Token": "human-secret-token-xyz"},
                        json={
                            "program": "demo",
                            "workflow": "escape_wf",
                            "targets": ["example.com"],
                            "requested_by": "tester",
                        },
                    )
                self.assertEqual(res.status_code, 400)
                self.assertIn("invalid workflow path", res.text)
            finally:
                api_mod.STATE["settings"] = old_settings
                api_mod.STATE["pool"] = old_pool


class TestP04MassdnsParser(unittest.TestCase):
    """P0-4: MassdnsTool uses `--filter NOERROR -o Sm` and strictly validates hostnames."""

    def test_massdns_argv_and_strict_output_parsing(self):
        tool = MassdnsTool()
        ctx = ToolContext(
            task_id="t1",
            scan_id="s1",
            program_id="p1",
            step_name="resolve",
            target="example.com",
            params={},
            attempt=1,
            timeout_secs=60,
            max_output_bytes=100000,
            workdir="/tmp",
            rate_limit_rps=10.0,
            input_file="/tmp/in.txt",
        )
        argv = tool.build_argv(ctx)
        self.assertIn("--filter", argv)
        self.assertIn("NOERROR", argv)
        self.assertIn("Sm", argv)

        sample_stdout = (
            "sub.example.com. A 93.184.216.34\n"
            "API.Example.COM. CNAME edge.example.net.\n"
            "ipv6.example.com. AAAA 2606:2800:220:1:248:1893:25c8:1946\n"
            "sub.example.com. A 93.184.216.35\n"
            "nx.example.com. NXDOMAIN -\n"
            "ns.example.com. SOA ns1.example.com.\n"
            "*.wild.example.com. A 1.2.3.4\n"
            "bad'quote.example.com. A 1.2.3.4\n"
            "single.token.only\n"
            "# comment line\n"
            "; another comment\n"
        )
        res = ExecResult(
            return_code=0,
            stdout=sample_stdout,
            stderr="",
            duration_ms=12,
            timed_out=False,
        )
        findings = tool.parse(res, ctx)
        values = [f["value"] for f in findings]
        self.assertEqual(
            values,
            ["sub.example.com", "api.example.com", "ipv6.example.com"],
        )


class TestP05ImportScopeScript(unittest.TestCase):
    """P0-5: scripts/import_scope.py strict bool, CSV quoting, empty guard, SQL escaping."""

    def _run_importer(self, program: str, file_path: pathlib.Path, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PLATFORM_ROOT / "scripts" / "import_scope.py"),
             "--program", program, *extra, str(file_path)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_json_string_false_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "bad.json"
            p.write_text(
                json.dumps([{"pattern": "admin.example.com", "allowed": "false"}]),
                encoding="utf-8",
            )
            proc = self._run_importer("demo", p)
            self.assertNotEqual(proc.returncode, 0)

    def test_empty_input_refuses_to_wipe_scope_without_allow_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "empty.json"
            p.write_text("[]", encoding="utf-8")
            proc = self._run_importer("demo", p)
            self.assertNotEqual(proc.returncode, 0)
            proc_ok = self._run_importer("demo", p, "--allow-empty")
            self.assertEqual(proc_ok.returncode, 0)

    def test_csv_quoted_note_single_quote_escape_and_missing_program_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "scope.csv"
            p.write_text(
                'example.com,allow,"apex, O\'Reilly\'s domain"\n'
                'admin.example.com,deny,"out of scope, internal"\n',
                encoding="utf-8",
            )
            proc = self._run_importer("demo", p)
            self.assertEqual(proc.returncode, 0, f"Importer crashed: {proc.stderr}")
            self.assertIn("DO $scope_guard$", proc.stdout)
            self.assertIn("RAISE EXCEPTION", proc.stdout)
            self.assertIn("apex, O''Reilly''s domain", proc.stdout)
            self.assertIn("COMMIT;", proc.stdout)

    def test_csv_unknown_decision_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "bad.csv"
            p.write_text("example.com,maybe,typo\n", encoding="utf-8")
            proc = self._run_importer("demo", p)
            self.assertNotEqual(proc.returncode, 0)


class TestP06LeastPrivilegeAndTokenSeparation(unittest.TestCase):
    """P0-6: Placeholder/whitespace rejection, worker config, Pillar B token & DB isolation."""

    def test_load_settings_rejects_placeholders_and_whitespace_and_supports_worker_mode(self):
        # Reject CHANGE_ME
        with patch.dict(os.environ, {
            "POSTGRES_PASSWORD": "CHANGE_ME_pg_password",
            "MASTER_API_TOKEN": "real-token-value-1234567890",
            "REDIS_URL": "redis://:realpass@redis:6379/0",
        }, clear=True):
            with self.assertRaises(RuntimeError):
                cfg_mod.load_settings()

        # Reject whitespace-only secret
        with patch.dict(os.environ, {
            "POSTGRES_PASSWORD": "   ",
            "MASTER_API_TOKEN": "real-token-value-1234567890",
            "REDIS_URL": "redis://:realpass@redis:6379/0",
        }, clear=True):
            with self.assertRaises(RuntimeError):
                cfg_mod.load_settings()

        # Worker mode succeeds WITHOUT MASTER_API_TOKEN
        with patch.dict(os.environ, {
            "POSTGRES_PASSWORD": "real-worker-pg-password",
            "REDIS_URL": "redis://:realpass@redis:6379/0",
        }, clear=True):
            s = cfg_mod.load_settings(require_api_token=False)
            self.assertEqual(s.api_token, "")

    def test_load_settings_rejects_identical_human_and_mcp_tokens(self):
        with patch.dict(os.environ, {
            "POSTGRES_PASSWORD": "real-pg-password-123",
            "MASTER_API_TOKEN": "same-token-value-123456",
            "MCP_API_TOKEN": "same-token-value-123456",
            "REDIS_URL": "redis://:realpass@redis:6379/0",
        }, clear=True):
            with self.assertRaises(RuntimeError):
                cfg_mod.load_settings()

    def test_mcp_server_requires_dedicated_non_placeholder_mcp_token(self):
        restores = {}
        for sub_name, attrs in (
            ("mcp_server.master_client", {"MasterClient": object}),
            ("mcp_server.tools", {
                "FORBIDDEN_TOOL_NAMES": frozenset(),
                "TOOL_DEFS": [],
                "InvalidArguments": ValueError,
                "make_handlers": lambda _c: {},
            }),
        ):
            if sub_name not in sys.modules:
                try:
                    __import__(sub_name)
                except ModuleNotFoundError:
                    restores[sub_name] = None
                    m = types.ModuleType(sub_name)
                    for k, v in attrs.items():
                        setattr(m, k, v)
                    sys.modules[sub_name] = m
        try:
            from mcp_server import server as mcp_srv

            # Even if MASTER_API_TOKEN is set, missing MCP_API_TOKEN must fail closed
            with patch.dict(os.environ, {"MASTER_API_TOKEN": "human-token"}, clear=True):
                with self.assertRaises(RuntimeError):
                    mcp_srv._load_mcp_token()

            # Placeholder MCP_API_TOKEN must fail closed
            with patch.dict(os.environ, {"MCP_API_TOKEN": "CHANGE_ME_mcp_token"}, clear=True):
                with self.assertRaises(RuntimeError):
                    mcp_srv._load_mcp_token()

            # Valid dedicated MCP_API_TOKEN passes
            with patch.dict(os.environ, {"MCP_API_TOKEN": "real-mcp-token-xyz"}, clear=True):
                self.assertEqual(mcp_srv._load_mcp_token(), "real-mcp-token-xyz")
        finally:
            for k in restores:
                sys.modules.pop(k, None)
            if restores:
                sys.modules.pop("mcp_server.server", None)

    def test_mcp_token_denied_403_on_triage_and_503_when_uninitialized(self):
        from fastapi.testclient import TestClient

        app = api_mod.create_app()
        old_settings = api_mod.STATE.get("settings")
        old_pool = api_mod.STATE.get("pool")
        try:
            # Uninitialized settings returns 503 (never 500 AttributeError)
            api_mod.STATE["settings"] = None
            client = TestClient(app, raise_server_exceptions=False)
            res_503 = client.get("/api/v1/workflows", headers={"X-API-Token": "any"})
            self.assertEqual(res_503.status_code, 503)

            api_mod.STATE["settings"] = cfg_mod.Settings(
                pg_password="real-pg-password",
                api_token="human-secret-token-xyz",
                mcp_api_token="mcp-agent-token-abc",
                workflows_dir=str(PLATFORM_ROOT / "workflows"),
            )
            api_mod.STATE["pool"] = object()

            # MCP token works on read endpoint
            res_read = client.get("/api/v1/workflows", headers={"X-API-Token": "mcp-agent-token-abc"})
            self.assertEqual(res_read.status_code, 200)

            # MCP token is structurally denied (403) on human triage endpoint
            res_triage = client.patch(
                "/api/v1/findings/1/triage",
                headers={"X-API-Token": "mcp-agent-token-abc"},
                json={"decision": "validated", "note": "agent attempt", "requested_by": "agent"},
            )
            self.assertEqual(res_triage.status_code, 403)

            # Human token succeeds on triage endpoint
            fake_row = {"id": "1", "type": "xss", "value": "https://example.com", "validation_state": "validated"}
            with patch.object(api_mod.database, "triage_finding", new=AsyncMock(return_value=fake_row)), \
                 patch.object(api_mod.database, "audit_event", new=AsyncMock(return_value=None)):
                res_human = client.patch(
                    "/api/v1/findings/1/triage",
                    headers={"X-API-Token": "human-secret-token-xyz"},
                    json={"decision": "validated", "note": "verified", "requested_by": "analyst"},
                )
            self.assertEqual(res_human.status_code, 200)

            # Missing/invalid token gets 401
            res_unauth = client.patch(
                "/api/v1/findings/1/triage",
                headers={"X-API-Token": "wrong-token"},
                json={"decision": "validated", "note": "", "requested_by": "someone"},
            )
            self.assertEqual(res_unauth.status_code, 401)
        finally:
            api_mod.STATE["settings"] = old_settings
            api_mod.STATE["pool"] = old_pool

    def test_docker_compose_yaml_security_and_boot_order(self):
        doc = yaml.safe_load((PLATFORM_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        services = doc["services"]
        self.assertIn("127.0.0.1:${MASTER_PORT:-8080}:8080", services["master"]["ports"])
        self.assertIn("healthcheck", services["master"])
        self.assertIn("master", services["worker"]["depends_on"])
        self.assertNotIn("MASTER_API_TOKEN", services["worker"]["environment"])
        self.assertNotIn("MASTER_API_TOKEN", services["mcp"]["environment"])
        self.assertIn("MCP_API_TOKEN", services["mcp"]["environment"])
        self.assertIn("mcp", services["mcp"]["profiles"])
        self.assertTrue((PLATFORM_ROOT / "scripts" / "init_worker_role.sh").exists())

    def test_worker_least_privilege_migration_enforces_pillar_b_trigger(self):
        mig = PLATFORM_ROOT / "migrations" / "006_worker_least_privilege.sql"
        self.assertTrue(mig.exists())
        sql = mig.read_text(encoding="utf-8")
        self.assertIn("bb_worker", sql)
        self.assertIn("fn_block_worker_triage", sql)
        self.assertIn("trg_findings_block_worker_triage", sql)
        self.assertIn("REVOKE CREATE ON SCHEMA public", sql)
        self.assertIn("GRANT INSERT ON audit_log TO bb_worker", sql)
        # Ensure table-wide UPDATE on findings is NOT granted
        self.assertNotIn("GRANT SELECT, INSERT, UPDATE ON findings TO bb_worker", sql)


if __name__ == "__main__":
    unittest.main()
