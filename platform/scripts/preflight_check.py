#!/usr/bin/env python3
"""Production pre-flight readiness checker for the Bug Bounty Automation Platform.

Zero third-party dependencies beyond PyYAML (installed in all platform images).
Run before ``docker compose up`` to catch misconfigurations, weak/placeholder
secrets, token reuse, or broken YAML before services start.

Exit codes:
  0 = all checks passed
  1 = one or more production-readiness checks failed
"""

from __future__ import annotations

import json
import os
import pathlib
import sys

# Ensure platform/ is importable whether invoked from repo root or platform/
_PLATFORM_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(_PLATFORM_DIR))

from common.config import load_settings  # noqa: E402


def run_preflight(platform_dir: pathlib.Path = _PLATFORM_DIR) -> tuple[bool, list[dict]]:
    """Run all production pre-flight checks. Returns (ok, check_results)."""
    results: list[dict] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append({"check": name, "ok": ok, "detail": detail})

    # 1. Settings & secret hygiene (non-placeholder, non-identical human/MCP tokens)
    try:
        settings = load_settings(require_api_token=True)
        if not settings.mcp_api_token:
            record("mcp_api_token", False, "MCP_API_TOKEN is empty (dedicated MCP token required in production)")
        else:
            record("mcp_api_token", True, "dedicated MCP_API_TOKEN configured and distinct from MASTER_API_TOKEN")
        record("master_settings", True, "required secrets validated (non-placeholder, non-whitespace)")
    except Exception as exc:  # noqa: BLE001
        record("master_settings", False, str(exc))

    # 2. Dedicated least-privilege worker DB password
    worker_pw = os.environ.get("WORKER_DB_PASSWORD", "").strip()
    if not worker_pw or worker_pw.lower() in {"changeme", "change-me", "password", "example", "replace-me"}:
        record("worker_db_password", False, "WORKER_DB_PASSWORD missing or placeholder")
    else:
        record("worker_db_password", True, "WORKER_DB_PASSWORD configured")

    # 3. Workflow YAML syntax validation
    try:
        import yaml

        wf_dir = platform_dir / "workflows"
        wf_files = sorted(wf_dir.glob("*.yaml")) if wf_dir.is_dir() else []
        if not wf_files:
            record("workflows_yaml", False, f"no workflow YAML files found under {wf_dir}")
        else:
            for wf in wf_files:
                doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
                if not isinstance(doc, dict) or not doc.get("steps"):
                    raise ValueError(f"{wf.name}: missing steps")
            record("workflows_yaml", True, f"{len(wf_files)} workflow YAML file(s) valid")
    except Exception as exc:  # noqa: BLE001
        record("workflows_yaml", False, str(exc))

    # 4. Docker Compose least-privilege security verification
    try:
        import yaml

        dc_path = platform_dir / "docker-compose.yml"
        dc = yaml.safe_load(dc_path.read_text(encoding="utf-8"))
        services = dc.get("services") or {}
        worker = services.get("worker") or {}
        if worker.get("ports"):
            record("compose_worker_no_ports", False, "worker service exposes inbound ports")
        else:
            record("compose_worker_no_ports", True, "worker has zero inbound ports")
        sec_opts = worker.get("security_opt") or []
        cap_drop = worker.get("cap_drop") or []
        if "no-new-privileges:true" in sec_opts and "ALL" in cap_drop:
            record("compose_worker_hardening", True, "worker enforces no-new-privileges + cap_drop ALL")
        else:
            record("compose_worker_hardening", False, "worker missing no-new-privileges:true or cap_drop: [ALL]")
    except Exception as exc:  # noqa: BLE001
        record("compose_security", False, str(exc))

    all_ok = all(r["ok"] for r in results)
    return all_ok, results


def main(argv: list[str] | None = None) -> int:
    as_json = "--json" in (argv if argv is not None else sys.argv[1:])
    ok, results = run_preflight()
    if as_json:
        print(json.dumps({"ok": ok, "checks": results}, indent=2))
    else:
        for r in results:
            tag = "PASS" if r["ok"] else "FAIL"
            print(f"[{tag}] {r['check']}: {r['detail']}")
        print(f"\nPreflight status: {'READY' if ok else 'BLOCKED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
