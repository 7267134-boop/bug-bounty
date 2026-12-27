"""Master Node API - the only internet-facing component.

Endpoints:
  POST /api/v1/scans        submit a scan (auth required; scope enforced)
  GET  /api/v1/scans/{id}   scan status + task states
  GET  /api/v1/scans        recent scans (dashboard backing)
  GET  /api/v1/findings     filtered findings (triage backing)
  PATCH /api/v1/findings/{id}/triage   human validate/refute decision
  GET  /api/v1/dashboard    aggregated snapshot for the control UI
  GET  /api/v1/workflows    list available workflow names
  GET  /api/v1/workers      live worker fleet from heartbeats
  GET  /api/v1/mode         active runtime-mode selection (auth)
  GET  /metrics             prometheus-style counters (auth)
  GET  /healthz /readyz     liveness / readiness

Ownership: the master OWNS planning, dispatch gating, scan finalization,
stale-delivery reclamation and heartbeat garbage collection. Workers never
perform master-owned state transitions.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import pathlib
import re
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from common import db as database
from common.config import Settings, load_settings
from common.logging_setup import setup_logging
from common.redis_client import TaskQueue
from common.scope import (
    InvalidTarget,
    evaluate,
    load_entries,
    normalize_target,
)

from .orchestrator import (
    WorkflowError,
    available_workflows,
    load_workflow,
    plan_tasks,
)

log = logging.getLogger("master.api")

STATE = {"settings": None, "pool": None, "queue": None}
BACKGROUND_TASK = None


def get_settings() -> Settings:
    return STATE["settings"]


_WORKFLOW_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{2,48}$")


async def require_token(x_api_token: str = Header(default="")) -> None:
    settings: Settings | None = get_settings()
    if settings is None:
        raise HTTPException(status_code=503, detail="server not initialized")
    if not x_api_token:
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Token")
    is_human = bool(settings.api_token) and hmac.compare_digest(
        x_api_token, settings.api_token
    )
    is_mcp = bool(settings.mcp_api_token) and hmac.compare_digest(
        x_api_token, settings.mcp_api_token
    )
    if not (is_human or is_mcp):
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Token")


async def require_human_token(x_api_token: str = Header(default="")) -> None:
    """Enforce Pillar B: only the human operator token may triage findings."""
    settings: Settings | None = get_settings()
    if settings is None:
        raise HTTPException(status_code=503, detail="server not initialized")
    if not x_api_token:
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Token")
    if settings.api_token and hmac.compare_digest(x_api_token, settings.api_token):
        return
    if settings.mcp_api_token and hmac.compare_digest(
        x_api_token, settings.mcp_api_token
    ):
        raise HTTPException(
            status_code=403,
            detail="human-only endpoint: MCP agent tokens cannot triage findings (Pillar B)",
        )
    raise HTTPException(status_code=401, detail="invalid or missing X-API-Token")


# --------------------------------------------------------------------- #
class ScanRequest(BaseModel):
    program: str = Field(min_length=2, max_length=64)
    workflow: str = Field(min_length=3, max_length=49)
    targets: list[str] = Field(min_length=1, max_length=100)
    requested_by: str = Field(min_length=2, max_length=128)

    @field_validator("program", "workflow", "requested_by")
    @classmethod
    def _safe(cls, v: str) -> str:
        if any(ch in v for ch in "\r\n\x00") or not v.strip():
            raise ValueError("illegal characters")
        return v.strip()

    @field_validator("workflow")
    @classmethod
    def _valid_workflow_name(cls, v: str) -> str:
        if not _WORKFLOW_NAME_RE.match(v):
            raise ValueError(
                "workflow must match ^[a-z][a-z0-9_-]{2,48}$ (no path separators or dots)"
            )
        return v


from typing import Literal  # noqa: E402


class TriageRequest(BaseModel):
    """Human triage decision (Pillar B of the cost strategy)."""

    decision: Literal["validated", "refuted"]
    note: str = ""
    requested_by: str = Field(min_length=2, max_length=128)

    @field_validator("note", "requested_by")
    @classmethod
    def _safe(cls, v: str) -> str:
        if any(ch in v for ch in "\r\n\x00"):
            raise ValueError("illegal characters")
        return v.strip()


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        settings = load_settings()
        setup_logging("master", settings.log_level)
        from common.modes import resolve_runtime_profile

        profile = resolve_runtime_profile(settings)
        STATE["profile"] = profile
        for w in profile.warnings:
            log.warning("runtime mode", extra={"notice": w})
        log.info("runtime mode resolved", extra=profile.as_dict())
        # Two-tiered bilingual tool documentation (Hebrew/RTL) - loaded once,
        # kept out of the request path and out of the core engine entirely.
        try:
            import json as _docs_json

            STATE["tool_docs"] = _docs_json.loads(
                pathlib.Path(settings.tool_docs_path).read_text(
                    encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - docs must never block boot
            log.warning("tool docs unavailable",
                        extra={"error": str(exc),
                               "path": settings.tool_docs_path})
            STATE["tool_docs"] = {}
        STATE["settings"] = settings
        STATE["pool"] = await database.wait_for_db(settings.pg_dsn)
        await database.run_migrations(STATE["pool"])
        STATE["queue"] = TaskQueue(settings.redis_url, settings.stream_key,
                                   settings.consumer_group)
        await STATE["queue"].connect()
        task = _spawn_background_task()
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            await STATE["queue"].close()
            await STATE["pool"].close()

    app = FastAPI(title="Bug Bounty Automation Platform - Master",
                  version="0.1.0", docs_url=None, redoc_url=None,
                  lifespan=lifespan)

    _REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next):
        from common.logging_setup import reset_request_id, set_request_id

        incoming = (request.headers.get("x-request-id") or "").strip()
        req_id = incoming if _REQ_ID_RE.match(incoming) else secrets.token_hex(12)
        tok = set_request_id(req_id)
        t0 = time.monotonic()
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            log.info(
                "http request",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": round((time.monotonic() - t0) * 1000, 2),
                },
            )
            return response
        finally:
            reset_request_id(tok)

    # ---------------- health ---------------- #
    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "alive"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        db_ok = False
        redis_ok = False
        try:
            if STATE.get("pool") is not None:
                db_ok = bool(await STATE["pool"].fetchval("SELECT 1"))
        except Exception:  # noqa: BLE001
            pass
        try:
            if STATE.get("queue") is not None:
                redis_ok = bool(await STATE["queue"].ping())
        except Exception:  # noqa: BLE001
            pass
        ok = db_ok and redis_ok
        return JSONResponse(
            status_code=200 if ok else 503,
            content={"status": "ok" if ok else "degraded",
                     "postgres": db_ok, "redis": redis_ok},
        )

    @app.get("/api/v1/workflows", dependencies=[Depends(require_token)])
    async def list_workflows(settings: Settings = Depends(get_settings)) -> dict:
        return {"workflows": available_workflows(settings.workflows_dir)}

    @app.get("/api/v1/scans", dependencies=[Depends(require_token)])
    async def list_scans_route(limit: int = 25) -> dict:
        rows = await database.list_scans(STATE["pool"], limit)
        for r in rows:
            r["created_at"] = str(r.get("created_at"))
        return {"scans": rows}

    def _current_profile():
        """Resolved runtime profile (lazily for test harnesses that bypass
        lifespan)."""
        profile = STATE.get("profile")
        if profile is None:
            from common.modes import resolve_runtime_profile

            profile = resolve_runtime_profile(get_settings())
            STATE["profile"] = profile
        return profile

    @app.get("/api/v1/mode", dependencies=[Depends(require_token)])
    async def get_mode() -> dict:
        """The active runtime-mode selection (toolset/visibility/resource/
        analysis) incl. effective capabilities and operator warnings."""
        return {"mode": _current_profile().as_dict()}

    def _tool_docs() -> dict:
        """Cached bilingual docs catalog (empty dict when unavailable)."""
        return STATE.get("tool_docs") or {}

    @app.get("/api/v1/docs/tools", dependencies=[Depends(require_token)])
    async def docs_tools_list() -> dict:
        """Level-1 overview for EVERY integrated tool (Hebrew/RTL)."""
        docs = _tool_docs()
        items = []
        for tid, doc in sorted((docs.get("tools") or {}).items()):
            l1 = doc.get("level1") or {}
            items.append({
                "tool": tid,
                "category": l1.get("category"),
                "rating": l1.get("rating"),
                "purpose": l1.get("purpose"),
                "alternatives": l1.get("alternatives") or [],
                "has_deep_manual": bool(doc.get("level2")),
            })
        return {"lang": docs.get("lang", "he"),
                "dir": docs.get("dir", "rtl"), "tools": items}

    @app.get("/api/v1/docs/tools/{tool_id}",
             dependencies=[Depends(require_token)])
    async def docs_tool_detail(tool_id: str) -> dict:
        """Level-2 deep-dive manual: mechanics, flags, I/O contract."""
        doc = (_tool_docs().get("tools") or {}).get(tool_id)
        if not doc:
            raise HTTPException(status_code=404,
                                detail=f"no manual for tool {tool_id!r}")
        return {"tool": tool_id, **doc}

    @app.get("/api/v1/dashboard", dependencies=[Depends(require_token)])
    async def dashboard() -> dict:
        """Aggregated snapshot powering the control UI (single round-trip).

        Carries everything the live view needs: KPI metrics, recent scans,
        the unvalidated-severity backlog histogram and the audit-event tail
        (reNgine-style ops dashboard without extra client round-trips).
        """
        pool = STATE["pool"]
        return {
            "metrics": await database.metrics_snapshot(pool),
            "scans": [
                {**row, "created_at": str(row.get("created_at"))}
                for row in await database.list_scans(pool, 15)
            ],
            "severity": await database.severity_histogram(pool),
            "events": [
                {**row, "ts": str(row.get("ts"))}
                for row in await database.recent_events(pool, 12)
            ],
            "mode": _current_profile().as_dict(),
        }

    @app.get("/api/v1/workers", dependencies=[Depends(require_token)])
    async def list_workers_route() -> dict:
        """Live worker fleet (heartbeat table; GC prunes rows >10 min old)."""
        workers = await database.list_workers(STATE["pool"])
        for w in workers:
            w["last_seen"] = str(w.get("last_seen"))
            caps = w.get("capabilities")
            w["capabilities"] = list(caps) if isinstance(caps, (list, tuple)) else []
        return {"workers": workers}

    @app.get("/api/v1/readiness", dependencies=[Depends(require_token)])
    async def readiness_route() -> dict:
        """GREEN/ORANGE/RED per tool per worker (from heartbeat payloads).

        Every entry carries the exact missing binary/credential and the
        actionable fix step, so an operator can resolve ORANGE/RED without
        leaving the dashboard.
        """
        pool = STATE["pool"]
        rows = await pool.fetch(
            "SELECT worker_id, readiness, last_seen"
            "  FROM worker_heartbeats ORDER BY last_seen DESC"
        )
        workers: list[dict] = []
        summary = {"green": 0, "orange": 0, "red": 0}
        for row in rows:
            payload = row["readiness"]
            if not isinstance(payload, dict):
                try:
                    import json as _json

                    payload = _json.loads(payload or "{}")
                except ValueError:
                    payload = {}
            tools = payload.get("tools") or []
            for t in tools:
                if t.get("status") in summary:
                    summary[t["status"]] += 1
            workers.append({
                "worker_id": row["worker_id"],
                "last_seen": str(row.get("last_seen")),
                "summary": payload.get("summary") or {},
                "tools": tools,
            })
        return {"workers": workers, "summary": summary}


    @app.get("/api/v1/findings", dependencies=[Depends(require_token)])
    async def list_findings_route(
        scan_id: str | None = None,
        state: str | None = None,
        severity: str | None = None,
        is_new: bool | None = None,
        limit: int = 50,
    ) -> dict:
        rows = await database.list_findings(
            STATE["pool"], scan_id=scan_id, state=state,
            severity=severity, is_new=is_new, limit=limit,
        )
        for r in rows:
            r["first_seen"] = str(r.get("first_seen"))
        return {"findings": rows}

    @app.patch("/api/v1/findings/{finding_id}/triage",
               dependencies=[Depends(require_human_token)])
    async def triage_finding_route(finding_id: str,
                                   body: TriageRequest) -> dict:
        """Human-in-the-loop gate (Pillar B): validate or refute a finding.

        Only ``validated`` findings are eligible for AI deep-dive / reporting.
        Every decision lands in the audit trail.
        """
        pool = STATE["pool"]
        row = await database.triage_finding(
            pool, finding_id, body.decision,
            actor=f"human:{body.requested_by}",
        )
        if row is None:
            raise HTTPException(status_code=404, detail="finding not found")
        await database.audit_event(
            pool, actor=body.requested_by, action="finding.triage",
            subject=finding_id, decision="allow",
            details={"decision": body.decision, "note": body.note,
                     "type": row["type"], "value": row["value"]},
        )
        log.info("finding triaged", extra={"finding_id": finding_id,
                                           "decision": body.decision})
        return {"finding": row}

    _static_dir = pathlib.Path(__file__).resolve().parent / "static"

    @app.get("/", include_in_schema=False)
    async def index() -> "HTMLResponse":
        from fastapi.responses import HTMLResponse

        nonce = secrets.token_urlsafe(16)
        html = (_static_dir / "index.html").read_text(encoding="utf-8").replace(
            "__CSP_NONCE__", nonce
        )
        headers = {
            "Content-Security-Policy": (
                f"default-src 'none'; script-src 'nonce-{nonce}'; "
                "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "img-src 'self' data:; base-uri 'self'; "
                "frame-ancestors 'none'; form-action 'self'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        }
        return HTMLResponse(content=html, headers=headers)

    def _prom_escape(val: object) -> str:
        return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    def _format_prometheus(snap: dict) -> str:
        lines = [
            "# TYPE bb_workers_alive gauge", f"bb_workers_alive {snap['workers_alive']}",
            "# TYPE bb_findings_total counter", f"bb_findings_total {snap['findings_total']}",
            "# TYPE bb_findings_new counter", f"bb_findings_new {snap['findings_new']}",
            "# TYPE bb_findings_unvalidated gauge",
            f"bb_findings_unvalidated {snap['findings_unvalidated']}",
        ]
        for status, n in snap["scans"].items():
            lines.append(f'bb_scans{{status="{_prom_escape(status)}"}} {n}')
        for state, n in snap["tasks"].items():
            lines.append(f'bb_tasks{{state="{_prom_escape(state)}"}} {n}')
        return "\n".join(lines) + "\n"

    @app.get("/metrics", dependencies=[Depends(require_token)])
    async def metrics() -> dict:
        """Prometheus-style snapshot (JSON). Scrape-adapter friendly."""
        snap = await database.metrics_snapshot(STATE["pool"])
        return {"snapshot": snap, "prometheus": _format_prometheus(snap)}

    @app.get("/metrics/prometheus", dependencies=[Depends(require_token)])
    async def metrics_prometheus() -> PlainTextResponse:
        """Native Prometheus text exposition format (0.0.4)."""
        snap = await database.metrics_snapshot(STATE["pool"])
        return PlainTextResponse(
            content=_format_prometheus(snap),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    # ---------------- scan submission ---------------- #
    @app.post("/api/v1/scans", status_code=201, dependencies=[Depends(require_token)])
    async def submit_scan(req: ScanRequest) -> dict:
        settings: Settings = get_settings()
        pool = STATE["pool"]
        queue: TaskQueue = STATE["queue"]

        program = await database.get_program_by_name(pool, req.program)
        if program is None or not program["enabled"]:
            await database.audit_event(
                pool, actor=req.requested_by, action="scan.reject_unknown_program",
                subject=req.program, decision="deny", details={},
            )
            raise HTTPException(status_code=403, detail=f"unknown program {req.program!r}")

        workflows_root = pathlib.Path(settings.workflows_dir).resolve()
        wf_path = (workflows_root / f"{req.workflow}.yaml").resolve()
        if wf_path.parent != workflows_root:
            raise HTTPException(status_code=400, detail="invalid workflow path")
        try:
            workflow = load_workflow(wf_path)
        except WorkflowError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        entries = load_entries(await database.get_scope_rows(pool, str(program["id"])))

        decisions: list[dict] = []
        allowed_targets: list[str] = []
        for raw_target in req.targets:
            try:
                target = normalize_target(raw_target)
                decision = evaluate(target, entries)
                decisions.append({"target": raw_target, "allowed": decision.allowed,
                                  "reason": decision.reason})
                if decision.allowed:
                    allowed_targets.append(target)
            except InvalidTarget as exc:
                decisions.append({"target": str(raw_target), "allowed": False,
                                  "reason": f"invalid target: {exc}"})

        denied = [d for d in decisions if not d["allowed"]]
        await database.audit_event(
            pool, actor=req.requested_by,
            action="scan.submit" if not denied else "scan.submit_partial_denies",
            subject=req.program, decision="allow" if not denied else "deny",
            details={"workflow": req.workflow, "decisions": decisions},
        )
        if not allowed_targets:
            raise HTTPException(status_code=403,
                                detail={"message": "all targets rejected by scope policy",
                                        "decisions": decisions})

        scan_id = await database.insert_scan(pool, str(program["id"]), req.workflow,
                                             req.requested_by)
        # Batched insert (executemany) - never per-row execute() in a loop.
        await pool.executemany(
            """INSERT INTO scan_targets(scan_id, target, decision, reason)
               VALUES($1::uuid, $2, $3, $4)""",
            [(scan_id, d["target"],
              "allow" if d["allowed"] else "deny", d["reason"])
             for d in decisions],
        )

        prof = _current_profile()
        tasks = plan_tasks(scan_id, str(program["id"]), workflow,
                           allowed_targets,
                           scan_depth=prof.scan_depth,
                           blocked_tools=prof.blocked_validation_tools,
                           sqlmap_level=prof.sqlmap_level,
                           sqlmap_risk=prof.sqlmap_risk,
                           # Selection matrix: reshape the pipeline around
                           # exactly the tools the operator enabled.
                           allowed_tools=prof.capabilities)
        # Auditability: record exactly which validation steps the runtime
        # mode halted (scan_only / stop-before), so the decision is always
        # traceable and never silent.
        validation_blocked = sorted({
            s["tool"] for s in workflow.get("steps", [])
            if s.get("tool") in prof.blocked_validation_tools
        })
        selection_dropped = sorted({
            s.get("tool") for s in workflow.get("steps", [])
            if s.get("tool") not in prof.capabilities
        } - {None})
        if validation_blocked:
            await database.audit_event(
                pool, actor="master", action="validation.blocked_by_mode",
                subject=scan_id, decision="info",
                details={"mode": prof.validation_mode,
                         "stop_before": prof.stop_before_validation,
                         "blocked_tools": validation_blocked},
            )
        if selection_dropped:
            await database.audit_event(
                pool, actor="master", action="tools.excluded_by_selection",
                subject=scan_id, decision="info",
                details={"select_mode": prof.select_mode,
                         "select_category": prof.select_category,
                         "excluded_tools": selection_dropped},
            )
        enqueued = 0
        dispatched_ids: list[str] = []
        root_messages: list[dict] = []
        for t in tasks:
            task_id = await database.insert_task(
                pool, scan_id=scan_id, step_name=t["step_name"], tool=t["tool"],
                payload={"target": t["target"], **t["params"]},
                idempotency_key=t["idempotency_key"],
                max_attempts=t["max_attempts"],
                depends_on=t.get("depends_on") or [],
                when_finding_type=t.get("when_finding_type"),
            )
            if task_id is None:
                continue
            if t.get("depends_on"):
                # Dispatcher promotes this once all dependencies succeed.
                continue
            root_messages.append(_task_message(task_id, t, program, scan_id))
            dispatched_ids.append(task_id)
        # One pipelined round-trip for the whole fan-out, then a single
        # dispatch-mark UPDATE (per-task calls cost N extra round-trips).
        if root_messages:
            await queue.enqueue_many(root_messages)
            await database.mark_dispatched(pool, dispatched_ids)
            enqueued = len(root_messages)
        await database.update_scan_status(pool, scan_id, "running")
        log.info("scan accepted", extra={"scan_id": scan_id, "tasks": enqueued})
        return {"scan_id": scan_id, "tasks_enqueued": enqueued,
                "targets_allowed": len(allowed_targets), "decisions": decisions,
                "validation_blocked": validation_blocked}

    @app.get("/api/v1/scans/{scan_id}", dependencies=[Depends(require_token)])
    async def scan_status(scan_id: str) -> dict:
        pool = STATE["pool"]
        row = await pool.fetchrow(
            "SELECT id::text, program_id::text, workflow, status, created_at "
            "FROM scans WHERE id = $1::uuid",   # PK index used (no ::text cast)
            scan_id,
        )
        if row is None:
            raise HTTPException(status_code=404, detail="scan not found")
        states = {
            r["state"]: r["n"] for r in await database.task_states(pool, scan_id)
        }
        return {"scan": dict(row), "task_states": states}

    @app.get("/api/v1/scans/{scan_id}/report",
             dependencies=[Depends(require_token)])
    async def scan_report_route(scan_id: str, format: str = "json") -> object:
        """Stage 6: validated+new findings as JSON, Markdown or HTML.

        The validated/new filter is applied IN THE DATABASE QUERY
        (Pillar B) — the renderer cannot accidentally leak unvalidated
        findings even if it wanted to. Every rendering includes the scan's
        audit timeline (incident narrative) and standard limitations.
        """
        from fastapi.responses import HTMLResponse, PlainTextResponse

        from .reporting import build_report, to_html, to_markdown

        fmt = str(format).strip().lower()
        if fmt not in ("json", "md", "html"):
            raise HTTPException(status_code=400,
                                detail="format must be 'json', 'md' or "
                                       "'html'")
        material = await database.report_material(STATE["pool"], scan_id)
        if material is None:
            raise HTTPException(status_code=404, detail="scan not found")
        events = await database.scan_events(STATE["pool"], scan_id)
        events = [{**e, "ts": str(e.get("ts") or "")} for e in events]
        report = build_report(material,
                              mode=(_current_profile().as_dict()
                                    if STATE.get("settings") else None),
                              events=events)
        if fmt == "md":
            return PlainTextResponse(to_markdown(report),
                                     media_type="text/markdown; charset=utf-8")
        if fmt == "html":
            return HTMLResponse(
                to_html(report),
                headers={
                    "Content-Security-Policy": (
                        "default-src 'none'; style-src 'unsafe-inline'; "
                        "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
                    ),
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                },
            )
        return report

    return app


def _task_message(task_id: str, planned: dict, program: dict, scan_id: str) -> dict:
    """Build the Redis stream payload from a planned-task dict."""
    target = planned["target"]
    message: dict = {
        "task_id": task_id,
        "idempotency_key": planned["idempotency_key"],
        "scan_id": scan_id,
        "program_id": str(program["id"]),
        "step_name": planned["step_name"],
        "tool": planned["tool"],
        "target": "" if "," in target else target,
        "params": planned["params"],
        "attempt": 1,
        "max_attempts": int(planned["max_attempts"]),
        "issued_at_epoch": time.time(),
    }
    # Per-program politeness ceiling travels with every message so the
    # worker can take MIN(wrapper ceiling, program ceiling) as the effective
    # launch rate - the stricter policy always wins.
    import math as _math
    program_rate = program.get("max_rate_rps")
    if program_rate is not None:
        try:
            rate_val = float(program_rate)
        except (TypeError, ValueError):
            rate_val = 0.0
        if _math.isfinite(rate_val) and rate_val > 0:
            message["rate_limit_rps"] = rate_val
    return message


async def _dispatch_ready_tasks(pool, queue) -> int:
    """Promote queued tasks whose dependencies have all succeeded."""
    import json as _json

    ready = await database.ready_tasks(pool)
    if not ready:
        return 0
    dispatched_ids: list[str] = []
    messages: list[dict] = []
    for row in ready:
        payload = row["payload"]
        if not isinstance(payload, dict):
            try:
                payload = _json.loads(payload or "{}")
            except ValueError:
                payload = {}
        target = str(payload.pop("target", ""))
        msg: dict = {
            "task_id": row["task_id"],
            "idempotency_key": row["idempotency_key"],
            "scan_id": row["scan_id"],
            "program_id": row["program_id"],
            "step_name": row["step_name"],
            "tool": row["tool"],
            "target": "" if "," in target else target,
            "params": payload,
            "attempt": 1,
            "max_attempts": int(row["max_attempts"]),
            "issued_at_epoch": time.time(),
        }
        import math as _math
        program_rate = row.get("max_rate_rps")
        if program_rate is not None:
            try:
                rate_val = float(program_rate)
            except (TypeError, ValueError):
                rate_val = 0.0
            if _math.isfinite(rate_val) and rate_val > 0:
                msg["rate_limit_rps"] = rate_val
        messages.append(msg)
        dispatched_ids.append(row["task_id"])
    if messages:
        await queue.enqueue_many(messages)
    await database.mark_dispatched(pool, dispatched_ids)
    log.info("dependency-ready tasks dispatched", extra={"count": len(dispatched_ids)})
    return len(dispatched_ids)


async def _background_loop() -> None:
    """Single master-owned maintenance loop.

    Responsibilities (clear ownership, no worker overlap):
      * reclaim stale task deliveries (crashed workers)
      * promote dependency/routing-gated tasks
      * finalize completed scans + heartbeat GC
    """
    settings: Settings = get_settings()
    queue: TaskQueue = STATE["queue"]
    pool = STATE["pool"]

    while True:
        try:
            await queue.reclaim_stale(settings.stale_requeue_secs * 1000)
            await _dispatch_ready_tasks(pool, queue)
            # Heartbeat GC is MASTER-owned; workers only insert their own row.
            await pool.execute(
                "DELETE FROM worker_heartbeats "
                "WHERE last_seen < now() - interval '10 minutes'"
            )
            await _finalize_scans(pool)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("background loop error", extra={"error": str(exc)})
        await asyncio.sleep(30)


def _spawn_background_task():
    """Spawn the maintenance loop from a running event loop."""
    return asyncio.create_task(_background_loop(), name="master-background")


async def _finalize_scans(pool) -> None:
    """Close scans whose task set is fully terminal.

    State-machine mapping: dependency-waiting tasks are state='queued' with
    dispatched=FALSE, so they correctly keep the scan open. Failed/dead steps
    cascade-abort their dependents (worker side, see db.abort_dependents),
    so a scan can never hang waiting on a doomed branch.
    """
    rows = await pool.fetch("""
        SELECT s.id::text AS scan_id
          FROM scans s
         WHERE s.status = 'running'
           AND NOT EXISTS (
               SELECT 1 FROM tasks t
                WHERE t.scan_id = s.id AND t.state IN ('queued','running'))
    """)
    for row in rows:
        counts = {r["state"]: r["n"] for r in await database.task_states(pool, row["scan_id"])}
        succeeded = counts.get("succeeded", 0)
        failed = sum(counts.get(s, 0) for s in ("failed", "aborted", "dead"))
        if succeeded or failed:
            new_status = "completed" if succeeded else "failed"
            await database.update_scan_status(pool, row["scan_id"], new_status)
            await database.audit_event(
                pool, actor="master", action="scan.finalized",
                subject=row["scan_id"], decision="info",
                details={"status": new_status, "states": counts},
            )
            from common.notifications import notify_event

            await notify_event(
                "scan.finalized",
                details={"scan_id": row["scan_id"], "status": new_status,
                         "task_states": counts},
                text=f"Scan {row['scan_id'][:8]}… {new_status}",
            )


app = create_app()
