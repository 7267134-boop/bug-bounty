"""Stage 6 — report generation (pure functions, no I/O).

Consumes ONLY validated + new findings (Pillar B: reports never surface
unvalidated noise; Pillar A cost model: state diffing already filtered
repeats upstream). Produces a typed JSON report and a Markdown rendering
with CVSS scoring and safe PoC cURL commands.

Safety invariant: finding values originated from scope-validated targets,
but report output is often pasted into a human terminal — every URL is
charset-allowlisted before being embedded in a shell command, and anything
that fails the check ships WITHOUT a PoC instead of a dangerous one.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

REPORT_VERSION = 2

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Standard limitation disclosure shipped with every report - automated
# coverage is never exhaustive and reviewers must know what was NOT done.
LIMITATIONS = (
    "Only findings that are BOTH human-validated and new for the program are "
    "included; unvalidated detections remain in the triage queue.",
    "Active validation is bounded by the runtime mode (non-destructive "
    "ceilings); some weaknesses may therefore be detected but not confirmed.",
    "Crawling depth, wordlist breadth and port range follow the configured "
    "scan depth/resource profile - absence of a finding is not proof of "
    "absence.",
    "Authentication-protected areas were tested only via unauthenticated "
    "probes unless explicitly configured otherwise.",
    "Findings reflect the state of the target during the scan window only.",
)

# Remediation guidance per finding type (fallback: severity-based advice).
REMEDIATION: dict[str, str] = {
    "sqlmap-sqli": "Use parameterized queries/prepared statements for every "
                   "data access; validate and cast inputs server-side; "
                   "minimize DB account privileges.",
    "exposed_git": "Remove .git directories from deployed artifacts and add "
                   "a deny rule for dot-directories at the web server.",
    "exposed_env_file": "Remove environment files from the web root; rotate "
                        "every credential they contained.",
    "sensitive_key_file": "Revoke and rotate the exposed key immediately; "
                          "block access to key paths at the web server.",
    "phpinfo_page": "Remove phpinfo pages from production; disable exposure "
                    "of runtime configuration.",
    "spring_actuator": "Restrict /actuator endpoints to internal networks or "
                       "require authentication; disable env/heapdump routes.",
    "open_directory_listing": "Disable autoindexing; serve explicit index "
                              "pages or deny listing directives.",
    "api_docs_exposed": "Keep API documentation behind authentication in "
                        "production environments.",
    "graphql_endpoint": "Disable introspection in production, add depth "
                        "limiting and authentication on mutations.",
    "backup_artifact": "Delete backup/dump artifacts from web-served paths; "
                       "store backups outside the web root with encryption.",
    "admin_surface": "Require strong authentication + IP allowlisting for "
                     "admin surfaces; enable lockout/rate limiting.",
    "server_status_page": "Restrict server-status/server-info to localhost "
                          "or an authenticated management network.",
    "cors_misconfig": "Reflect origins only from an explicit allowlist; "
                      "avoid wildcard ACAO with credentials.",
    "secret": "Rotate the exposed credential immediately and purge it from "
              "history; scan repositories/build outputs for recurrence.",
    "tech_version_disclosure": "Suppress Server/X-Powered-By version tokens; "
                               "keep components patched regardless.",
    "default_page": "Replace vendor default pages; unused vhosts should not "
                    "answer publicly.",
    "exposed_vcs": "Block VCS metadata directories at the web server and "
                   "exclude them from deployment bundles.",
    "stale_artifact": "Remove stale files from the deployed tree.",
    "error_log_surface": "Disable public error-log viewers; ship logs to a "
                         "private sink.",
    "legacy_cgi": "Disable legacy CGI handlers unless explicitly required.",
    "auth_challenge": "Enforce rate limiting + MFA on challenged endpoints.",
    "server_error_page": "Return generic error pages; log stack traces "
                         "server-side only.",
}

# Allowlist for URLs embedded into cURL single-quoted strings: no quotes,
# no shell metacharacters ($ ` ; | & < > \ whitespace). $ is excluded even
# though single-quotes neutralize it — reports get pasted into other contexts.
_SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-_~:/?#\[\]@!&()*+,;=%]+$")
_URL_ANYWHERE_RE = re.compile(r"https?://[^\s'\"<>`$]+")

_CORS_ORIGIN = "https://cors-probe.example"


def cvss_of(finding: dict) -> tuple[float | None, str | None]:
    """(score, vector) — reported only when a tool actually computed it."""
    score = finding.get("cvss_score")
    vector = finding.get("cvss_vector")
    if score is None:
        evidence = finding.get("evidence") or {}
        if isinstance(evidence, dict):
            score = evidence.get("cvss_score")
            vector = vector or evidence.get("cvss_vector")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    return score, (str(vector) if vector else None)


def _extract_url(finding: dict) -> tuple[str | None, str]:
    """(url_or_None, source_field_used).

    Rejects sources where suspicious trailing material follows the URL —
    a value like ``https://x.com/?q='; rm -rf /'`` yields NO usable URL.
    """
    for key in ("matched_at", "value"):
        source = str(finding.get(key) or "")
        match = _URL_ANYWHERE_RE.search(source)
        if match:
            trailing = source[match.end():].strip()
            if any(c in source for c in "`;$") or trailing:
                continue
            return match.group(0), key
    return None, ""


def poc_curl(finding: dict) -> str | None:
    """One reproducible cURL command, or None when none can be proven safe."""
    ftype = str(finding.get("type") or "")
    if ftype == "secret":
        return None                     # secrets are not request-reproducible
    url, _ = _extract_url(finding)
    if not url or not _SAFE_URL_RE.match(url):
        return None
    if ftype == "cors_misconfig":
        return (f"curl -sk -i -H 'Origin: {_CORS_ORIGIN}' '{url}' "
                f"# inspect 'access-control-allow-origin' in response")
    return f"curl -sk -i '{url}'"


_SEVERITY_IMPACT = {
    "critical": "Full compromise of the affected asset or sensitive data is "
                "realistic; immediate remediation required.",
    "high": "Significant confidentiality/integrity impact is plausible for "
            "the affected asset.",
    "medium": "Limited but concrete security impact; chainable with other "
              "issues.",
    "low": "Minor exposure or hardening gap; fix during normal maintenance.",
    "info": "Informational observation that supports further analysis.",
}

_TYPE_IMPACT = {
    "exposed_git": "Attackers can reconstruct the full source code and "
                   "history, including removed secrets.",
    "exposed_env_file": "Application secrets (DB/API keys) are readable by "
                        "anyone with the URL.",
    "sensitive_key_file": "Private key material enables impersonation and "
                          "decryption of related traffic.",
    "open_directory_listing": "Every file below the listed directory is "
                              "enumerable without authorization.",
    "spring_actuator": "Management endpoints expose environment variables, "
                       "routes and heap dumps.",
    "sqlmap-sqli": "Database read/modification via injected parameters was "
                   "confirmed by the validation tool.",
}


def impact_of(finding: dict) -> str:
    ftype = str(finding.get("type") or "")
    if ftype in _TYPE_IMPACT:
        return _TYPE_IMPACT[ftype]
    severity = str(finding.get("severity") or "info").lower()
    return _SEVERITY_IMPACT.get(severity, _SEVERITY_IMPACT["info"])


def remediation_for(finding: dict) -> str:
    ftype = str(finding.get("type") or "")
    if ftype in REMEDIATION:
        return REMEDIATION[ftype]
    severity = str(finding.get("severity") or "info").lower()
    if severity in ("critical", "high"):
        return ("Prioritize remediation of this validated weakness; re-scan "
                "after the fix to confirm closure.")
    return "Review and apply standard hardening guidance for this class."


def reproduction_steps(finding: dict, poc: str | None) -> list[str]:
    """Deterministic, human-followable reproduction steps."""
    asset = (finding.get("value") or finding.get("matched_at")
             or "(see entity above)")
    steps = [f"Target asset: {asset}"]
    url = finding.get("matched_at")
    if poc:
        steps.append("Issue the exact request shown in the PoC cURL command.")
    elif finding.get("type") == "secret":
        steps.append("Open the referenced location and compare against the "
                     "redacted preview — the full secret is intentionally "
                     "omitted from this report.")
        if url:
            steps.append(f"Referenced location: {url}")
    else:
        steps.append("Manually reproduce the check described in the "
                     "evidence/classification fields of the raw finding.")
    steps.append("Expected result confirming the issue: see Evidence and "
                 "Impact sections above.")
    return steps


def executive_summary(findings: list[dict]) -> dict:
    by_severity = {s: 0 for s in SEVERITY_ORDER}
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        by_severity[severity] = by_severity.get(severity, 0) + 1
    critical, high = by_severity["critical"], by_severity["high"]
    if total := len(findings):
        if critical:
            posture = ("URGENT: critical, human-validated findings require "
                       "immediate remediation and bounty submission.")
        elif high:
            posture = ("Elevated risk: high-severity validated findings "
                       "warrant prompt reporting.")
        elif by_severity["medium"] or by_severity["low"]:
            posture = "Moderate: lower-impact validated findings to triage into reports."
        else:
            posture = "Informational-only delta this scan."
        headline = f"{total} new validated finding(s)."
    else:
        headline = "No new validated findings this scan."
        posture = "Nothing actionable — the attack surface did not change."
    return {
        "total_findings": len(findings),
        "by_severity": {k: v for k, v in by_severity.items()},
        "headline": headline,
        "posture": posture,
    }


def build_report(material: dict, generated_at: datetime | None = None,
                 mode: dict | None = None, events: list[dict] | None = None,
                 ) -> dict:
    """Typed report from ``database.report_material`` output.

    ``mode``      - the resolved runtime profile (what was allowed to run).
    ``events``    - chronological audit trail for this scan (incident
                    narrative backing: what happened / how / why).
    """
    scan = material.get("scan") or {}
    # Defense in depth: sort here too — never trust upstream row order,
    # even though the SQL already orders by severity.
    findings_in = sorted(
        material.get("findings") or [],
        key=lambda f: (SEVERITY_ORDER.get(
            str(f.get("severity") or "info").lower(), 4),
            str(f.get("type") or ""), str(f.get("finding_id") or "")))
    findings: list[dict] = []
    for rank, finding in enumerate(findings_in, start=1):
        score, vector = cvss_of(finding)
        poc = poc_curl(finding)
        enriched = {
            "rank": rank,
            "finding_id": finding.get("finding_id"),
            "type": finding.get("type"),
            "severity": (finding.get("severity") or "info").lower(),
            "cvss_score": score,
            "cvss_vector": vector,
            "name": finding.get("name") or finding.get("type"),
            "value": finding.get("value"),
            "affected_asset": (finding.get("matched_at")
                               or finding.get("value")),
            "matched_at": finding.get("matched_at"),
            "poc_curl": poc,
            "tags": finding.get("tags") or [],
            "evidence": finding.get("evidence") or {},
            "confidence": float(finding["confidence"])
            if finding.get("confidence") is not None else None,
            "first_seen": str(finding.get("first_seen") or ""),
        }
        # Bug-bounty-required narrative fields.
        enriched["impact"] = impact_of(enriched)
        enriched["remediation"] = remediation_for(enriched)
        enriched["reproduction_steps"] = reproduction_steps(enriched, poc)
        findings.append(enriched)
    generated = (generated_at or datetime.now(timezone.utc)).isoformat()
    timeline = [{
        "ts": str(e.get("ts") or ""),
        "action": e.get("action"),
        "actor": e.get("actor"),
        "decision": e.get("decision"),
    } for e in (events or [])]
    return {
        "report_version": REPORT_VERSION,
        "generated_at": generated,
        "filters": {"validation_state": "validated", "is_new": True},
        "scan": {
            "scan_id": scan.get("scan_id"),
            "program": scan.get("program_name"),
            "workflow": scan.get("workflow"),
            "status": scan.get("status"),
            "requested_by": scan.get("requested_by"),
            "created_at": str(scan.get("created_at") or ""),
            "completed_at": str(scan.get("updated_at") or ""),
        },
        "mode": mode,
        "executive_summary": executive_summary(findings),
        "findings": findings,
        "timeline": timeline,
        "limitations": list(LIMITATIONS),
    }


def to_markdown(report: dict) -> str:
    """Human-ready Markdown rendering of a built report."""
    scan = report["scan"]
    summary = report["executive_summary"]
    lines: list[str] = [
        f"# Bug Bounty Report — {scan.get('workflow')} scan",
        "",
        f"* **Scan ID**: `{scan.get('scan_id')}`",
        f"* **Generated**: {report['generated_at']}",
        f"* **Scan status**: {scan.get('status')}",
        *([f"* **Program**: {scan['program']}"] if scan.get("program") else []),
        f"* **Scope of this report**: only findings that are both "
        f"human-`validated` and new (never seen in earlier scans).",
        "",
        "## Executive Summary",
        "",
        summary["headline"],
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for severity, count in summary["by_severity"].items():
        lines.append(f"| {severity} | {count} |")
    lines += ["", f"**Posture**: {summary['posture']}", ""]

    if not report["findings"]:
        lines += ["## Findings", "", "_No actionable findings._"]
    else:
        lines.append("## Findings")
        for finding in report["findings"]:
            cvss = finding["cvss_score"]
            cvss_txt = ""
            if cvss is not None:
                vector = (f" ({finding['cvss_vector']})"
                          if finding["cvss_vector"] else "")
                cvss_txt = f" — CVSS {cvss}{vector}"
            title = finding.get("name") or finding.get("type")
            lines += [
                "",
                f"### #{finding['rank']} [{finding['severity'].upper()}] "
                f"{title}{cvss_txt}",
                "",
                f"* **Type**: `{finding['type']}`",
                f"* **Entity**: `{finding['value']}`",
                f"* **Affected asset**: "
                f"{finding.get('affected_asset') or '—'}",
            ]
            if finding.get("matched_at"):
                lines.append(f"* **Matched at**: {finding['matched_at']}")
            if finding.get("tags"):
                lines.append("* **Tags**: " + ", ".join(
                    f"`{t}`" for t in finding["tags"]))
            lines += ["", f"**Impact:** {finding.get('impact', '')}"]
            lines += ["",
                      f"**Remediation:** {finding.get('remediation', '')}"]
            steps = finding.get("reproduction_steps") or []
            if steps:
                lines += ["", "**Reproduction steps:**", ""]
                lines += [f"{i}. {s}"
                          for i, s in enumerate(steps, start=1)]
            poc = finding.get("poc_curl")
            if poc:
                lines += ["", "**PoC (reproduce):**", "", "```bash",
                          poc, "```"]
            elif finding["type"] == "secret":
                evidence = finding.get("evidence") or {}
                preview = evidence.get("redacted_preview") or ""
                lines += ["", "**Note:** secret material is never included "
                              "in reports — rotate the credential at the "
                              "source."]
                if preview:
                    lines.append(f"* Redacted preview: `{preview}…`")

    # ---- incident / event narrative ------------------------------------ #
    timeline = report.get("timeline") or []
    lines += ["", "## Timeline (what happened, how it was detected)", ""]
    if timeline:
        for e in timeline:
            lines.append(f"* `{e.get('ts')}` — **{e.get('action')}** by "
                         f"{e.get('actor')} ({e.get('decision')})")
        lines += ["",
                  "_How detected_: each action above is an audited platform "
                  "decision; findings were produced by scoped tool runs and "
                  "promoted only through human triage.",
                  "_Why it matters_: the audit trail proves authorization, "
                  "mode limits and every skipped/blocked action."]
    else:
        lines.append("_No per-scan events recorded._")

    limitations = report.get("limitations") or []
    lines += ["", "## Limitations", ""]
    lines += [f"* {item}" for item in limitations]
    return "\n".join(lines) + "\n"


def to_html(report: dict) -> str:
    """Dependency-free standalone HTML rendering (every value escaped)."""
    import html as _html

    def esc(value) -> str:
        return _html.escape(str(value if value is not None else ""), True)

    scan = report["scan"]
    summary = report["executive_summary"]
    parts: list[str] = [
        "<!DOCTYPE html><html><head><meta charset='utf-8'>",
        "<title>Bug Bounty Report</title><style>",
        "body{background:#0d1117;color:#e6edf3;font:14px/1.5 sans-serif;"
        "padding:24px;max-width:960px;margin:auto}",
        "table{border-collapse:collapse;width:100%}",
        "th,td{border:1px solid #30363d;padding:6px 10px;text-align:left}",
        ".sev-critical,.sev-high{color:#f85149}.sev-medium{color:#d29922}",
        "code,pre{background:#161b22;border-radius:4px;padding:2px 6px}",
        "pre{overflow-x:auto;padding:10px}</style></head><body>",
        f"<h1>Bug Bounty Report — {esc(scan.get('workflow'))} scan</h1>",
        f"<p>Scan <code>{esc(scan.get('scan_id'))}</code> | status "
        f"{esc(scan.get('status'))}"
        + (f" | program {esc(scan.get('program'))}"
           if scan.get("program") else "")
        + f" | generated {esc(report['generated_at'])}</p>",
        "<h2>Executive summary</h2>",
        f"<p>{esc(summary['headline'])} {esc(summary['posture'])}</p>",
        "<table><tr><th>Severity</th><th>Count</th></tr>",
    ]
    for severity, count in summary["by_severity"].items():
        sev_norm = str(severity or "info").lower()
        sev_cls = sev_norm if sev_norm in SEVERITY_ORDER else "info"
        parts.append(f"<tr><td class='sev-{sev_cls}'>{esc(sev_norm)}"
                     f"</td><td>{esc(count)}</td></tr>")
    parts.append("</table><h2>Findings</h2>")
    if not report["findings"]:
        parts.append("<p><em>No actionable findings.</em></p>")
    for finding in report["findings"]:
        cvss = finding.get("cvss_score")
        cvss_txt = ""
        if cvss is not None:
            cvss_txt = f" — CVSS {esc(cvss)}"
            if finding.get("cvss_vector"):
                cvss_txt += f" ({esc(finding['cvss_vector'])})"
        sev_label = str(finding.get("severity") or "info").upper()
        parts.append(
            f"<h3>#{esc(finding.get('rank'))} [{esc(sev_label)}] "
            f"{esc(finding.get('name') or finding.get('type'))}{cvss_txt}</h3>"
            "<p>Type <code>" + esc(finding["type"]) + "</code> · asset "
            "<code>" + esc(finding.get("affected_asset")) + "</code></p>"
            f"<p><b>Impact:</b> {esc(finding.get('impact'))}</p>"
            f"<p><b>Remediation:</b> {esc(finding.get('remediation'))}</p>")
        steps = finding.get("reproduction_steps") or []
        if steps:
            parts.append("<ol>" + "".join(
                f"<li>{esc(s)}</li>" for s in steps) + "</ol>")
        poc = finding.get("poc_curl")
        if poc:
            parts.append(f"<h4>PoC</h4><pre>{esc(poc)}</pre>")
        elif finding["type"] == "secret":
            parts.append("<p><b>Note:</b> secret material is never included "
                         "in reports — rotate the credential at the source."
                         "</p>")
    timeline = report.get("timeline") or []
    parts.append("<h2>Timeline</h2><ul>" + "".join(
        f"<li><code>{esc(e.get('ts'))}</code> — {esc(e.get('action'))} by "
        f"{esc(e.get('actor'))} ({esc(e.get('decision'))})</li>"
        for e in timeline)
        + ("</ul>" if timeline else "<li><em>none recorded</em></li></ul>"))
    parts.append("<h2>Limitations</h2><ul>" + "".join(
        f"<li>{esc(item)}</li>" for item in report.get("limitations") or [])
        + "</ul></body></html>")
    return "\n".join(parts)