#!/usr/bin/env python3
"""Scope importer: CSV/JSON -> SQL for psql (dependency-free).

Input formats:
  * .json : [{"pattern": "example.com", "allowed": true, "note": "apex"}, ...]
            (`allowed` MUST be a strict JSON boolean: true or false)
  * CSV   : one entry per line, `pattern,allow|deny[,note]` (RFC 4180 quoting)

Usage:
    python3 scripts/import_scope.py --program myprogram scope.csv \
        | docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"

Patterns are validated with the SAME rules as common/scope.py before any SQL
is emitted, and values are SQL-escaped - nothing raw reaches the database.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from common.scope import InvalidTarget, ScopeEntry  # noqa: E402

_ALLOW_TOKENS = {"allow", "true", "yes", "in"}
_DENY_TOKENS = {"deny", "false", "no", "out"}


def sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def parse_entries(path: pathlib.Path):
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(raw_text)
        if not isinstance(data, list):
            raise SystemExit(f"{path}: top-level JSON value must be a list of entries")
        for idx, row in enumerate(data, 1):
            if not isinstance(row, dict):
                raise SystemExit(f"{path}: entry #{idx} must be a JSON object")
            if "pattern" not in row or "allowed" not in row:
                raise SystemExit(
                    f"{path}: entry #{idx} missing required 'pattern' or 'allowed' key"
                )
            if not isinstance(row["allowed"], bool):
                raise SystemExit(
                    f"{path}: entry #{idx} 'allowed' must be a JSON boolean "
                    f"(true/false), got {type(row['allowed']).__name__}: {row['allowed']!r}"
                )
            yield str(row["pattern"]), row["allowed"], str(row.get("note", ""))
    else:
        reader = csv.reader(io.StringIO(raw_text))
        for lineno, parts in enumerate(reader, 1):
            if not parts:
                continue
            first = parts[0].strip()
            if not first or first.startswith("#"):
                continue
            if len(parts) < 2:
                raise SystemExit(f"{path}:{lineno}: expected 'pattern,allow|deny[,note]'")
            decision = parts[1].strip().lower()
            if decision in _ALLOW_TOKENS:
                allowed = True
            elif decision in _DENY_TOKENS:
                allowed = False
            else:
                raise SystemExit(
                    f"{path}:{lineno}: illegal decision {parts[1]!r}; "
                    f"expected one of {sorted(_ALLOW_TOKENS | _DENY_TOKENS)}"
                )
            note = parts[2].strip() if len(parts) > 2 else ""
            yield first, allowed, note


def main() -> int:
    parser = argparse.ArgumentParser(description="Import program scope into the platform DB.")
    parser.add_argument("--program", required=True, help="existing program name")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="explicitly permit clearing all scope entries when input has 0 rows",
    )
    parser.add_argument("scope_file", help=".json or .csv scope definition")
    args = parser.parse_args()

    program = args.program.strip().lower()
    if not re.match(r"^[a-z0-9_-]{2,64}$", program):
        raise SystemExit(f"illegal program name: {args.program!r}")

    parsed_rows: list[tuple[ScopeEntry, str]] = []
    for pattern, allowed, note in parse_entries(pathlib.Path(args.scope_file)):
        try:
            entry = ScopeEntry.parse(pattern, allowed)
        except InvalidTarget as exc:
            raise SystemExit(f"rejecting pattern {pattern!r}: {exc}") from exc
        parsed_rows.append((entry, note or ""))

    if not parsed_rows and not args.allow_empty:
        raise SystemExit(
            f"refusing to wipe scope for {program!r} with 0 entries "
            "(pass --allow-empty if intentional)"
        )

    q_prog = sql_quote(program)
    statements = [
        "BEGIN;",
        "DO $scope_guard$",
        "BEGIN",
        f"  IF NOT EXISTS (SELECT 1 FROM programs WHERE name = {q_prog}) THEN",
        f"    RAISE EXCEPTION 'program % does not exist', {q_prog};",
        "  END IF;",
        "END $scope_guard$;",
        "DELETE FROM scope_entries WHERE program_id = "
        f"(SELECT id FROM programs WHERE name = {q_prog});",
    ]
    for entry, note in parsed_rows:
        statements.append(
            "INSERT INTO scope_entries (program_id, pattern, kind, is_allowed, note) "
            "SELECT id, {p}, '{k}', {a}, {n} FROM programs WHERE name = {prog};".format(
                p=sql_quote(entry.pattern), k=entry.kind,
                a="TRUE" if entry.is_allowed else "FALSE",
                n=sql_quote(note), prog=q_prog,
            )
        )

    statements.extend([
        f"-- sanity: deny-wins check summary for {len(parsed_rows)} entries",
        "COMMIT;",
    ])
    print("\n".join(statements))
    print(f"-- imported {len(parsed_rows)} scope entries for program {program!r}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
