#!/bin/sh
# ============================================================================
# PostgreSQL first-boot init script (/docker-entrypoint-initdb.d/10-init-worker-role.sh)
# Provisions the least-privilege `bb_worker` LOGIN role with WORKER_PG_PASSWORD
# and revokes PUBLIC CREATE on schema public under the bootstrap superuser.
# ============================================================================
set -eu

WORKER_USER="${WORKER_PG_USER:-bb_worker}"
WORKER_PASS="${WORKER_PG_PASSWORD:-}"

if [ -z "$WORKER_PASS" ]; then
    echo "ERROR: WORKER_PG_PASSWORD must be set to initialize least-privilege worker role" >&2
    exit 1
fi

case "$(printf '%s' "$WORKER_PASS" | tr '[:upper:]' '[:lower:]')" in
    *change_me*)
        echo "ERROR: WORKER_PG_PASSWORD still contains CHANGE_ME placeholder" >&2
        exit 1
        ;;
esac

psql -v ON_ERROR_STOP=1 \
     -v worker_user="$WORKER_USER" \
     -v worker_pass="$WORKER_PASS" \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" <<'EOSQL'
SELECT format(
    'CREATE ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
    :'worker_user',
    :'worker_pass'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'worker_user')
\gexec

SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'worker_user', :'worker_pass')
\gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
EOSQL
