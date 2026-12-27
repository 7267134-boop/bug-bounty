-- ============================================================================
-- Migration 006: Least-privilege PostgreSQL role for restricted worker nodes
--                + Pillar B database-level anti-tampering trigger on findings
-- ============================================================================
-- Workers MUST NOT own schema DDL, mutate programs/scope/audit history, OR
-- alter finding triage fields (validation_state / validated_by / validated_at).
--
-- Role creation & LOGIN password are provisioned at container bootstrap by
-- scripts/init_worker_role.sh (/docker-entrypoint-initdb.d/10-init-worker-role.sh).
-- This migration is idempotent and safe under both superuser and bb_app owners.
-- ============================================================================

DO $role_guard$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bb_worker') THEN
        BEGIN
            CREATE ROLE bb_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'bb_worker role missing and current_user lacks CREATEROLE; provision via scripts/init_worker_role.sh';
        END;
    END IF;
END $role_guard$;

-- Pillar B enforcement at the DB layer: even if a worker is compromised,
-- it can NEVER insert pre-validated findings or mutate validation_state/validated_by/validated_at.
CREATE OR REPLACE FUNCTION fn_block_worker_triage()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $triage_guard$
BEGIN
    IF current_user = 'bb_worker' THEN
        IF TG_OP = 'INSERT' THEN
            IF NEW.validation_state IS DISTINCT FROM 'unvalidated'
               OR NEW.validated_by IS NOT NULL
               OR NEW.validated_at IS NOT NULL THEN
                RAISE EXCEPTION 'Pillar B violation: bb_worker cannot set triage fields on INSERT';
            END IF;
        ELSIF TG_OP = 'UPDATE' THEN
            IF NEW.validation_state IS DISTINCT FROM OLD.validation_state
               OR NEW.validated_by IS DISTINCT FROM OLD.validated_by
               OR NEW.validated_at IS DISTINCT FROM OLD.validated_at THEN
                RAISE EXCEPTION 'Pillar B violation: bb_worker cannot modify triage fields on UPDATE';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$triage_guard$;

DROP TRIGGER IF EXISTS trg_findings_block_worker_triage ON findings;
CREATE TRIGGER trg_findings_block_worker_triage
    BEFORE INSERT OR UPDATE ON findings
    FOR EACH ROW
    EXECUTE FUNCTION fn_block_worker_triage();

DO $grant_guard$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bb_worker') THEN
        BEGIN
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            REVOKE CREATE ON SCHEMA public FROM bb_worker;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'Skipping REVOKE CREATE ON SCHEMA public (run scripts/init_worker_role.sh as superuser)';
        END;

        GRANT USAGE ON SCHEMA public TO bb_worker;

        -- Read-only access to authorization policy & scan metadata
        REVOKE ALL ON programs, scope_entries, scans, scan_targets FROM bb_worker;
        GRANT SELECT ON programs, scope_entries, scans TO bb_worker;

        -- Task execution state updates (no INSERT/DELETE)
        REVOKE ALL ON tasks FROM bb_worker;
        GRANT SELECT, UPDATE ON tasks TO bb_worker;

        -- Findings persistence: column-restricted INSERT/UPDATE excluding triage fields (Pillar B)
        REVOKE ALL ON findings FROM bb_worker;
        GRANT SELECT ON findings TO bb_worker;
        GRANT INSERT (program_id, scan_id, task_id, target, type, value, severity, fingerprint, is_new, confidence, metadata, first_seen, last_seen)
            ON findings TO bb_worker;
        GRANT UPDATE (last_seen, metadata, confidence, severity, task_id)
            ON findings TO bb_worker;
        GRANT USAGE, SELECT ON SEQUENCE findings_id_seq TO bb_worker;

        -- Append-only audit trail (INSERT only; no UPDATE/DELETE)
        REVOKE ALL ON audit_log FROM bb_worker;
        GRANT INSERT ON audit_log TO bb_worker;
        GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO bb_worker;

        -- Own heartbeat upsert only (Master owns DELETE / GC)
        REVOKE ALL ON worker_heartbeats FROM bb_worker;
        GRANT SELECT, INSERT, UPDATE ON worker_heartbeats TO bb_worker;
    END IF;
END $grant_guard$;
