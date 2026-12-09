-- Least-privilege PostgreSQL roles per SRS Section 18.2 & SEC-019
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'antiq_api') THEN
        CREATE ROLE antiq_api LOGIN PASSWORD 'CHANGE_ME_API';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'antiq_worker') THEN
        CREATE ROLE antiq_worker LOGIN PASSWORD 'CHANGE_ME_WORKER';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'antiq_audit') THEN
        CREATE ROLE antiq_audit LOGIN PASSWORD 'CHANGE_ME_AUDIT';
    END IF;
END
$$;

-- Note: After schema migration, grant SELECT/INSERT ONLY (no UPDATE/DELETE) on audit_logs to antiq_audit.
