-- 0003_guards: the DB layer of the secret guard (plan 1.2 "Secret guard", D7, e13). Same rules as
-- src/msm_inventory/secret_guard.py (one corpus, tests/data/secret_corpus.json, is tested against both):
--   keys (case-insensitive): ^(password|passwd|secret|private_key|token|apikey|api_key)$
--                            or ending in _(password|passwd|secret|token|apikey|api_key)
--   string values: contain 'BEGIN [A-Z ]*PRIVATE KEY', or fully match ^[A-Za-z0-9+/]{40,}={0,2}$ EXCEPT pure
--                  lowercase hex of length 40 or 64 (git SHA-1, sha256) and absolute paths (^/).
-- The trigger walks to_jsonb(NEW) (columns AND nested JSON) on every table except backup_run (sha256 digests
-- of dumps) and schema_migrations. SQLSTATE 23514 'secret-shaped value refused at <path>'; never the value.
-- This migration adds NO constraint that earlier tests could violate (c2-a5).

CREATE FUNCTION msm_is_secret_key(k text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN k ~* '^(password|passwd|secret|private_key|token|apikey|api_key)$'
        OR k ~* '_(password|passwd|secret|token|apikey|api_key)$';

CREATE FUNCTION msm_is_secret_value(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v ~ 'BEGIN [A-Z ]*PRIVATE KEY'
        OR (v ~ '^[A-Za-z0-9+/]{40,}={0,2}$' AND NOT (v ~ '^([0-9a-f]{40}|[0-9a-f]{64})$' OR v LIKE '/%'));

-- First offending JSON path below PATH, or NULL.
CREATE FUNCTION msm_secret_path(j jsonb, path text) RETURNS text
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
    k text;
    v jsonb;
    i integer;
    found text;
BEGIN
    CASE jsonb_typeof(j)
        WHEN 'object' THEN
            FOR k, v IN SELECT e.key, e.value FROM jsonb_each(j) AS e LOOP
                IF msm_is_secret_key(k) THEN
                    RETURN path || '.' || k;
                END IF;
                found := msm_secret_path(v, path || '.' || k);
                IF found IS NOT NULL THEN
                    RETURN found;
                END IF;
            END LOOP;
        WHEN 'array' THEN
            FOR i IN 0 .. jsonb_array_length(j) - 1 LOOP
                found := msm_secret_path(j -> i, path || '[' || i || ']');
                IF found IS NOT NULL THEN
                    RETURN found;
                END IF;
            END LOOP;
        WHEN 'string' THEN
            IF msm_is_secret_value(j #>> '{}') THEN
                RETURN path;
            END IF;
        ELSE
            NULL;
    END CASE;
    RETURN NULL;
END $$;

CREATE FUNCTION msm_reject_secrets() RETURNS trigger
    LANGUAGE plpgsql AS $$
DECLARE
    p text := msm_secret_path(to_jsonb(NEW), '$');
BEGIN
    IF p IS NOT NULL THEN
        RAISE EXCEPTION 'secret-shaped value refused at %', p USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

DO $$
DECLARE
    t text;
BEGIN
    FOR t IN SELECT tablename FROM pg_tables
             WHERE schemaname = 'public' AND tablename NOT IN ('backup_run', 'schema_migrations')
             ORDER BY tablename LOOP
        EXECUTE format(
            'CREATE TRIGGER msm_reject_secrets BEFORE INSERT OR UPDATE ON %I '
            'FOR EACH ROW EXECUTE FUNCTION msm_reject_secrets()', t);
    END LOOP;
END $$;
