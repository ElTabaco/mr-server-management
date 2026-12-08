-- 0004_roles_reporting: roles, grants, reporting views for Grafana, msm_find_mentions (plan 1.2 "Roles", a6, a7).
--
-- Roles are cluster-wide, so they are created only when missing (a second database in the same cluster, a
-- re-run). They are created LOGIN without a password: no password login is possible until the migrate runner
-- (msm_api.migrate) sets a SCRAM verifier; pg_hba never trusts them. Superuser msm_admin (migrate initContainer,
-- restore runbook) is provisioned by the chart, not here.
--   msm_app      DML on public tables + sequences (not schema_migrations), EXECUTE on the public functions
--                (incl. msm_find_mentions), no CREATE.
--   msm_backup   pg_read_all_data + INSERT on backup_run only.
--   msm_grafana  USAGE on reporting + SELECT on its views only; read-only transactions, 5 s statement timeout.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['msm_app', 'msm_grafana', 'msm_backup'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD NULL', r);
        END IF;
    END LOOP;
END $$;

ALTER ROLE msm_grafana SET default_transaction_read_only = on;
ALTER ROLE msm_grafana SET statement_timeout = '5s';
GRANT pg_read_all_data TO msm_backup;

-- lock.* settings: the migration GUC alone is not enough, the writer must also be a superuser (the migrate
-- runner); msm_app can set any custom GUC itself (strengthens 0002, c2-a5: earlier tests run as superuser).
CREATE OR REPLACE FUNCTION msm_setting_guard() RETURNS trigger
    LANGUAGE plpgsql AS $$
DECLARE
    old_key text := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN OLD.key END;
    new_key text := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN NEW.key END;
BEGIN
    IF (old_key LIKE 'lock.%' OR new_key LIKE 'lock.%')
       AND NOT (coalesce(current_setting('msm.migrating', true), '') = 'on'
                AND current_setting('is_superuser') = 'on') THEN
        RAISE EXCEPTION 'lock settings are written by migrations only' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'DELETE' AND old_key = 'migration.switched' THEN
        RAISE EXCEPTION 'migration.switched cannot be deleted' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'UPDATE' AND old_key IS DISTINCT FROM new_key
       AND (old_key = 'migration.switched' OR new_key = 'migration.switched') THEN
        RAISE EXCEPTION 'migration.switched cannot be renamed' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'UPDATE' AND new_key = 'migration.switched' AND OLD.value = 'true'::jsonb
       AND NEW.value IS DISTINCT FROM 'true'::jsonb
       AND coalesce(current_setting('msm.allow_unswitch', true), '') <> 'on' THEN
        RAISE EXCEPTION 'migration.switched true -> false needs the unswitch endpoint'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END $$;

-- ------------------------------------------------------------------------------------------- mentions
-- Every row that names TERM (host name, alias or IP), case-insensitive, as a whole token: the characters
-- around it are not [a-z0-9_-] (a '.' counts as a boundary only when no letter/digit follows, so 192.0.2.1
-- does not match 192.0.2.10 and mr-alpha does not match mr-alpha-server).
-- kind: structured (a value that identifies a host), free_text (prose), history (audit/events, never rewritten).
CREATE FUNCTION msm_find_mentions(term text)
    RETURNS TABLE (tbl text, row_ref text, field text, kind text)
    LANGUAGE plpgsql STABLE AS $$
DECLARE
    pat text;
BEGIN
    IF term IS NULL OR btrim(term) = '' THEN
        RAISE EXCEPTION 'term must not be blank' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    pat := '(^|[^a-z0-9_.-])' || regexp_replace(btrim(term), '([^a-zA-Z0-9])', '\\\1', 'g')
        || '($|[^a-z0-9_.-]|\.($|[^a-z0-9]))';
    RETURN QUERY
    WITH cand (tbl, row_ref, field, kind, val) AS (
        SELECT 'host', id::text, 'name', 'structured', name FROM host
        UNION ALL SELECT 'host', id::text, 'device_hostname', 'structured', device_hostname FROM host
        UNION ALL SELECT 'host', id::text, 'role', 'free_text', role FROM host
        UNION ALL SELECT 'host', id::text, 'purpose_restriction', 'free_text', purpose_restriction FROM host
        UNION ALL SELECT 'host', id::text, 'status', 'free_text', status FROM host
        UNION ALL SELECT 'host', id::text, 'notes_link', 'free_text', notes_link FROM host
        UNION ALL SELECT 'host', id::text, 'attributes', 'free_text', attributes::text FROM host
        UNION ALL SELECT 'host_alias', id::text, 'alias', 'structured', alias FROM host_alias
        UNION ALL SELECT 'network_interface', id::text, 'ip', 'structured', host(ip) FROM network_interface
        UNION ALL SELECT 'artifact_entry', artifact || ':' || host_id, 'names', 'structured',
            array_to_string(names, ' ') FROM artifact_entry
        UNION ALL SELECT 'artifact_entry', artifact || ':' || host_id, 'comment_before', 'free_text',
            array_to_string(comment_before, E'\n') FROM artifact_entry
        UNION ALL SELECT 'artifact_text', artifact || '.' || slot, 'body', 'free_text',
            array_to_string(body, E'\n') FROM artifact_text
        UNION ALL SELECT 'ssh_host_option', id::text, 'value', 'structured', value FROM ssh_host_option
        UNION ALL SELECT 'host_group', id::text, 'description', 'free_text', description FROM host_group
        UNION ALL SELECT 'host_group', id::text, 'usage_rule', 'free_text', usage_rule FROM host_group
        UNION ALL SELECT 'host_group', id::text, 'hard_restriction', 'free_text', hard_restriction FROM host_group
        UNION ALL SELECT 'host_group', id::text, 'vault_heading', 'free_text', vault_heading FROM host_group
        UNION ALL SELECT 'host_group', id::text, 'ssh_comment', 'free_text',
            array_to_string(ssh_comment, E'\n') FROM host_group
        UNION ALL SELECT 'host_group', id::text, 'vault_intro', 'free_text',
            array_to_string(vault_intro, E'\n') FROM host_group
        UNION ALL SELECT 'vault_row', host_id::text, 'cells', 'free_text', cells::text FROM vault_row
        UNION ALL SELECT 'doc_link', id::text, 'target', 'free_text', target FROM doc_link
        UNION ALL SELECT 'doc_link', id::text, 'title', 'free_text', title FROM doc_link
        UNION ALL SELECT 'storage_volume', id::text, 'export_rule', 'free_text', export_rule FROM storage_volume
        UNION ALL SELECT 'storage_volume', id::text, 'purpose', 'free_text', purpose FROM storage_volume
        UNION ALL SELECT 'service', id::text, 'endpoint_url', 'structured', endpoint_url FROM service
        UNION ALL SELECT 'service', id::text, 'lb_ip', 'structured', host(lb_ip) FROM service
        UNION ALL SELECT 'service', id::text, 'attributes', 'free_text', attributes::text FROM service
        UNION ALL SELECT 'host_lock', host_id::text, 'unlocked_for', 'free_text', unlocked_for FROM host_lock
        UNION ALL SELECT 'host_lock', host_id::text, 'unlocked_by_text', 'free_text', unlocked_by_text FROM host_lock
        UNION ALL SELECT 'host_lock', host_id::text, 'extra', 'free_text', extra::text FROM host_lock
        UNION ALL SELECT 'lock_exception', id, 'fields', 'structured', fields::text FROM lock_exception
        UNION ALL SELECT 'llm_server', host_id::text, 'record_name', 'structured', record_name FROM llm_server
        UNION ALL SELECT 'llm_server', host_id::text, 'endpoint', 'structured', endpoint FROM llm_server
        UNION ALL SELECT 'llm_server', host_id::text, 'layout', 'free_text', layout::text FROM llm_server
        UNION ALL SELECT 'llm_server', host_id::text, 'attributes', 'free_text', attributes::text FROM llm_server
        UNION ALL SELECT 'event', id::text, 'detail', 'history', detail::text FROM event
        UNION ALL SELECT 'lock_audit', seq::text, 'host_text', 'history', host_text FROM lock_audit
        UNION ALL SELECT 'lock_audit', seq::text, 'task', 'history', task FROM lock_audit
        UNION ALL SELECT 'lock_audit', seq::text, 'authorization_text', 'history', authorization_text FROM lock_audit
        UNION ALL SELECT 'lock_audit', seq::text, 'details', 'history', details::text FROM lock_audit
    )
    SELECT c.tbl, c.row_ref, c.field, c.kind FROM cand AS c
    WHERE c.val IS NOT NULL AND c.val ~* pat
    ORDER BY c.tbl, c.row_ref, c.field;
END $$;

-- ------------------------------------------------------------------------------------------- reporting
-- Views use built-in functions only (a view's caller needs EXECUTE on every function it calls).

CREATE SCHEMA reporting;

CREATE VIEW reporting.hosts AS
SELECT h.name, g.name AS group_name, h.entity_type, h.role, h.status, h.purpose_restriction,
       h.is_container_host, host(pi.ip) AS primary_ip,
       (SELECT array_agg(a.alias ORDER BY a.ord, a.alias) FROM host_alias a WHERE a.host_id = h.id) AS aliases,
       coalesce(l.state, 'LOCKED') AS lock_state, h.updated_at
FROM host h
JOIN host_group g ON g.id = h.group_id
LEFT JOIN network_interface pi ON pi.host_id = h.id AND pi.is_primary
LEFT JOIN host_lock l ON l.host_id = h.id;

CREATE VIEW reporting.groups AS
SELECT g.name, g.description, g.usage_rule, g.hard_restriction, g.sort_order,
       (SELECT count(*) FROM host h WHERE h.group_id = g.id) AS host_count
FROM host_group g;

CREATE VIEW reporting.lock_state AS
SELECT h.name AS host, coalesce(l.state, 'LOCKED') AS state, l.unlocked_for, l.unlocked_at_text, l.lock_seq,
       l.updated_at
FROM host h LEFT JOIN host_lock l ON l.host_id = h.id;

CREATE VIEW reporting.lock_audit_recent AS
SELECT a.seq, a.ts_text, a.action, a.host_text, a.by_user, a.task, a.previous_state, a.exception_id, a.source
FROM lock_audit a
ORDER BY a.seq DESC
LIMIT 500;

CREATE VIEW reporting.services AS
SELECT s.name, s.kind, h.name AS host, s.namespace, s.argo_app, s.endpoint_url, host(s.lb_ip) AS lb_ip, s.port,
       s.protocol, s.status
FROM service s LEFT JOIN host h ON h.id = s.host_id;

CREATE VIEW reporting.events_recent AS
SELECT e.id, h.name AS host, e.at, e.at_text, e.kind, e.action, e.task, e.source
FROM event e LEFT JOIN host h ON h.id = e.host_id
ORDER BY e.id DESC
LIMIT 500;

CREATE VIEW reporting.llm_servers AS
SELECT h.name AS host, l.record_name, l.model, l.quantization, l.backend, l.context_length, l.endpoint, l.state,
       l.llm_active, l.workload_lock, l.revision
FROM llm_server l JOIN host h ON h.id = l.host_id;

CREATE VIEW reporting.exceptions AS
SELECT x.id, x.fields ->> 'purpose' AS purpose, x.sort_order,
       (SELECT array_agg(DISTINCT h.name ORDER BY h.name)
        FROM lock_exception_lane ln JOIN host h ON h.id = ln.host_id WHERE ln.exception_id = x.id) AS hosts
FROM lock_exception x;

CREATE VIEW reporting.backup_runs AS
SELECT b.id, b.started_at, b.finished_at, b.file_name, b.size_bytes, b.status, b.message
FROM backup_run b;

-- Missing entity_type.required_facts per host (plan 1.9). Unsourced values cannot exist in the fact tables
-- (msm_require_sources); open conflicts are reported by the API (T15A).
CREATE VIEW reporting.gaps AS
SELECT h.name AS host, h.entity_type, 'missing'::text AS gap, rf.fact
FROM host h
JOIN entity_type et ON et.name = h.entity_type
CROSS JOIN LATERAL unnest(et.required_facts) AS rf(fact)
LEFT JOIN hardware hw ON hw.host_id = h.id
LEFT JOIN os_info os ON os.host_id = h.id
WHERE CASE
    WHEN rf.fact LIKE 'hardware.%' THEN coalesce(
        nullif(to_jsonb(hw) -> substr(rf.fact, 10), 'null'::jsonb), hw.attributes -> substr(rf.fact, 10)) IS NULL
    WHEN rf.fact LIKE 'os.%' THEN coalesce(
        nullif(to_jsonb(os) -> substr(rf.fact, 4), 'null'::jsonb), os.attributes -> substr(rf.fact, 4)) IS NULL
    WHEN rf.fact LIKE 'interface.%' THEN NOT EXISTS (
        SELECT 1 FROM network_interface ni WHERE ni.host_id = h.id
          AND coalesce(nullif(to_jsonb(ni) -> substr(rf.fact, 11), 'null'::jsonb),
                       ni.attributes -> substr(rf.fact, 11)) IS NOT NULL)
    WHEN rf.fact LIKE 'storage>=%' THEN
        (SELECT count(*) FROM storage_volume sv WHERE sv.host_id = h.id) < substr(rf.fact, 10)::integer
    ELSE false
END;

-- ------------------------------------------------------------------------------------------- grants (a7)

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA reporting FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO msm_app, msm_backup;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO msm_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations FROM msm_app;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO msm_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO msm_app;

GRANT INSERT ON backup_run TO msm_backup;
GRANT EXECUTE ON FUNCTION msm_single_line(text) TO msm_backup;  -- backup_run CHECKs

GRANT USAGE ON SCHEMA reporting TO msm_grafana;
GRANT SELECT ON ALL TABLES IN SCHEMA reporting TO msm_grafana;
ALTER DEFAULT PRIVILEGES IN SCHEMA reporting GRANT SELECT ON TABLES TO msm_grafana;
