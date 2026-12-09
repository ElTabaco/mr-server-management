-- 0004_roles_reporting: roles, grants, reporting views for Grafana, msm_find_mentions (plan 1.2 "Roles", a6, a7).
--
-- Roles are cluster-wide, so they are created only when missing (a second database in the same cluster, a
-- re-run). They are created LOGIN without a password: no password login is possible until the migrate runner
-- (msm_api.migrate) sets a SCRAM verifier; pg_hba never trusts them. Superuser msm_admin (migrate initContainer,
-- restore runbook) is provisioned by the chart, not here.
--   msm_app      DML on public tables, EXECUTE on the public functions (incl. msm_find_mentions), no CREATE,
--                no TEMP; least privilege (B3:r4): sequences USAGE+SELECT only (no setval), lock_audit SELECT+INSERT
--                (rows of deleted hosts go through msm_force_delete_host, B10-D1), backup_run SELECT only, host_lock
--                SELECT + INSERT(host_id, extra, extra_order) + UPDATE(extra, extra_order) - lock state changes
--                only through msm_lock_change (0002, B3:r3), schema_migrations SELECT only.
--   msm_backup   pg_read_all_data + INSERT on backup_run only.
--   msm_grafana  USAGE on reporting + SELECT on its views only; read-only transactions, 5 s statement timeout.
-- TEMP on this database is revoked from PUBLIC. Role attributes are forced to NOSUPERUSER NOCREATEDB NOCREATEROLE
-- NOREPLICATION NOBYPASSRLS here AND by the migrate runner on every run (B3:r5), which also drops any role
-- membership other than msm_backup -> pg_read_all_data (a role created by hand or by a chart is corrected).

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['msm_app', 'msm_grafana', 'msm_backup'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD NULL', r);
        END IF;
        EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
    END LOOP;
END $$;

ALTER ROLE msm_grafana SET default_transaction_read_only = on;
ALTER ROLE msm_grafana SET statement_timeout = '5s';
-- JIT never pays off on these tiny tables and costs seconds per query on the image's LLVM JIT (T56)
ALTER ROLE msm_app SET jit = off;
ALTER ROLE msm_grafana SET jit = off;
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
    -- B7:a4: true -> false needs the GUC AND a superuser as current_user, i.e. msm_unswitch() (SECURITY DEFINER,
    -- owned by the migration superuser) or the superuser itself; msm_app can set the GUC but is no superuser.
    IF TG_OP = 'UPDATE' AND new_key = 'migration.switched' AND OLD.value = 'true'::jsonb
       AND NEW.value IS DISTINCT FROM 'true'::jsonb
       AND NOT (coalesce(current_setting('msm.allow_unswitch', true), '') = 'on'
                AND coalesce((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false))
    THEN
        RAISE EXCEPTION 'migration.switched true -> false needs the unswitch endpoint'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END $$;

-- ------------------------------------------------------------------------------------------- mentions
-- msm_mention_pattern(term): case-insensitive whole-token regex. Leading boundary: start or a character outside
-- [a-z0-9_-] for a host name - a '.' before it counts (B4B5:r1: sub-labels such as nas.<name>.lan are mentions) -
-- and outside [a-z0-9_.-] for an IPv4 term (a longer dotted number ending in 192.0.2.1 never matches it). Trailing boundary: for a host name, end or a character outside [a-z0-9_-] - so a '.' after the name
-- matches, i.e. FQDN forms <name>.lan, <name>.local, <name>.<any domain> and a sentence-ending '.' (B3:r1); for an
-- IPv4 term a '.' counts only when no letter/digit follows (192.0.2.1 never matches 192.0.2.10); an IPv6 term
-- (contains ':') also treats ':' as part of the token. mr-alpha never matches mr-alpha-server.
CREATE FUNCTION msm_mention_pattern(term text) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE WHEN btrim(term) ~ ':' THEN '(^|[^a-z0-9_.:-])'
                WHEN btrim(term) ~ '^[0-9.]+$' THEN '(^|[^a-z0-9_.-])'
                ELSE '(^|[^a-z0-9_-])' END
        || regexp_replace(btrim(term), '([^a-zA-Z0-9])', '\\\1', 'g')
        || CASE WHEN btrim(term) ~ '^[0-9.]+$' THEN '($|[^a-z0-9_.-]|\.($|[^a-z0-9]))'
                WHEN btrim(term) ~ ':' THEN '($|[^a-z0-9_.:-]|\.($|[^a-z0-9]))'
                ELSE '($|[^a-z0-9_-])' END;

-- B4B5:r1: the DECODED strings of a JSON value - every object key and every string/number leaf at any depth.
-- msm_find_mentions matches on these, never on the serialized form, where a newline or tab before a name is the
-- escape '\n'/'\t' and its letter would glue onto the name.
CREATE FUNCTION msm_json_strings(j jsonb) RETURNS SETOF text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    BEGIN ATOMIC
        SELECT x.v #>> '{}' FROM jsonb_path_query(j, 'strict $.**') AS x(v)
            WHERE jsonb_typeof(x.v) IN ('string', 'number')
        UNION ALL
        SELECT k.key FROM jsonb_path_query(j, 'strict $.**') AS x(v),
            LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(x.v) = 'object' THEN x.v END) AS k(key);
    END;

-- Every column msm_find_mentions scans, derived from information_schema (B3:r1): each text, varchar, text[],
-- json(b), inet/cidr (and inet[]) column of every public base table, so a new column is covered without editing
-- this file. Explicit exclusions (EXCLUDED in tests/test_roles_reporting.py): checksums, natural keys, closed
-- enumerations and the SSH keyword allowlist, none of which can hold a host name. kind: 'structured' (a value that identifies a host),
-- 'history' (event, lock_audit: never rewritten), else 'free_text'.
CREATE FUNCTION msm_mention_columns()
    RETURNS TABLE (tbl text, col text, kind text, val_expr text)
    LANGUAGE sql STABLE SET search_path = public, pg_temp
    BEGIN ATOMIC
        SELECT c.table_name::text, c.column_name::text,
               CASE WHEN c.table_name IN ('event', 'lock_audit') THEN 'history'
                    WHEN (c.table_name || '.' || c.column_name) = ANY (ARRAY[
                        'host.name', 'host.device_hostname', 'host_alias.alias', 'network_interface.ip',
                        'artifact_entry.names', 'ssh_host_option.value', 'service.endpoint_url', 'service.lb_ip',
                        'lock_exception.id', 'lock_exception.fields', 'lock_exception_lane.keys',
                        'llm_server.record_name', 'llm_server.endpoint', 'access_method.credential_ref',
                        'access_method.sudo_secret_ref']) THEN 'structured'
                    ELSE 'free_text' END,
               CASE WHEN c.data_type IN ('inet', 'cidr') THEN format('host(%I)', c.column_name)
                    WHEN c.data_type = 'ARRAY' AND c.udt_name = '_inet'
                        THEN format('(SELECT string_agg(host(x), E''\n'') FROM unnest(%I) AS u(x))', c.column_name)
                    WHEN c.data_type = 'ARRAY' THEN format('array_to_string(%I, E''\n'')', c.column_name)
                    WHEN c.data_type IN ('jsonb', 'json')
                        THEN format('(SELECT string_agg(u.s, E''\n'') FROM public.msm_json_strings(%I::jsonb) AS u(s))',
                                    c.column_name)
                    ELSE format('%I', c.column_name) END
        FROM information_schema.columns c
        JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
        WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
          AND (c.data_type IN ('text', 'character varying', 'jsonb', 'json', 'inet', 'cidr')
               OR (c.data_type = 'ARRAY' AND c.udt_name IN ('_text', '_varchar', '_inet')))
          AND NOT (c.table_name || '.' || c.column_name) = ANY (ARRAY[
              'schema_migrations.version', 'schema_migrations.checksum', 'lock_audit.natural_key',
              'backup_run.sha256', 'backup_run.status', 'access_method.protocol', 'artifact_entry.artifact',
              'artifact_text.artifact', 'artifact_text.slot', 'entity_type.applies_to', 'entity_type.required_facts',
              'host_lock.state', 'lock_audit.source', 'ssh_host_option.keyword'])
        ORDER BY 1, 2;
    END;

-- Every row that names TERM (host name, alias or IP; msm_mention_pattern) in any scanned column.
-- row_ref: the row's id, else seq, else its primary key values joined with ':'. owner_host_id: the host the row
-- belongs to (host.id, else the row's host_id, else NULL) so a caller can drop the host's own rows.
CREATE FUNCTION msm_find_mentions(term text)
    RETURNS TABLE (tbl text, row_ref text, field text, kind text, owner_host_id bigint)
    -- jit off: the per-column queries plan above jit_above_cost on tiny tables; JIT compile then costs seconds
    LANGUAGE plpgsql STABLE SET search_path = public, pg_temp SET jit = off AS $$
DECLARE
    pat text;
    c record;
    ref_expr text;
    owner_expr text;
BEGIN
    IF term IS NULL OR btrim(term) = '' THEN
        RAISE EXCEPTION 'term must not be blank' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    pat := msm_mention_pattern(term);
    FOR c IN SELECT * FROM msm_mention_columns() LOOP
        SELECT CASE
                 WHEN bool_or(a.attname = 'id') THEN 'id::text'
                 WHEN bool_or(a.attname = 'seq') THEN 'seq::text'
                 ELSE (SELECT string_agg(format('%I::text', pa.attname), ' || '':'' || ' ORDER BY k.ord)
                       FROM pg_index i
                       CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
                       JOIN pg_attribute pa ON pa.attrelid = i.indrelid AND pa.attnum = k.attnum
                       WHERE i.indrelid = format('public.%I', c.tbl)::regclass AND i.indisprimary)
               END,
               CASE WHEN c.tbl = 'host' THEN 'id'
                    WHEN bool_or(a.attname = 'host_id') THEN 'host_id'
                    ELSE 'NULL::bigint' END
          INTO ref_expr, owner_expr
          FROM pg_attribute a
          WHERE a.attrelid = format('public.%I', c.tbl)::regclass AND a.attnum > 0 AND NOT a.attisdropped;
        RETURN QUERY EXECUTE format(
            'SELECT %L::text, (%s)::text, %L::text, %L::text, %s FROM public.%I WHERE (%s) ~* $1',
            c.tbl, coalesce(ref_expr, 'NULL'), c.col, c.kind, owner_expr, c.tbl, c.val_expr)
            USING pat;
    END LOOP;
END $$;

-- B8-D1 scrub: every whole-token, case-insensitive occurrence of a host-name TERM (the msm_mention_pattern rule
-- for names, written with look-around so adjacent occurrences are all replaced) becomes '[former-server]'.
CREATE FUNCTION msm_scrub_text(v text, terms text[]) RETURNS text
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
    t text;
BEGIN
    IF v IS NULL THEN
        RETURN NULL;
    END IF;
    FOR t IN SELECT x FROM unnest(terms) AS u(x) ORDER BY length(x) DESC LOOP
        v := regexp_replace(v, '(?<![a-z0-9_-])' || regexp_replace(btrim(t), '([^a-zA-Z0-9])', '\\\1', 'g')
                               || '(?![a-z0-9_-])', '[former-server]', 'gi');
    END LOOP;
    RETURN v;
END $$;

-- The same for every string LEAF of a JSON value (B10:s1: object keys, numbers, booleans and null unchanged).
CREATE FUNCTION msm_scrub_json(j jsonb, terms text[]) RETURNS jsonb
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
    RETURN CASE jsonb_typeof(j)
        WHEN 'string' THEN to_jsonb(msm_scrub_text(j #>> '{}', terms))
        WHEN 'array' THEN coalesce((SELECT jsonb_agg(msm_scrub_json(e, terms) ORDER BY o)
                                    FROM jsonb_array_elements(j) WITH ORDINALITY AS a(e, o)), '[]'::jsonb)
        WHEN 'object' THEN coalesce((SELECT jsonb_object_agg(k, msm_scrub_json(e, terms))
                                     FROM jsonb_each(j) AS o(k, e)), '{}'::jsonb)
        ELSE j END;
END $$;

-- B10-D1 / B12:d2: a word of the CLOSED vocabularies (journal actions, event kinds/actions, sources) is never a
-- host name or alias: refused at create and rename (409 reserved-name) and, for a name that reached the table
-- another way (admin, import), at delete. Values present in the data reserve nothing (B12:d2: an rw client
-- could otherwise make any host undeletable with one event); action and kind are never rewritten anyway.
CREATE FUNCTION msm_reserved_word(w text) RETURNS boolean
    LANGUAGE sql IMMUTABLE SET search_path = public, pg_temp
    RETURN lower(btrim(w)) = ANY (ARRAY[
               'migration', 'unswitch', 'import-reset', 'rename', 'note', 'llm-history', 'llm-authorization',
               'add', 'remove', 'delete', 'unlock', 'relock', 'import', 'lock-sync', 'local', 'api',
               'exception-add', 'exception-update', 'exception-remove', 'locked', 'unlocked']);

-- B10-D1: the names of host P_HOST_ID, DERIVED here and never taken from the caller - its name and aliases
-- ('current') and the former names of its own rename events and its own journal rows' host_text ('former')
-- that no other host holds now. Not name-shaped and all-digit/dot names (IP-like) are left out.
-- B12-D1: SINCE = when the term became a name of this host - the first own rename event that gave it (new name
-- or alias value), else the host's creation; never earlier than the creation. The scrub and the purge touch
-- only rows written at or after SINCE, so a freshly created host cannot redact older records.
CREATE FUNCTION msm_host_terms(p_host_id bigint) RETURNS TABLE (term text, kind text, since timestamptz)
    LANGUAGE sql STABLE SET search_path = public, pg_temp
    BEGIN ATOMIC
        WITH cur AS (
            SELECT h.name AS t FROM host h WHERE h.id = p_host_id
            UNION SELECT a.alias FROM host_alias a WHERE a.host_id = p_host_id
        ), old AS (
            SELECT e.detail ->> 'old' AS t FROM event e
                WHERE e.host_id = p_host_id AND e.kind = 'rename' AND jsonb_typeof(e.detail) = 'object'
            UNION SELECT k.key FROM event e,
                LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(e.detail -> 'aliases') = 'object'
                                               THEN e.detail -> 'aliases' END) AS k(key)
                WHERE e.host_id = p_host_id AND e.kind = 'rename' AND jsonb_typeof(e.detail) = 'object'
            UNION SELECT l.host_text FROM lock_audit l WHERE l.host_id = p_host_id
        ), terms AS (
            SELECT c.t, 'current' AS k FROM cur c WHERE btrim(c.t) !~ '^[0-9.]+$'
            UNION
            SELECT o.t, 'former' FROM old o
                WHERE o.t IS NOT NULL AND public.msm_is_name(o.t) AND o.t !~ '^[0-9.]+$'
                  AND NOT EXISTS (SELECT 1 FROM cur c WHERE lower(c.t) = lower(o.t))
                  AND NOT EXISTS (SELECT 1 FROM host h WHERE h.id <> p_host_id AND lower(h.name) = lower(o.t))
                  AND NOT EXISTS (SELECT 1 FROM host_alias a WHERE a.host_id <> p_host_id
                                                               AND lower(a.alias) = lower(o.t))
        )
        SELECT x.t, x.k, greatest(h.created_at, coalesce((
                   SELECT min(e.created_at) FROM event e
                   WHERE e.host_id = p_host_id AND e.kind = 'rename' AND jsonb_typeof(e.detail) = 'object'
                     AND (lower(e.detail ->> 'new') = lower(x.t)
                          OR EXISTS (SELECT 1 FROM jsonb_each_text(
                                         CASE WHEN jsonb_typeof(e.detail -> 'aliases') = 'object'
                                              THEN e.detail -> 'aliases' END) AS a(k, v)
                                     WHERE lower(a.v) = lower(x.t)))), h.created_at))
        FROM terms x, host h WHERE h.id = p_host_id
        ORDER BY 2, 1;
    END;

-- B10-D1 (replaces the word-based msm_scrub_mentions / msm_purge_audit_rows / msm_purge_audit_mentions of B8):
-- the privileged part of DELETE /v1/hosts/{name}?force=true for ONE host, in the caller's transaction.
-- P_HOST_ID must name an existing host (P0002) that is LOCKED (55000) and none of whose derived names
-- (msm_host_terms) is a reserved word (22023 reserved-name). The function itself
--   1. deletes the host's own journal rows (host_id = the host) and host-less rows whose host_text names one of
--      its terms (pushed lines of that host) - never another row (B10:s2);
--   2. deletes the host row (cascades);
--   3. replaces the terms by '[former-server]' in a FIXED allow-list of free-text columns only (B10:s1):
--      lock_audit task, authorization_text, previous_task, string leaves of details; host_lock unlocked_for,
--      unlocked_by_text, string leaves of extra; backup_run file_name, message; event task, string leaves of
--      detail. Never action, kind, source, by_user, host_text, timestamps, seq, keys or JSON object keys: a
--      mention left there makes the route's postcondition answer 409 (fail closed).
--   Each changed cell is written in its own subtransaction; a CHECK that refuses the scrubbed value (length)
--   gives outcome 'refused' instead of an error. Returns (tbl, row_ref, field, outcome purged|scrubbed|refused).
-- The only words it can redact are names of a host the caller deletes in the same call.
CREATE FUNCTION msm_force_delete_host(p_host_id bigint)
    RETURNS TABLE (tbl text, row_ref text, field text, outcome text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp SET jit = off AS $$
DECLARE
    terms text[];
    sinces timestamptz[];
    seqs bigint[];
    c record;
    r record;
    ok boolean;
BEGIN
    IF p_host_id IS NULL THEN
        RAISE EXCEPTION 'host id must not be null' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM 1 FROM host WHERE id = p_host_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'host-not-found' USING ERRCODE = 'no_data_found';
    END IF;
    IF coalesce((SELECT l.state FROM host_lock l WHERE l.host_id = p_host_id), 'LOCKED') <> 'LOCKED' THEN
        RAISE EXCEPTION 'relock-first' USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    SELECT coalesce(array_agg(t.term ORDER BY t.term), '{}'), coalesce(array_agg(t.since ORDER BY t.term), '{}')
        INTO terms, sinces FROM msm_host_terms(p_host_id) AS t;
    IF EXISTS (SELECT 1 FROM unnest(terms) AS u(x) WHERE msm_reserved_word(x)) THEN
        RAISE EXCEPTION 'reserved-name' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- 1. + 2. the host's journal rows, then the host
    SELECT coalesce(array_agg(a.seq), '{}') INTO seqs FROM lock_audit a
        WHERE a.host_id = p_host_id
           OR (a.host_id IS NULL AND a.host_text IS NOT NULL AND cardinality(terms) > 0
               AND EXISTS (SELECT 1 FROM unnest(terms, sinces) AS u(x, s)  -- B12:p1 + B12-D1
                           WHERE a.created_at >= u.s
                             AND (lower(a.host_text) = lower(u.x)
                                  OR left(lower(a.host_text), length(u.x) + 1) = lower(u.x) || '.')));
    DELETE FROM host WHERE id = p_host_id;
    RETURN QUERY DELETE FROM lock_audit a WHERE a.seq = ANY (seqs) AND a.host_id IS NULL
        RETURNING 'lock_audit'::text, a.seq::text, '*'::text, 'purged'::text;
    IF cardinality(terms) = 0 THEN
        RETURN;
    END IF;
    -- 3. allow-listed free text
    PERFORM set_config('msm.scrub', 'on', true);
    -- B12-D1: per row only the terms whose SINCE is not after the row's write time; B12:b1: backup_run.file_name
    -- identifies a file and is never rewritten (a mention there makes the route answer 409).
    FOR c IN SELECT * FROM (VALUES
                 ('lock_audit', 'seq', 'task', 'text', 'created_at'),
                 ('lock_audit', 'seq', 'authorization_text', 'text', 'created_at'),
                 ('lock_audit', 'seq', 'previous_task', 'text', 'created_at'),
                 ('lock_audit', 'seq', 'details', 'jsonb', 'created_at'),
                 ('host_lock', 'host_id', 'unlocked_for', 'text', 'updated_at'),
                 ('host_lock', 'host_id', 'unlocked_by_text', 'text', 'updated_at'),
                 ('host_lock', 'host_id', 'extra', 'jsonb', 'updated_at'),
                 ('backup_run', 'id', 'message', 'text', 'started_at'),
                 ('event', 'id', 'task', 'text', 'created_at'),
                 ('event', 'id', 'detail', 'jsonb', 'created_at')) AS v(t, ref, col, typ, wt)
    LOOP
        FOR r IN EXECUTE format(
            'SELECT x.ref, x.v FROM (SELECT %I::text AS ref, %I AS old, %s AS v FROM public.%I'
            ' CROSS JOIN LATERAL (SELECT ARRAY(SELECT u.x FROM unnest($1::text[], $2::timestamptz[]) AS u(x, s)'
            ' WHERE u.s <= %I) AS ts) w) x WHERE x.v IS DISTINCT FROM x.old::text',
            c.ref, c.col, CASE c.typ WHEN 'jsonb' THEN format('msm_scrub_json(%I, w.ts)::text', c.col)
                                     ELSE format('msm_scrub_text(%I, w.ts)', c.col) END,
            c.t, c.wt) USING terms, sinces
        LOOP
            BEGIN
                EXECUTE format('UPDATE public.%I SET %I = $1::%s WHERE %I::text = $2', c.t, c.col, c.typ, c.ref)
                    USING r.v, r.ref;
                ok := true;
            EXCEPTION WHEN check_violation OR string_data_right_truncation THEN
                ok := false;
            END;
            tbl := c.t; row_ref := r.ref; field := c.col;
            outcome := CASE WHEN ok THEN 'scrubbed' ELSE 'refused' END;
            RETURN NEXT;
        END LOOP;
    END LOOP;
    PERFORM set_config('msm.scrub', '', true);
END $$;

-- host_lock guard (0002) + the scrub path: an unlocked_* TEXT change without a new lock_seq is accepted only
-- when the state stays, msm.scrub is on AND current_user is a superuser (msm_force_delete_host); msm_app has no
-- UPDATE on those columns anyway.
CREATE OR REPLACE FUNCTION msm_host_lock_guard() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.host_id IS DISTINCT FROM OLD.host_id THEN
            RAISE EXCEPTION 'host_lock.host_id cannot change' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.lock_seq < OLD.lock_seq THEN
            RAISE EXCEPTION 'lock_seq must not decrease' USING ERRCODE = 'check_violation';
        END IF;
        IF (NEW.state, NEW.unlocked_for, NEW.unlocked_by_text, NEW.unlocked_at_text)
               IS DISTINCT FROM (OLD.state, OLD.unlocked_for, OLD.unlocked_by_text, OLD.unlocked_at_text)
           AND NEW.lock_seq = OLD.lock_seq
           AND NOT (NEW.state = OLD.state
                    AND coalesce(current_setting('msm.scrub', true), '') = 'on'
                    AND coalesce((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user),
                                 false)) THEN
            RAISE EXCEPTION 'a lock state change needs a new lock_seq (audit row)' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.lock_seq = OLD.lock_seq THEN
            RETURN NEW;
        END IF;
    ELSIF NEW.state = 'LOCKED' AND NEW.lock_seq = 0 THEN
        RETURN NEW;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM lock_audit a WHERE a.seq = NEW.lock_seq AND a.host_id = NEW.host_id) THEN
        RAISE EXCEPTION 'lock state change without a lock_audit row of this host at lock_seq'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

-- B8:u1: migration records (unswitch, import-reset) are written, changed and deleted only by a superuser
-- current_user, i.e. msm_unswitch / msm_import_reset / msm_force_delete_host (SECURITY DEFINER) or the admin.
CREATE FUNCTION msm_event_guard() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF ((TG_OP IN ('UPDATE', 'DELETE') AND OLD.kind = 'migration')
        OR (TG_OP IN ('INSERT', 'UPDATE') AND NEW.kind = 'migration'))
       AND NOT coalesce((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false) THEN
        RAISE EXCEPTION 'migration events are written by the database functions only'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END $$;

CREATE TRIGGER msm_event_guard BEFORE INSERT OR UPDATE OR DELETE ON event
    FOR EACH ROW EXECUTE FUNCTION msm_event_guard();

-- c3-a1, B7:a4: the ONLY path from migration.switched = true back to false for msm_app (POST
-- /v1/migration/unswitch). Runs as the owner (the migration superuser), so msm_setting_guard accepts the
-- transition; writes the authorization verbatim as an event row (kind migration, action unswitch, host_id
-- NULL) that msm_import_reset keeps. Blank authorization -> 22023. Returns false (no-op) when already false.
CREATE FUNCTION msm_unswitch(p_authorization text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    cur jsonb;
BEGIN
    IF p_authorization IS NULL OR btrim(p_authorization) = '' THEN
        RAISE EXCEPTION 'authorization must not be blank' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT value INTO cur FROM setting WHERE key = 'migration.switched' FOR UPDATE;
    IF cur IS DISTINCT FROM 'true'::jsonb THEN
        RETURN false;
    END IF;
    PERFORM set_config('msm.allow_unswitch', 'on', true);
    UPDATE setting SET value = 'false'::jsonb WHERE key = 'migration.switched';
    PERFORM set_config('msm.allow_unswitch', '', true);
    INSERT INTO event (host_id, kind, action, detail)
        VALUES (NULL, 'migration', 'unswitch', jsonb_build_object('authorization', p_authorization));
    RETURN true;
END $$;

-- T12: the one-time initial import (plan 1.6 Import, A1, c2-e4), usable by msm_app ONLY while
-- migration.switched = false (SQLSTATE 55000 'migration-switched' afterwards).
-- msm_import_reset(): `?replace=true` - delete every inventory row (lock journal included) in the caller's
-- transaction; the entity_type catalogue, settings, schema_migrations and backup_run stay (T24B-FFIX-1).
-- B7:g1/a11: host-less events (the unswitch record among them) are kept, and the reset itself is recorded as
-- an event (kind migration, action import-reset, host_id NULL). Doc links of groups are deleted with their
-- group (the snapshot carries host links only; docs/runbook: re-add group links after a replace).
CREATE FUNCTION msm_import_reset() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF coalesce((SELECT value FROM setting WHERE key = 'migration.switched' FOR UPDATE), 'true'::jsonb)
       <> 'false'::jsonb THEN
        RAISE EXCEPTION 'migration-switched' USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    DELETE FROM lock_audit;
    DELETE FROM lock_exception;
    DELETE FROM service;
    DELETE FROM event WHERE host_id IS NOT NULL;
    DELETE FROM doc_link;
    DELETE FROM host;
    DELETE FROM host_group;
    DELETE FROM artifact_text;
    INSERT INTO event (host_id, kind, action, detail)
        VALUES (NULL, 'migration', 'import-reset', '{}'::jsonb);
END $$;

-- msm_import_lock(): the INITIAL lock state of a host, verbatim from the registry: LOCKED with p_seq 0, or any
-- state linked to an `import` journal row of this host that is the host's LAST journal row and records an
-- `unlock` or `import` action (B7:a5; the host_lock guard trigger still applies).
-- Only for a host without a host_lock row. msm_lock_change stays the only path after the import.
CREATE FUNCTION msm_import_lock(p_host_id bigint, p_state text, p_unlocked_for text, p_unlocked_by_text text,
                                p_unlocked_at_text text, p_extra jsonb, p_extra_order text[], p_seq bigint)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF coalesce((SELECT value FROM setting WHERE key = 'migration.switched' FOR SHARE), 'true'::jsonb)
       <> 'false'::jsonb THEN
        RAISE EXCEPTION 'migration-switched' USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    IF EXISTS (SELECT 1 FROM host_lock WHERE host_id = p_host_id) THEN
        RAISE EXCEPTION 'host already has a lock state' USING ERRCODE = 'unique_violation';
    END IF;
    IF p_seq <> 0 AND NOT EXISTS (SELECT 1 FROM lock_audit a
                                  WHERE a.seq = p_seq AND a.host_id = p_host_id AND a.source = 'import'
                                    AND a.action IN ('unlock', 'import')
                                    AND a.seq = (SELECT max(b.seq) FROM lock_audit b WHERE b.host_id = p_host_id))
    THEN
        RAISE EXCEPTION 'initial lock state needs an import journal row of this host'
            USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO host_lock (host_id, state, unlocked_for, unlocked_by_text, unlocked_at_text, extra, extra_order,
                           lock_seq)
        VALUES (p_host_id, p_state, p_unlocked_for, p_unlocked_by_text, p_unlocked_at_text,
                coalesce(p_extra, '{}'), coalesce(p_extra_order, '{}'), p_seq);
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
REVOKE UPDATE, DELETE, TRUNCATE ON lock_audit FROM msm_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON backup_run FROM msm_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON host_lock FROM msm_app;
GRANT INSERT (host_id, extra, extra_order), UPDATE (extra, extra_order) ON host_lock TO msm_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO msm_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO msm_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO msm_app;

DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

GRANT INSERT ON backup_run TO msm_backup;
GRANT EXECUTE ON FUNCTION msm_single_line(text) TO msm_backup;  -- backup_run CHECKs

GRANT USAGE ON SCHEMA reporting TO msm_grafana, msm_app;
GRANT SELECT ON reporting.gaps TO msm_app;  -- B7:m1: msm_gaps_total on /metrics
GRANT SELECT ON ALL TABLES IN SCHEMA reporting TO msm_grafana;
ALTER DEFAULT PRIVILEGES IN SCHEMA reporting GRANT SELECT ON TABLES TO msm_grafana;
