-- 0002_lock_llm: lock state, standing exceptions + lanes, lock audit, LLM server records, backup runs and
-- settings (plan 1.2; a2, e9, e6, c2-a1, c2-e4, c3-a1). Every constraint on these tables lives here (c2-a5).

-- ------------------------------------------------------------------------------------------- settings

CREATE TABLE setting (
    key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
    value jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT setting_default_state_locked CHECK (key <> 'lock.default_state' OR value = '"LOCKED"'::jsonb),
    CONSTRAINT setting_switched_boolean CHECK (key <> 'migration.switched' OR jsonb_typeof(value) = 'boolean')
);

INSERT INTO setting (key, value) VALUES
    ('lock.version', '1'),
    ('lock.default_state', '"LOCKED"'),
    ('migration.switched', 'false');

-- lock.* is written by migrations only (a migration runs SET LOCAL msm.migrating = 'on' first).
-- migration.switched: false -> true always; true -> false only in a transaction that ran
-- SET LOCAL msm.allow_unswitch = 'on' (used solely by POST /v1/migration/unswitch, c3-a1); never deleted.
CREATE FUNCTION msm_setting_guard() RETURNS trigger
    LANGUAGE plpgsql AS $$
DECLARE
    old_key text := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN OLD.key END;
    new_key text := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN NEW.key END;
BEGIN
    IF (old_key LIKE 'lock.%' OR new_key LIKE 'lock.%')
       AND coalesce(current_setting('msm.migrating', true), '') <> 'on' THEN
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

CREATE TRIGGER msm_setting_guard BEFORE INSERT OR UPDATE OR DELETE ON setting
    FOR EACH ROW EXECUTE FUNCTION msm_setting_guard();

-- ------------------------------------------------------------------------------------------- lock

CREATE TABLE host_lock (
    host_id bigint PRIMARY KEY REFERENCES host (id) ON DELETE CASCADE,
    state text NOT NULL DEFAULT 'LOCKED' CHECK (state IN ('LOCKED', 'UNLOCKED')),
    unlocked_for text CHECK (msm_single_line(unlocked_for)),
    unlocked_by_text text CHECK (msm_single_line(unlocked_by_text)),
    unlocked_at_text text CHECK (msm_single_line(unlocked_at_text)),
    -- B10:k1: the registry's own words (top level and host fields) are never an extra key
    extra jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(extra) AND NOT extra ?| ARRAY['version',
        'default_state', 'hosts', 'exceptions', 'name', 'aliases', 'ip', 'group', 'state', 'unlocked_for',
        'unlocked_by_text', 'unlocked_at']),
    extra_order text[] NOT NULL DEFAULT '{}' CHECK (msm_array_shape_ok(extra_order)),
    lock_seq bigint NOT NULL DEFAULT 0 CHECK (lock_seq >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- LOCKED <=> every unlocked_* field is NULL
    CONSTRAINT host_lock_state_fields CHECK (
        (state = 'LOCKED') = (unlocked_for IS NULL AND unlocked_by_text IS NULL AND unlocked_at_text IS NULL))
);

CREATE TABLE lock_exception (
    id text PRIMARY KEY CHECK (msm_is_name(id)),
    fields jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(fields)
        AND NOT fields ?| ARRAY['version', 'default_state', 'hosts', 'exceptions', 'id']),  -- B10:k1
    field_order text[] NOT NULL DEFAULT '{}' CHECK (msm_array_shape_ok(field_order)),
    sort_order integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Lane links (plan 1.6 lane rule); computed by msm_inventory.lanes, stored for cascades and mentions.
CREATE TABLE lock_exception_lane (
    exception_id text NOT NULL REFERENCES lock_exception (id) ON DELETE CASCADE ON UPDATE CASCADE,
    lane text NOT NULL CHECK (lane ~ '^[a-z][a-z0-9]{0,63}$'),
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    keys text[] NOT NULL DEFAULT '{}' CHECK (msm_array_shape_ok(keys)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (exception_id, lane, host_id)
);
CREATE INDEX lock_exception_lane_host_idx ON lock_exception_lane (host_id);

-- One row per audit.log line. natural_key = sha256(canonical JSON of the line) + ':' + n, n = the n-th
-- identical line (1-based); canonical JSON = json.dumps(line, sort_keys=True, separators=(',', ':'),
-- ensure_ascii=False) encoded as UTF-8. host_id survives a host delete as NULL; host_text keeps the name.
-- B16-D1 (b): journal free text of an audit line - the rules of msm_single_line, except that a LINE FEED is
-- data (the owner's server-lock journals texts with a newline). Mirrors validate.check_journal_text: the
-- 2000-character cap counts the line feeds too (B17:j2).
CREATE FUNCTION msm_journal_text(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR (length(v) <= 2000 AND msm_single_line(replace(v, E'\n', '')));

CREATE TABLE lock_audit (
    seq bigserial NOT NULL UNIQUE,
    ts_text text NOT NULL CHECK (msm_single_line(ts_text)),
    action text NOT NULL CHECK (msm_single_line(action)),
    host_id bigint REFERENCES host (id) ON DELETE SET NULL,
    host_text text CHECK (msm_single_line(host_text)),
    by_user text CHECK (msm_single_line(by_user)),
    task text CHECK (msm_journal_text(task)),
    authorization_text text CHECK (msm_journal_text(authorization_text)),
    previous_state text CHECK (msm_single_line(previous_state)),
    previous_task text CHECK (msm_journal_text(previous_task)),
    exception_id text CHECK (msm_single_line(exception_id)),
    details jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(details) = 'object'),
    key_order text[] NOT NULL DEFAULT '{}' CHECK (msm_array_shape_ok(key_order)),
    source text NOT NULL CHECK (source IN ('local', 'api', 'import', 'lock-sync')),
    natural_key text PRIMARY KEY CHECK (natural_key ~ '^[0-9a-f]{64}:[1-9][0-9]*$'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX lock_audit_host_idx ON lock_audit (host_id);

-- Lock state changes (B3:r3). host_lock state/unlocked_*/lock_seq change ONLY together with a lock_audit row:
-- msm_lock_change() inserts the audit row and moves host_lock to the new state with lock_seq = that row's seq,
-- in the caller's transaction. msm_app has no INSERT/UPDATE privilege on those columns (0004), so the function
-- (SECURITY DEFINER, pinned search_path) is its only path. The guard trigger below holds for every writer:
-- lock_seq never decreases and never moves without an audit row of this host carrying the new seq; a state
-- change needs a new lock_seq; an inserted row is LOCKED with lock_seq 0 unless such an audit row exists.
CREATE FUNCTION msm_host_lock_guard() RETURNS trigger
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
           AND NEW.lock_seq = OLD.lock_seq THEN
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

CREATE TRIGGER msm_host_lock_guard BEFORE INSERT OR UPDATE ON host_lock
    FOR EACH ROW EXECUTE FUNCTION msm_host_lock_guard();

-- p_audit: the lock_audit columns of the line (ts_text, action, host_text, by_user, task, authorization_text,
-- previous_state, previous_task, exception_id, details, key_order, source, natural_key); seq, host_id and
-- created_at are set here (any other key -> 22023). Unknown host -> P0002 'host-not-found'.
CREATE FUNCTION msm_lock_change(p_host_id bigint, p_state text, p_unlocked_for text, p_unlocked_by_text text,
                                p_unlocked_at_text text, p_audit jsonb)
    RETURNS TABLE (state text, lock_seq bigint)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    a lock_audit;
    new_seq bigint;
BEGIN
    IF jsonb_typeof(p_audit) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'audit line must be a JSON object' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_object_keys(p_audit) AS k(key) WHERE NOT k.key = ANY (ARRAY[
            'ts_text', 'action', 'host_text', 'by_user', 'task', 'authorization_text', 'previous_state',
            'previous_task', 'exception_id', 'details', 'key_order', 'source', 'natural_key'])) THEN
        RAISE EXCEPTION 'audit line has a key that is not a settable lock_audit column'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM 1 FROM host h WHERE h.id = p_host_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'host-not-found' USING ERRCODE = 'no_data_found';
    END IF;
    a := jsonb_populate_record(NULL::lock_audit, p_audit);
    INSERT INTO host_lock AS hl (host_id) VALUES (p_host_id) ON CONFLICT (host_id) DO NOTHING;
    PERFORM 1 FROM host_lock hl WHERE hl.host_id = p_host_id FOR UPDATE;
    INSERT INTO lock_audit (ts_text, action, host_id, host_text, by_user, task, authorization_text, previous_state,
                            previous_task, exception_id, details, key_order, source, natural_key)
        VALUES (a.ts_text, a.action, p_host_id, a.host_text, a.by_user, a.task, a.authorization_text,
                a.previous_state, a.previous_task, a.exception_id, coalesce(a.details, '{}'),
                coalesce(a.key_order, '{}'), a.source, a.natural_key)
        RETURNING seq INTO new_seq;
    UPDATE host_lock hl SET state = p_state, unlocked_for = p_unlocked_for, unlocked_by_text = p_unlocked_by_text,
                            unlocked_at_text = p_unlocked_at_text, lock_seq = new_seq
        WHERE hl.host_id = p_host_id;
    RETURN QUERY SELECT hl.state, hl.lock_seq FROM host_lock hl WHERE hl.host_id = p_host_id;
END $$;
-- B4B5:d1 - no PUBLIC EXECUTE window before 0004's grants (a SECURITY DEFINER function).
REVOKE ALL ON FUNCTION msm_lock_change FROM PUBLIC;

-- ------------------------------------------------------------------------------------------- LLM, backup

-- checklist: an object of booleans only.
CREATE FUNCTION msm_checklist_ok(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN jsonb_typeof(v) = 'object'
        AND NOT EXISTS (SELECT 1 FROM jsonb_each(v) AS e(key, val) WHERE jsonb_typeof(e.val) <> 'boolean');

CREATE TABLE llm_server (
    host_id bigint PRIMARY KEY REFERENCES host (id) ON DELETE CASCADE,
    record_name text NOT NULL UNIQUE CHECK (msm_is_name(record_name)),
    model text CHECK (msm_single_line(model)),
    quantization text CHECK (msm_single_line(quantization)),
    backend text CHECK (msm_single_line(backend)),
    context_length integer CHECK (context_length > 0),
    endpoint text CHECK (msm_single_line(endpoint)),
    objective text CHECK (msm_single_line(objective)),
    state text CHECK (msm_single_line(state)),
    llm_active boolean,
    workload_lock text CHECK (msm_single_line(workload_lock)),
    authorized_workload text CHECK (msm_single_line(authorized_workload)),
    lock_owner text CHECK (msm_single_line(lock_owner)),
    lock_reason text CHECK (msm_single_line(lock_reason)),
    checklist jsonb NOT NULL DEFAULT '{}' CHECK (msm_checklist_ok(checklist)),
    layout jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(layout) = 'array'),
    revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    sort_order integer NOT NULL DEFAULT 0,
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE backup_run (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    file_name text CHECK (msm_single_line(file_name)),
    size_bytes bigint CHECK (size_bytes >= 0),
    sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    status text NOT NULL CHECK (status IN ('running', 'ok', 'failed')),
    message text CHECK (msm_single_line(message))
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['setting', 'host_lock', 'lock_exception', 'lock_exception_lane', 'llm_server'] LOOP
        EXECUTE format('CREATE TRIGGER msm_touch BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION msm_touch()', t);
    END LOOP;
END $$;
