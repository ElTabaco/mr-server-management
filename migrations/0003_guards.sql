-- 0003_guards: the DB layer of the secret guard (plan 1.2 "Secret guard", D7, e13; B2 rework s1/s2/r9).
-- SAME rules as src/msm_inventory/secret_guard.py: every regex and word list below is copied verbatim from
-- there (tests/test_schema_guards.py asserts it) and one corpus, tests/data/secret_corpus.json, is tested against
-- both. Only ASCII classes are used, so PostgreSQL ARE and Python re agree.
--   keys: normalised (non-alphanumerics -> '_', camelCase -> snake, lower-case, '_' runs collapsed/trimmed);
--         rejected when the compact form contains a secret word, or a '_' token is a secret token, unless the last
--         token names a reference (sudo_secret_ref, token_helper, password_login, ...). A key that is itself
--         secret-shaped is rejected too (path '<secret-shaped key>', the key is never echoed).
--   string values: longer than 1048576 chars (MAX_VALUE_CHARS), or contain a PEM private-key header (any case:
--         'begin ' ... 'private key' in one [A-Za-z ] stretch), a well-known token shape (ghp_/github_pat_/glpat-/
--         xox?-/sk-/AKIA), a JWT, URL userinfo with a password, an 'Authorization: <scheme> <x>' header, or - after
--         blanking 'SHA256:' fingerprints - a run of >= 40 [A-Za-z0-9+/_-] chars that is longer than 256
--         (MAX_EXEMPT_RUN) or not lower-case hex 40/64 and not (with no alphanumeric stretch > 32) a separated
--         identifier of >= 3 words or a path of >= 2 segments of such words.
--   B4B5:s3: linear time - no nested quantifiers; identifiers/paths/PEM/sk- are checked by splitting.
-- The trigger walks to_jsonb(NEW) (columns AND nested JSON) on every table except backup_run (sha256 digests
-- of dumps) and schema_migrations. SQLSTATE 23514 'secret-shaped value refused at <path>'; never the value.
-- This migration adds NO constraint that earlier tests could violate (c2-a5).

CREATE FUNCTION msm_normalize_key(k text) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN trim(BOTH '_' FROM regexp_replace(lower(
        regexp_replace(regexp_replace(regexp_replace(k, '[^A-Za-z0-9]+', '_', 'g'),
            '([a-z0-9])([A-Z])', '\1_\2', 'g'), '([A-Z])([A-Z][a-z])', '\1_\2', 'g')), '_+', '_', 'g'));

CREATE FUNCTION msm_is_secret_key(k text) RETURNS boolean
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
    norm text := msm_normalize_key(k);
    toks text[] := string_to_array(norm, '_');
    n integer := coalesce(array_length(toks, 1), 0);
BEGIN
    IF n > 1 AND toks[n] = ANY (ARRAY['ref', 'refs', 'name', 'names', 'env', 'var', 'helper', 'path', 'file', 'login', 'rotated', 'method', 'type', 'count']) THEN
        RETURN false;
    END IF;
    RETURN replace(norm, '_', '') ~ '(password|passwd|passphrase|passcode|secret|privatekey|apikey|accesskey|authtoken|credential|cookie|bearer)'
        OR toks && ARRAY['pass', 'pwd', 'pw', 'pin', 'otp', 'psk', 'dsn', 'token', 'auth', 'session', 'sessionid', 'creds', 'jwt']
        OR norm ~ '(^|_)((ssh|signing|encryption|master)_key|database_url|connection_string|authorization_header)(_|$)|(^|_)(proxy|http)_authorization$';
END $$;

-- B4B5:s3 - linear time: identifiers and paths are checked by splitting, not by a nested-quantifier regex.
-- A word is [A-Z0-9]+ or [A-Z]?[a-z0-9]+ with a lower-case letter; '' (an edge separator) is no word.
CREATE FUNCTION msm_secret_segment_ok(s text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN NOT EXISTS (SELECT 1 FROM regexp_split_to_table(s, '[_-]+') AS w(x)
                       WHERE NOT (w.x ~ '^[A-Z0-9]+$' OR (w.x ~ '^[A-Z]?[a-z0-9]+$' AND w.x ~ '[a-z]')));

CREATE FUNCTION msm_secret_run_exempt(r text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE
        WHEN length(r) > 256 THEN false
        WHEN r ~ '^([0-9a-f]{40}|[0-9a-f]{64})$' THEN true
        WHEN r ~ '[A-Za-z0-9]{33,}' OR strpos(r, '+') > 0 THEN false
        WHEN strpos(r, '/') = 0 THEN msm_secret_segment_ok(r) AND cardinality(regexp_split_to_array(r, '[_-]+')) >= 3
        WHEN strpos(btrim(r, '/'), '/') = 0 THEN false
        ELSE NOT EXISTS (SELECT 1 FROM regexp_split_to_table(btrim(r, '/'), '/+') AS g(seg)
                         WHERE NOT msm_secret_segment_ok(g.seg))
    END;

CREATE FUNCTION msm_is_secret_value(v text) RETURNS boolean
    LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE
    r text;
    i integer;
BEGIN
    IF length(v) > 1048576 THEN
        RETURN true;
    END IF;
    FOR r IN SELECT lower(m[1]) FROM regexp_matches(v, '([A-Za-z ]+)', 'g') AS m LOOP
        i := strpos(r, 'begin ');
        IF i > 0 AND strpos(substr(r, i + 6), 'private key') > 0 THEN
            RETURN true;
        END IF;
    END LOOP;
    IF v ~ '(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}(?![0-9A-Z]))'
        OR EXISTS (SELECT 1 FROM regexp_matches(v, '(?<![A-Za-z0-9])sk-([A-Za-z0-9_-]{20,})', 'g') AS m WHERE m[1] ~ '[A-Z0-9]')
        OR v ~ '(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}[.]eyJ[A-Za-z0-9_-]{8,}[.]'
        OR v ~ '://[^/@ :]*:[^/@ ]+@'
        OR v ~ '(?<![A-Za-z])[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]: *[A-Za-z]+ +[^ ]' THEN
        RETURN true;
    END IF;
    FOR r IN SELECT m[1] FROM regexp_matches(regexp_replace(v, 'SHA256:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/_-])', ' ', 'g'),
                                             '([A-Za-z0-9+/_-]{40,})', 'g') AS m LOOP
        IF NOT msm_secret_run_exempt(r) THEN
            RETURN true;
        END IF;
    END LOOP;
    RETURN false;
END $$;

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
                IF msm_is_secret_value(k) THEN
                    RETURN path || '.<secret-shaped key>';
                END IF;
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
