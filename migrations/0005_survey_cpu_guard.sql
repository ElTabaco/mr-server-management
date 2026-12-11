-- 0005_survey_cpu_guard (P2-D7): CPU cores vs threads, and CamelCase path words in the secret guard.
--
-- (1) hardware.cpu_cores means PHYSICAL cores (sockets x cores per socket); the new hardware.cpu_threads holds
--     the LOGICAL CPUs (what the OS schedules on: nproc, /proc/cpuinfo processor lines). Until P2-D7 the survey
--     (survey/host-survey.sh) wrote the logical count into cpu_cores, so every cpu_cores value whose source kind
--     is 'survey' moves to cpu_threads together with its unchanged source entry, and cpu_cores becomes NULL for
--     those rows. Values from notes, owner, import, api or derived sources were written as physical cores and
--     stay. The provenance trigger (msm_require_sources, 0001) checks the moved rows: the moved value carries
--     its source, the cleared cpu_cores drops its source key.
-- (2) The secret guard's run exemption (0003 msm_secret_run_exempt) accepts a CamelCase word in a '/'-path
--     segment: at least 2 humps '[A-Z][a-z]{2,}[0-9]*' and nothing else ('ContainerManager', 'PhotoStation6').
--     Identifiers keep the plain word rule of 0003. A hump carries at most 4 trailing digits (review R8).
--     Review R9 (closes a pre-existing exemption of 0003): a word of 24+ characters with a digit (hex, base36,
--     a long number) is a token, never a word - in paths and identifiers alike, so msm_secret_segment_ok of
--     0003 is replaced too ('/api/keys/<32 hex>/item' is refused). SAME rules as
--     src/msm_inventory/secret_guard.py (_segment_ok, _path_segment_ok, _is_token, CAMEL_HUMP_RE,
--     MIN_CAMEL_HUMPS, TOKEN_WORD_MIN, DIGIT_RE); tests/test_schema_guards.py asserts the verbatim copy, the
--     parity on tests/data/secret_corpus.json and a seeded Python-vs-DB fuzz. Linear time: substitution and
--     counting, no nested quantifier. The guard runs on writes only: a stored row is not re-checked until it
--     is written again.
-- This migration adds NO constraint that existing rows could violate (c2-a5): cpu_threads is new and only
-- receives positive cpu_cores values.
-- Apply it ONLY through msm_api.migrate (the API image's migrate initContainer: once, in one transaction,
-- checksum-verified), after a fresh backup; there is no down migration (docs/deploy-runbook.md, "Upgrade a
-- released version"). Review R10: a second run by hand changes nothing - IF NOT EXISTS / OR REPLACE, and the
-- data move only touches rows whose cpu_threads is still NULL (a later survey's physical cores stay).

-- ------------------------------------------------------------------------------------------- (1) CPU threads

ALTER TABLE hardware ADD COLUMN IF NOT EXISTS cpu_threads integer CHECK (cpu_threads > 0);

UPDATE hardware
SET cpu_threads = cpu_cores,
    cpu_cores = NULL,
    sources = (sources - 'cpu_cores') || jsonb_build_object('cpu_threads', sources -> 'cpu_cores')
WHERE cpu_cores IS NOT NULL AND cpu_threads IS NULL AND sources -> 'cpu_cores' ->> 'kind' = 'survey';

-- ------------------------------------------------------------------------------------------- (2) guard

-- An identifier segment (0003's rule): every '[_-]+'-separated word is a word ([A-Z0-9]+ or [A-Z]?[a-z0-9]+
-- with a lower-case letter) and no token (R9: 24+ characters with a digit).
CREATE OR REPLACE FUNCTION msm_secret_segment_ok(s text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN NOT EXISTS (SELECT 1 FROM regexp_split_to_table(s, '[_-]+') AS w(x)
                       WHERE NOT (w.x ~ '^[A-Z0-9]+$' OR (w.x ~ '^[A-Z]?[a-z0-9]+$' AND w.x ~ '[a-z]'))
                          OR (length(w.x) >= 24 AND w.x ~ '[0-9]'));

-- A '/'-path segment: every '[_-]+'-separated word is a word of 0003 or a CamelCase word ('' parts, i.e. edge
-- separators, fail), and no token.
CREATE OR REPLACE FUNCTION msm_secret_path_segment_ok(s text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN NOT EXISTS (SELECT 1 FROM regexp_split_to_table(s, '[_-]+') AS w(x)
                       WHERE NOT (w.x ~ '^[A-Z0-9]+$' OR (w.x ~ '^[A-Z]?[a-z0-9]+$' AND w.x ~ '[a-z]')
                                  OR (regexp_replace(w.x, '[A-Z][a-z]{2,}[0-9]{0,4}', '', 'g') = ''
                                      AND (SELECT count(*)
                                           FROM regexp_matches(w.x, '[A-Z][a-z]{2,}[0-9]{0,4}', 'g')) >= 2))
                          OR (length(w.x) >= 24 AND w.x ~ '[0-9]'));

CREATE OR REPLACE FUNCTION msm_secret_run_exempt(r text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE
        WHEN length(r) > 256 THEN false
        WHEN r ~ '^([0-9a-f]{40}|[0-9a-f]{64})$' THEN true
        WHEN r ~ '[A-Za-z0-9]{33,}' OR strpos(r, '+') > 0 THEN false
        WHEN strpos(r, '/') = 0 THEN msm_secret_segment_ok(r) AND cardinality(regexp_split_to_array(r, '[_-]+')) >= 3
        WHEN strpos(btrim(r, '/'), '/') = 0 THEN false
        ELSE NOT EXISTS (SELECT 1 FROM regexp_split_to_table(btrim(r, '/'), '/+') AS g(seg)
                         WHERE NOT msm_secret_path_segment_ok(g.seg))
    END;

REVOKE EXECUTE ON FUNCTION msm_secret_path_segment_ok(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION msm_secret_path_segment_ok(text) TO msm_app;
