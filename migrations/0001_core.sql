-- 0001_core: core inventory tables (plan 1.2), CHECKs mirroring src/msm_inventory/validate.py (plan 1.5),
-- touch + alias triggers, entity_type seed, provenance trigger msm_require_sources (c2-a5, c2-e5).
-- Lock, LLM and backup tables live in 0002; the secret trigger in 0003; roles and views in 0004.
-- Error messages name the rule or the column, never a value.

-- ------------------------------------------------------------------------------------------- rule helpers
-- Each helper mirrors one validate.py kind. PostgreSQL regexes: ^ and $ anchor the whole string (newlines
-- are ordinary characters), so 'name\nProxyCommand x' fails exactly like re.fullmatch in Python.

CREATE FUNCTION msm_is_name(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v ~ '^[a-z0-9][a-z0-9._-]{0,62}$';

CREATE FUNCTION msm_is_ipv4(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v ~ '^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$';

CREATE FUNCTION msm_is_ssh_pattern(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN msm_is_name(v) OR msm_is_ipv4(v);

CREATE FUNCTION msm_is_secret_name(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v ~ '^[A-Z][A-Z0-9_]{2,63}$';

CREATE FUNCTION msm_is_attribute_key(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v ~ '^[a-z][a-z0-9_]{0,63}$';

-- Single-line text: no C0 (incl. tab), DEL, C1, U+2028/2029, zero-width/bidi controls (U+200B-200F,
-- U+202A-202E, U+2060-2064, U+2066-206F, U+FEFF, U+061C, U+180E); at most 2000 characters. NULL passes.
CREATE FUNCTION msm_single_line(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR (length(v) <= 2000
        AND v !~ '[\u0001-\u001f\u007f-\u009f\u061c\u180e\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]');

CREATE FUNCTION msm_markdown_cell_ok(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN msm_single_line(v) AND strpos(coalesce(v, ''), '<!--') = 0 AND strpos(coalesce(v, ''), '-->') = 0;

-- B6:c1a - every grammar-checked text[] is one-dimensional and 1-based (or empty), so positional rules and the
-- renderers see exactly the elements the rule saw. PostgreSQL accepts '[0:1]={...}' and '{{...}}' literals.
CREATE FUNCTION msm_array_shape_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR cardinality(v) = 0
        OR coalesce(array_ndims(v) = 1 AND array_lower(v, 1) = 1, false);

CREATE FUNCTION msm_lines_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR (msm_array_shape_ok(v)
        AND NOT EXISTS (SELECT 1 FROM unnest(v) AS x(line) WHERE x.line IS NULL OR NOT msm_single_line(x.line)));

-- B4B5:c1 - a stored comment line keeps its '#' and is emitted verbatim, so it must start with '#'
-- (validate.check_comment).
CREATE FUNCTION msm_comment_ok(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR (msm_single_line(v) AND left(v, 1) = '#');

CREATE FUNCTION msm_comment_lines_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NULL OR (msm_array_shape_ok(v)
        AND NOT EXISTS (SELECT 1 FROM unnest(v) AS x(line) WHERE x.line IS NULL OR NOT msm_comment_ok(x.line)));

CREATE FUNCTION msm_patterns_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN v IS NOT NULL AND msm_array_shape_ok(v) AND NOT EXISTS (
        SELECT 1 FROM unnest(v) AS x(p) WHERE x.p IS NULL OR NOT msm_is_ssh_pattern(x.p));

-- attributes: a JSON object whose keys follow the attribute-key rule.
CREATE FUNCTION msm_attributes_ok(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN jsonb_typeof(v) = 'object'
        AND NOT EXISTS (SELECT 1 FROM jsonb_object_keys(v) AS k(key) WHERE NOT msm_is_attribute_key(k.key));

-- entity_type.required_facts: gap profile entries like hardware.cpu, os.kernel, interface.mac, storage>=1.
CREATE FUNCTION msm_required_facts_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN msm_array_shape_ok(v) AND NOT EXISTS (
        SELECT 1 FROM unnest(v) AS r(fact)
        WHERE r.fact IS NULL
           OR r.fact !~ '^((hardware|os|interface|service)\.[a-z][a-z0-9_]{0,63}|storage>=[0-9]{1,3})$');

-- sources: {"<column>" | "attributes.<key>": {"kind": ..., "ref": "...", "at": "..."}}
CREATE FUNCTION msm_sources_ok(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN jsonb_typeof(v) = 'object' AND NOT EXISTS (
        SELECT 1 FROM jsonb_each(v) AS e(key, val)
        WHERE NOT (e.key ~ '^([a-z][a-z0-9_]{0,63}|attributes\.[a-z][a-z0-9_]{0,63})$')
           OR jsonb_typeof(e.val) <> 'object'
           OR NOT (e.val ->> 'kind') = ANY (ARRAY['import', 'notes', 'survey', 'owner', 'api', 'derived'])
           OR jsonb_typeof(e.val -> 'ref') <> 'string' OR length(e.val ->> 'ref') = 0
           OR NOT msm_single_line(e.val ->> 'ref')
           OR jsonb_typeof(e.val -> 'at') <> 'string' OR length(e.val ->> 'at') = 0);

-- vault_row.cells: object of single-line markdown cells.
CREATE FUNCTION msm_cells_ok(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN jsonb_typeof(v) = 'object' AND NOT EXISTS (
        SELECT 1 FROM jsonb_each(v) AS e(key, val)
        WHERE NOT msm_single_line(e.key) OR jsonb_typeof(e.val) <> 'string'
           OR NOT msm_markdown_cell_ok(e.val #>> '{}'));

-- SSH options (validate.SSH_OPTION_KEYWORDS): keyword allowlist (ASCII only, then case-insensitive like ssh;
-- U+212A KELVIN SIGN must never fold to 'k') + value rule.
-- ProxyCommand, LocalCommand, Match, Include, RemoteCommand, PermitLocalCommand can never be stored.
CREATE FUNCTION msm_ssh_keyword_ok(kw text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN kw ~ '^[A-Za-z]+$' AND lower(kw) = ANY (ARRAY[
        'hostname', 'user', 'identityfile', 'userknownhostsfile', 'identitiesonly', 'pubkeyauthentication',
        'passwordauthentication', 'batchmode', 'preferredauthentications', 'stricthostkeychecking',
        'connecttimeout', 'serveraliveinterval', 'hostkeyalias']);

CREATE FUNCTION msm_ssh_option_ok(kw text, val text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN msm_ssh_keyword_ok(kw) AND val IS NOT NULL AND CASE lower(kw)
        WHEN 'hostname' THEN length(val) <= 253
            AND val ~ '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
        WHEN 'user' THEN val ~ '^[a-z_][a-z0-9_-]{0,31}$'
        WHEN 'identityfile' THEN val ~ '^/[A-Za-z0-9._/-]+$'
        WHEN 'userknownhostsfile' THEN val ~ '^/[A-Za-z0-9._/-]+$'
        WHEN 'identitiesonly' THEN val IN ('yes', 'no')
        WHEN 'pubkeyauthentication' THEN val IN ('yes', 'no')
        WHEN 'passwordauthentication' THEN val IN ('yes', 'no')
        WHEN 'batchmode' THEN val IN ('yes', 'no')
        WHEN 'preferredauthentications' THEN val ~ '^[a-z-]+(,[a-z-]+)*$'
            AND string_to_array(val, ',') <@ ARRAY['publickey', 'password', 'keyboard-interactive']
            AND cardinality(string_to_array(val, ','))
                = (SELECT count(DISTINCT m) FROM unnest(string_to_array(val, ',')) AS u(m))
        WHEN 'stricthostkeychecking' THEN val IN ('yes', 'no', 'accept-new')
        WHEN 'connecttimeout' THEN val ~ '^[0-9]{1,5}$'
        WHEN 'serveraliveinterval' THEN val ~ '^[0-9]{1,5}$'
        WHEN 'hostkeyalias' THEN msm_is_name(val)
        ELSE false
    END;

-- B4B5:c1 - the renderer grammar of an artifact-text slot (validate.check_artifact_text): ssh_config.defaults is
-- 'Host *' followed by '    Keyword value' lines with an allowlisted option; every other slot holds comment lines.
-- B6:c1a - the shape check (via msm_lines_ok) comes first, every element is visited through unnest WITH
-- ORDINALITY (never subscripts), and the result is never NULL.
CREATE FUNCTION msm_artifact_text_ok(art text, slot text, body text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN coalesce(body IS NOT NULL AND msm_lines_ok(body) AND CASE
        WHEN art = 'ssh_config' AND slot = 'defaults' THEN
            cardinality(body) >= 1
            AND NOT EXISTS (SELECT 1 FROM unnest(body) WITH ORDINALITY AS x(line, n)
                            WHERE x.line IS NULL
                               OR (x.n = 1 AND x.line <> 'Host *')
                               OR (x.n > 1 AND (x.line !~ '^    [A-Za-z]+ [^ ]+$'
                                   OR NOT coalesce(msm_ssh_option_ok(split_part(substr(x.line, 5), ' ', 1),
                                                                     split_part(substr(x.line, 5), ' ', 2)), false))))
        -- B10-D2: the servers.yaml header may end with blank lines (the live file has one before `servers:`);
        -- B16-D1 (c): so may the lock registry header (server-lock's dump() writes one before `version:`)
        WHEN art IN ('llm_registry', 'lock_registry') AND slot = 'header' THEN
            msm_comment_lines_ok(body[1:coalesce((SELECT max(x.n) FROM unnest(body) WITH ORDINALITY AS x(line, n)
                                                   WHERE x.line <> ''), 0)])
            AND (cardinality(body) = 0 OR body[1] <> '')
        ELSE msm_comment_lines_ok(body)
    END, false);

-- ------------------------------------------------------------------------------------------- triggers

CREATE FUNCTION msm_touch() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END $$;

-- Host names and aliases share one namespace: an alias never equals a host name and vice versa.
-- One transaction-level advisory lock serialises concurrent writers of either table.
CREATE FUNCTION msm_name_namespace() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('msm.host-namespace'));
    IF TG_TABLE_NAME = 'host_alias' THEN
        IF EXISTS (SELECT 1 FROM host WHERE name = NEW.alias) THEN
            RAISE EXCEPTION 'alias equals an existing host name' USING ERRCODE = 'unique_violation';
        END IF;
    ELSIF EXISTS (SELECT 1 FROM host_alias WHERE alias = NEW.name) THEN
        RAISE EXCEPTION 'host name equals an existing alias' USING ERRCODE = 'unique_violation';
    END IF;
    RETURN NEW;
END $$;

-- Provenance (plan 1.2, A2, c2-e5, B3:r2). TG_ARGV = the table's NON-fact columns (besides created_at,
-- updated_at, sources, attributes). INSERT and UPDATE: every non-null fact column and every attributes key needs
-- a sources entry ('missing source for <k>'; so an UPDATE cannot drop the source of a value that is still set),
-- and every sources key must name a set fact ('orphan source for <k>'). UPDATE: for every column/attribute key
-- whose value IS DISTINCT FROM OLD, NEW.sources->k must also be distinct from OLD.sources->k (a re-stamped `at`
-- counts); else 'stale source for <k>'. All SQLSTATE 23514. A value removed (NULL / attribute key dropped)
-- loses its source key automatically.
CREATE FUNCTION msm_require_sources() RETURNS trigger
    LANGUAGE plpgsql AS $$
DECLARE
    meta text[] := ARRAY['created_at', 'updated_at', 'sources', 'attributes'] || TG_ARGV;
    n jsonb := to_jsonb(NEW);
    o jsonb := CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(OLD) ELSE '{}'::jsonb END;
    srcs jsonb := coalesce(NEW.sources, '{}'::jsonb);
    old_srcs jsonb := CASE WHEN TG_OP = 'UPDATE' THEN coalesce(OLD.sources, '{}'::jsonb) ELSE '{}'::jsonb END;
    facts jsonb := '{}'::jsonb;
    old_facts jsonb := '{}'::jsonb;
    k text;
BEGIN
    -- flatten: columns by name, attribute keys as attributes.<key>
    SELECT coalesce(jsonb_object_agg(key, value), '{}') INTO facts
        FROM jsonb_each(n) WHERE NOT key = ANY (meta) AND value <> 'null'::jsonb;
    SELECT facts || coalesce(jsonb_object_agg('attributes.' || key, value), '{}') INTO facts
        FROM jsonb_each(coalesce(n -> 'attributes', '{}'::jsonb)) WHERE jsonb_typeof(n -> 'attributes') = 'object';
    IF TG_OP = 'UPDATE' THEN
        SELECT coalesce(jsonb_object_agg(key, value), '{}') INTO old_facts
            FROM jsonb_each(o) WHERE NOT key = ANY (meta) AND value <> 'null'::jsonb;
        SELECT old_facts || coalesce(jsonb_object_agg('attributes.' || key, value), '{}') INTO old_facts
            FROM jsonb_each(coalesce(o -> 'attributes', '{}'::jsonb))
            WHERE jsonb_typeof(o -> 'attributes') = 'object';
    END IF;
    -- removed values drop their source key
    FOR k IN SELECT key FROM jsonb_object_keys(old_facts) AS t(key) WHERE NOT facts ? key LOOP
        srcs := srcs - k;
    END LOOP;
    FOR k IN SELECT key FROM jsonb_object_keys(srcs) AS t(key) WHERE NOT facts ? key ORDER BY key LOOP
        RAISE EXCEPTION 'orphan source for %', k USING ERRCODE = 'check_violation';
    END LOOP;
    FOR k IN SELECT key FROM jsonb_object_keys(facts) AS t(key) ORDER BY key LOOP
        IF NOT srcs ? k THEN
            RAISE EXCEPTION 'missing source for %', k USING ERRCODE = 'check_violation';
        END IF;
        IF TG_OP = 'UPDATE' AND (facts -> k) IS DISTINCT FROM (old_facts -> k)
           AND (srcs -> k) IS NOT DISTINCT FROM (old_srcs -> k) THEN
            RAISE EXCEPTION 'stale source for %', k USING ERRCODE = 'check_violation';
        END IF;
    END LOOP;
    NEW.sources := srcs;
    RETURN NEW;
END $$;

-- ------------------------------------------------------------------------------------------- tables

CREATE TABLE entity_type (
    name text PRIMARY KEY CHECK (msm_is_name(name)),
    applies_to text NOT NULL CHECK (applies_to IN ('host', 'service')),
    description text CHECK (msm_single_line(description)),
    required_facts text[] NOT NULL DEFAULT '{}' CHECK (msm_required_facts_ok(required_facts)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO entity_type (name, applies_to, description, required_facts) VALUES
    ('server', 'host', 'Linux server',
        '{hardware.cpu,hardware.memory_mb,os.os_name,os.kernel,interface.mac,storage>=1}'),
    ('nas', 'host', 'Storage host (NFS/SMB exports)',
        '{hardware.cpu,hardware.memory_mb,os.os_name,os.kernel,interface.mac,storage>=1}'),
    ('device', 'host', 'Small Linux device (SBC, appliance)', '{os.os_name,os.kernel,interface.mac}'),
    ('adb-device', 'host', 'Android device reachable over ADB only', '{os.os_version,interface.mac}'),
    ('k8s-app', 'service', 'Kubernetes application (Argo CD)', '{}'),
    ('http-endpoint', 'service', 'HTTP endpoint on a host', '{}'),
    -- T24B-FFIX-2: the import builder emits <record>-llm-endpoint services of this kind (servers.yaml)
    ('llm-endpoint', 'service', 'LLM inference endpoint (servers.yaml runtime.endpoint)', '{}');

CREATE TABLE host_group (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (msm_is_name(name)),
    description text CHECK (msm_single_line(description)),
    usage_rule text CHECK (msm_single_line(usage_rule)),
    hard_restriction text CHECK (msm_single_line(hard_restriction)),
    sort_order integer NOT NULL DEFAULT 0,
    ssh_comment text[] NOT NULL DEFAULT '{}' CHECK (msm_comment_lines_ok(ssh_comment)),
    ssh_blank_after_comment boolean NOT NULL DEFAULT true,  -- B4B5:r6 SSH config layout (snapshot groups[])
    vault_heading text CHECK (msm_single_line(vault_heading)),
    vault_intro text[] NOT NULL DEFAULT '{}' CHECK (msm_lines_ok(vault_intro)),
    vault_columns text[] NOT NULL DEFAULT '{}' CHECK (msm_lines_ok(vault_columns)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE host (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (msm_is_name(name)),
    entity_type text NOT NULL REFERENCES entity_type (name) ON UPDATE CASCADE,
    group_id bigint NOT NULL REFERENCES host_group (id) ON DELETE RESTRICT,
    device_hostname text CHECK (msm_single_line(device_hostname)),
    role text CHECK (msm_single_line(role)),
    purpose_restriction text CHECK (msm_single_line(purpose_restriction)),
    status text CHECK (msm_single_line(status)),
    is_container_host boolean NOT NULL DEFAULT false,
    notes_link text CHECK (msm_single_line(notes_link)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX host_group_id_idx ON host (group_id);

CREATE TABLE host_alias (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    alias text NOT NULL UNIQUE CHECK (msm_is_name(alias)),
    ord integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX host_alias_host_idx ON host_alias (host_id);

CREATE TABLE network_interface (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    ifname text CHECK (msm_single_line(ifname)),
    ip inet,
    mac macaddr,
    kind text CHECK (msm_single_line(kind)),
    dhcp boolean,
    reservation boolean,
    is_primary boolean NOT NULL DEFAULT false,
    ord integer NOT NULL DEFAULT 0,
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX network_interface_host_idx ON network_interface (host_id);
CREATE UNIQUE INDEX network_interface_one_primary ON network_interface (host_id) WHERE is_primary;

CREATE TABLE access_method (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    protocol text NOT NULL CHECK (protocol IN ('ssh', 'adb', 'http')),
    port integer CHECK (port BETWEEN 1 AND 65535),
    credential_ref text CHECK (credential_ref IS NULL OR msm_is_secret_name(credential_ref)),
    sudo_secret_ref text CHECK (sudo_secret_ref IS NULL OR msm_is_secret_name(sudo_secret_ref)),
    password_login boolean NOT NULL DEFAULT false,
    ord integer NOT NULL DEFAULT 0,
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX access_method_host_idx ON access_method (host_id);

CREATE TABLE ssh_host_option (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    ord integer NOT NULL,
    keyword text NOT NULL,
    value text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (host_id, ord),
    CONSTRAINT ssh_host_option_rule CHECK (msm_ssh_option_ok(keyword, value))
);

CREATE TABLE artifact_entry (
    artifact text NOT NULL CHECK (artifact IN ('ssh_config', 'ssh_sudo', 'lock_registry', 'server_groups')),
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    sort_order integer NOT NULL DEFAULT 0,
    names text[] NOT NULL DEFAULT '{}' CHECK (msm_patterns_ok(names)),
    comment_before text[] NOT NULL DEFAULT '{}' CHECK (msm_comment_lines_ok(comment_before)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (artifact, host_id),
    -- B6:c1b - a '#' line rendered into Markdown is a heading, so the vault table stores no comment lines
    CONSTRAINT artifact_entry_server_groups_no_comments
        CHECK (artifact <> 'server_groups' OR cardinality(comment_before) = 0)
);
CREATE INDEX artifact_entry_host_idx ON artifact_entry (host_id);

-- Fixed slots only. The SSH guard block is NOT a slot (a1): it is a constant of the generator.
CREATE TABLE artifact_text (
    artifact text NOT NULL,
    slot text NOT NULL,
    body text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (artifact, slot),
    CONSTRAINT artifact_text_slot CHECK (artifact || '.' || slot IN (
        'ssh_config.header', 'ssh_config.defaults', 'lock_registry.header', 'lock_registry.exceptions_comment',
        'ssh_sudo.password_login_comment', 'llm_registry.header')),
    CONSTRAINT artifact_text_grammar CHECK (msm_artifact_text_ok(artifact, slot, body))
);

CREATE TABLE vault_row (
    host_id bigint PRIMARY KEY REFERENCES host (id) ON DELETE CASCADE,
    cells jsonb NOT NULL DEFAULT '{}' CHECK (msm_cells_ok(cells)),
    sort_order integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE doc_link (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint REFERENCES host (id) ON DELETE CASCADE,
    group_id bigint REFERENCES host_group (id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (msm_single_line(kind)),
    target text NOT NULL CHECK (msm_single_line(target)),
    title text CHECK (msm_single_line(title)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE hardware (
    host_id bigint PRIMARY KEY REFERENCES host (id) ON DELETE CASCADE,
    vendor text CHECK (msm_single_line(vendor)),
    model text CHECK (msm_single_line(model)),
    cpu text CHECK (msm_single_line(cpu)),
    cpu_cores integer CHECK (cpu_cores > 0),
    memory_mb integer CHECK (memory_mb > 0),
    gpu text CHECK (msm_single_line(gpu)),
    arch text CHECK (msm_single_line(arch)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE os_info (
    host_id bigint PRIMARY KEY REFERENCES host (id) ON DELETE CASCADE,
    os_name text CHECK (msm_single_line(os_name)),
    os_version text CHECK (msm_single_line(os_version)),
    kernel text CHECK (msm_single_line(kernel)),
    arch text CHECK (msm_single_line(arch)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE storage_volume (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    mount text CHECK (msm_single_line(mount)),
    fs text CHECK (msm_single_line(fs)),
    size_bytes bigint CHECK (size_bytes >= 0),
    export_rule text CHECK (msm_single_line(export_rule)),
    purpose text CHECK (msm_single_line(purpose)),
    ord integer NOT NULL DEFAULT 0,
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX storage_volume_host_idx ON storage_volume (host_id);

CREATE TABLE service (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (msm_is_name(name)),
    kind text NOT NULL REFERENCES entity_type (name) ON UPDATE CASCADE,
    host_id bigint REFERENCES host (id) ON DELETE CASCADE,
    namespace text CHECK (namespace IS NULL OR msm_is_name(namespace)),
    argo_app text CHECK (argo_app IS NULL OR msm_is_name(argo_app)),
    endpoint_url text CHECK (msm_single_line(endpoint_url)),
    lb_ip inet,
    port integer CHECK (port BETWEEN 1 AND 65535),
    protocol text CHECK (msm_single_line(protocol)),
    repo_url text CHECK (msm_single_line(repo_url)),
    status text CHECK (msm_single_line(status)),
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX service_host_idx ON service (host_id);

CREATE TABLE event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint REFERENCES host (id) ON DELETE CASCADE,
    at_text text CHECK (msm_single_line(at_text)),
    at timestamptz,
    kind text NOT NULL CHECK (msm_single_line(kind)),
    action text CHECK (msm_single_line(action)),
    detail jsonb NOT NULL DEFAULT '{}',
    task text CHECK (msm_single_line(task)),
    source text CHECK (msm_single_line(source)),
    ord integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX event_host_idx ON event (host_id);

-- ------------------------------------------------------------------------------------------- trigger wiring

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['entity_type', 'host_group', 'host', 'host_alias', 'network_interface',
        'access_method', 'ssh_host_option', 'artifact_entry', 'artifact_text', 'vault_row', 'doc_link',
        'hardware', 'os_info', 'storage_volume', 'service', 'event'] LOOP
        EXECUTE format('CREATE TRIGGER msm_touch BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION msm_touch()', t);
    END LOOP;
END $$;

CREATE TRIGGER msm_name_namespace BEFORE INSERT OR UPDATE OF alias ON host_alias
    FOR EACH ROW EXECUTE FUNCTION msm_name_namespace();
CREATE TRIGGER msm_name_namespace BEFORE INSERT OR UPDATE OF name ON host
    FOR EACH ROW EXECUTE FUNCTION msm_name_namespace();

-- Non-fact columns per table (must match tests/factories.py NON_FACT).
CREATE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON hardware
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('host_id');
CREATE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON os_info
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('host_id');
CREATE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON network_interface
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('id', 'host_id', 'is_primary', 'ord');
CREATE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON storage_volume
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('id', 'host_id', 'ord');
-- service.kind is a classification (FK to entity_type ON UPDATE CASCADE), not a fact: a renamed entity type
-- must cascade without a new source (B3 rework).
-- T11: host_id is the row's link (like host_id of every other fact table), not a sourced fact.
CREATE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON service
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('id', 'name', 'kind', 'host_id');
