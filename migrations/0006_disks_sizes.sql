-- 0006_disks_sizes (P2-D8, release 0.2.0): physical disks, RAM/Disk reporting and the disk/storage gap rules.
--
-- (1) NEW table disk: one row per PHYSICAL disk of a host (host-survey.sh: lsblk -J -b -d, else /sys/block;
--     adb-survey.sh: the eMMC; or an owner/notes value). storage_volume stays the mounted-filesystem record
--     (df sizes, A1). Columns: name (kernel device name, NULL for a notes row), model, size_bytes (> 0, NULL =
--     unknown), kind (ssd|hdd|nvme|sd|emmc|usb|unknown), transport (sata, nvme, usb, mmc, ...), rotational,
--     ord, attributes, sources. A device name is unique per host. Triggers as on every fact table: msm_touch,
--     msm_require_sources('id', 'host_id', 'ord') (0001) and msm_reject_secrets (0003 created those only on
--     the tables that existed then). No serial numbers are stored (privacy; secret-guard false positives).
-- (2) entity_type.required_facts grammar (msm_required_facts_ok, 0001) also takes `disk>=N` (at least N disk
--     rows) and `storage.<k>` (EVERY volume has column k or attribute k; a host without volumes is answered
--     by storage>=N). The seeded profiles 'server' and 'nas' get disk>=1 and storage.size_bytes appended
--     (A10; hardware.memory_mb was seeded by 0001 already); an owner's own entries stay.
-- (3) reporting.gaps learns both entries - SAME rules as src/msm_inventory/gaps.py (tests/test_gaps_parity.py).
-- (4) reporting.hardware (one row per host: RAM, disk and filesystem totals, the source kinds), reporting.disks
--     and reporting.storage (one row per disk / volume), SELECT granted to msm_grafana. The ram / disks / size
--     text is the SQL copy of src/msm_inventory/sizes.py (format_ram, format_disks, format_size; integer
--     arithmetic, half up), parity-tested. Views use built-in functions only (0004).
-- This migration adds NO constraint that existing rows could violate (c2-a5): the table is new and the grammar
-- is a superset. Apply it ONLY through msm_api.migrate (the API image's migrate initContainer) after a fresh
-- backup; there is no down migration (docs/deploy-runbook.md). A second run by hand changes nothing (IF NOT
-- EXISTS / OR REPLACE; the profile entries are appended only when absent).

-- ------------------------------------------------------------------------------------------- (1) disk

CREATE TABLE IF NOT EXISTS disk (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host_id bigint NOT NULL REFERENCES host (id) ON DELETE CASCADE,
    ord integer NOT NULL DEFAULT 0,
    name text CHECK (msm_single_line(name)),
    model text CHECK (msm_single_line(model)),
    size_bytes bigint CHECK (size_bytes > 0),
    kind text CHECK (kind IN ('ssd', 'hdd', 'nvme', 'sd', 'emmc', 'usb', 'unknown')),
    transport text CHECK (msm_single_line(transport)),
    rotational boolean,
    attributes jsonb NOT NULL DEFAULT '{}' CHECK (msm_attributes_ok(attributes)),
    sources jsonb NOT NULL DEFAULT '{}' CHECK (msm_sources_ok(sources)),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS disk_host_idx ON disk (host_id);
CREATE UNIQUE INDEX IF NOT EXISTS disk_host_name_key ON disk (host_id, name) WHERE name IS NOT NULL;

CREATE OR REPLACE TRIGGER msm_touch BEFORE UPDATE ON disk FOR EACH ROW EXECUTE FUNCTION msm_touch();
-- Non-fact columns (must match tests/factories.py NON_FACT).
CREATE OR REPLACE TRIGGER msm_require_sources BEFORE INSERT OR UPDATE ON disk
    FOR EACH ROW EXECUTE FUNCTION msm_require_sources('id', 'host_id', 'ord');
CREATE OR REPLACE TRIGGER msm_reject_secrets BEFORE INSERT OR UPDATE ON disk
    FOR EACH ROW EXECUTE FUNCTION msm_reject_secrets();

GRANT SELECT, INSERT, UPDATE, DELETE ON disk TO msm_app;
GRANT USAGE, SELECT ON SEQUENCE disk_id_seq TO msm_app;

-- ------------------------------------------------------------------------------------------- (2) grammar

CREATE OR REPLACE FUNCTION msm_required_facts_ok(v text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN msm_array_shape_ok(v) AND NOT EXISTS (
        SELECT 1 FROM unnest(v) AS r(fact)
        WHERE r.fact IS NULL
           OR r.fact !~ '^((hardware|os|interface|service|storage)\.[a-z][a-z0-9_]{0,63}|(storage|disk)>=[0-9]{1,3})$');

UPDATE entity_type
SET required_facts = required_facts || ARRAY(
        SELECT f.fact FROM unnest(ARRAY['disk>=1', 'storage.size_bytes']) WITH ORDINALITY AS f(fact, n)
        WHERE NOT f.fact = ANY (required_facts) ORDER BY f.n)
WHERE name IN ('server', 'nas')
  AND NOT required_facts @> ARRAY['disk>=1', 'storage.size_bytes'];

-- ------------------------------------------------------------------------------------------- (3) gaps

CREATE OR REPLACE VIEW reporting.gaps AS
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
    WHEN rf.fact LIKE 'storage.%' THEN EXISTS (
        SELECT 1 FROM storage_volume sv WHERE sv.host_id = h.id
          AND coalesce(nullif(to_jsonb(sv) -> substr(rf.fact, 9), 'null'::jsonb),
                       sv.attributes -> substr(rf.fact, 9)) IS NULL)
    WHEN rf.fact LIKE 'disk>=%' THEN
        (SELECT count(*) FROM disk d WHERE d.host_id = h.id) < substr(rf.fact, 7)::integer
    ELSE false
END;

-- ------------------------------------------------------------------------------------------- (4) reporting

-- size text of one disk / volume (sizes.format_size; '?' = no size)
CREATE OR REPLACE VIEW reporting.disks AS
SELECT h.name AS host, g.name AS group_name, d.ord, d.name, d.model, d.size_bytes,
       CASE WHEN d.size_bytes IS NULL THEN '?'
            WHEN d.size_bytes < 1000000000 THEN ((d.size_bytes + 500000) / 1000000)::text || ' MB'
            WHEN (d.size_bytes + 500000000) / 1000000000 < 1000
                THEN ((d.size_bytes + 500000000) / 1000000000)::text || ' GB'
            WHEN (d.size_bytes + 50000000000) / 100000000000 % 10 = 0
                THEN ((d.size_bytes + 50000000000) / 100000000000 / 10)::text || ' TB'
            ELSE ((d.size_bytes + 50000000000) / 100000000000 / 10)::text || '.'
                 || ((d.size_bytes + 50000000000) / 100000000000 % 10)::text || ' TB' END AS size,
       d.kind, d.transport, d.rotational,
       coalesce(d.sources -> 'size_bytes' ->> 'kind',
                (SELECT min(s.value ->> 'kind') FROM jsonb_each(d.sources) AS s)) AS source
FROM disk d
JOIN host h ON h.id = d.host_id
JOIN host_group g ON g.id = h.group_id;

CREATE OR REPLACE VIEW reporting.storage AS
SELECT h.name AS host, g.name AS group_name, sv.ord, sv.mount, sv.fs, sv.size_bytes, sv.export_rule, sv.purpose,
       coalesce(sv.sources -> 'size_bytes' ->> 'kind',
                (SELECT min(s.value ->> 'kind') FROM jsonb_each(sv.sources) AS s)) AS source
FROM storage_volume sv
JOIN host h ON h.id = sv.host_id
JOIN host_group g ON g.id = h.group_id;

-- one row per host; ram = sizes.format_ram, disks = sizes.format_disks (groups by size text, largest first)
CREATE OR REPLACE VIEW reporting.hardware AS
SELECT h.name AS host, g.name AS group_name, h.entity_type, hw.vendor, hw.model, hw.cpu, hw.cpu_cores,
       hw.cpu_threads, hw.memory_mb,
       CASE WHEN hw.memory_mb IS NULL THEN NULL
            WHEN hw.memory_mb < 1024 THEN hw.memory_mb::text || ' MiB'
            ELSE ((hw.memory_mb::bigint * 10 + 512) / 1024 / 10)::text || '.'
                 || ((hw.memory_mb::bigint * 10 + 512) / 1024 % 10)::text || ' GiB' END AS ram,
       hw.sources -> 'memory_mb' ->> 'kind' AS ram_source,
       (SELECT count(*) FROM disk d WHERE d.host_id = h.id) AS disk_count,
       (SELECT sum(d.size_bytes) FROM disk d WHERE d.host_id = h.id) AS disk_bytes,
       (SELECT string_agg(CASE WHEN x.n = 1 THEN x.size ELSE x.n::text || 'x ' || x.size END, ' + '
                          ORDER BY x.top DESC, x.size COLLATE "C")
        FROM (SELECT rd.size, count(*) AS n, max(coalesce(rd.size_bytes, -1)) AS top
              FROM reporting.disks rd WHERE rd.host = h.name
              GROUP BY rd.size) AS x) AS disks,
       (SELECT string_agg(DISTINCT s.value ->> 'kind', ', ' ORDER BY s.value ->> 'kind') FROM disk d CROSS JOIN LATERAL jsonb_each(d.sources) AS s
        WHERE d.host_id = h.id) AS disk_source,
       (SELECT count(*) FROM storage_volume sv WHERE sv.host_id = h.id) AS storage_count,
       (SELECT sum(sv.size_bytes) FROM storage_volume sv WHERE sv.host_id = h.id) AS storage_bytes,
       (SELECT string_agg(DISTINCT s.value ->> 'kind', ', ' ORDER BY s.value ->> 'kind') FROM storage_volume sv
            CROSS JOIN LATERAL jsonb_each(sv.sources) AS s
        WHERE sv.host_id = h.id) AS storage_source
FROM host h
JOIN host_group g ON g.id = h.group_id
LEFT JOIN hardware hw ON hw.host_id = h.id;

GRANT SELECT ON reporting.hardware, reporting.disks, reporting.storage TO msm_grafana;
