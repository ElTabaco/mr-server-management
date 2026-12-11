-- 0007_reporting_os (P2-D9, release 0.2.1): the view reporting.os for the one-table Grafana page.
--
-- One row per host (host, group_name, os_name, os_version, kernel, arch) from os_info; LEFT JOIN, so a host
-- without an os_info row appears with NULLs. SELECT granted to msm_grafana only (msm_app reads reporting.gaps
-- alone). Append-only: no table, constraint or existing view changes; built-in functions only (0004).
-- Apply it ONLY through msm_api.migrate (the API image's migrate initContainer) after a fresh backup; there is
-- no down migration (docs/deploy-runbook.md). A second run by hand changes nothing (OR REPLACE, same grant).

CREATE OR REPLACE VIEW reporting.os AS
SELECT h.name AS host, g.name AS group_name, os.os_name, os.os_version, os.kernel, os.arch
FROM host h
JOIN host_group g ON g.id = h.group_id
LEFT JOIN os_info os ON os.host_id = h.id;

GRANT SELECT ON reporting.os TO msm_grafana;
