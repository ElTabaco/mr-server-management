# Population procedure (plan 1.9, A2, s3; gates G15-G17)

The initial import (G12) carries only what the five source files hold. Every other fact - hardware, OS,
interfaces, storage/exports, services/MetalLB endpoints, roles, prose details - is **population** (A2, mandatory
in Phase 2 for every host). The order is fixed:

1. **Notes first** (section 1-3): vault, skill references and the owner's intake facts, each value with the
   source it comes from. Nothing is written without a dry-run and the owner's selection.
2. **Then read-only probes** (section 4) for what the notes do not hold: host by host, each under its own
   owner unlock (G16), relocked right after. The survey script changes nothing on the host.
3. **Gap report** (section 5): whatever is still unknown goes to the owner.

## 1. What to read

| Input | Command | Source written |
|-------|---------|----------------|
| Vault file (`Projects/Server-Groups.md`): `### <host> (<free text>)` sections, bullets `- **Key:** value`, two-column key/value tables, `[[wikilinks]]` | `inventory extract-notes --vault FILE [--skills DIR] --out proposals.json` | `vault:<dir>/<file>#<host>:L<line>` |
| Skill references (`<skills>/<skill>/references/*.md`, same structure) | `--skills DIR` of `extract-notes` | `skill:<skill>/references/<file>#<host>:L<line>` |
| Free prose of the same files | the agent, by hand, into the same `msm-proposals/1` file (section 2) | `vault:...#<host>:L<line>` |
| Intake facts (what the owner stated in the intake of this project, or answers later) | the agent, by hand, into the proposals file; or `inventory set HOST key=value --source owner:<date>` | `owner:<date> <where it was said>` |
| Survey of one host (`survey/host-survey.sh`, `survey/adb-survey.sh`, run after the owner's unlock, G16) | `inventory survey-ingest HOST FILE --dry-run`, then without `--dry-run` | `survey:<host>@<UTC>` |

Group tables are import data (G12) and give no proposals. Only the first token of a `###` heading names a host,
and only when the file's tables list that host; other `###` headings are not host sections.

## 2. Proposal format and citation rules

```json
{"format": "msm-proposals/1", "proposals": [
  {"id": "n1", "host": "<name>", "field": "hardware.cpu", "value": "<text>",
   "source": "vault:Projects/Server-Groups.md#<host>:L<line>", "confidence": "high"}
]}
```

- `id`: a plain token (letters, digits, `. _ -`, at most 32). `host`: the host's name.
- `field` - exactly these are accepted (`ingest` and this list come from one tuple, `PROPOSAL_FIELDS`):
  <!-- fields:begin -->
  host facts `device_hostname`, `role`, `purpose_restriction`, `status`, `is_container_host` (true / false /
  yes / no), `notes_link`; hardware `hardware.vendor`, `hardware.model`, `hardware.cpu`, `hardware.cpu_cores`
  (physical cores), `hardware.cpu_threads` (logical CPUs), `hardware.memory_mb` (whole numbers for the last
  three), `hardware.arch`; OS `os.os_name` (the distro name only), `os.os_version`,
  `os.kernel`, `os.arch`; `interface.mac` (the primary interface); `doc_link` (a wikilink target);
  `attributes.<key>` (any other fact of the host).
  <!-- fields:end -->
- **Cite file and line** of the exact text the value comes from. Never invent a value, never combine two lines
  into one value.
- **Never copy a credential.** `extract-notes` gives no proposal for a line whose key is secret-NAMED
  (password, token, API key, ...) or whose value is secret-SHAPED; it prints `skipped N secret-looking line(s):
  L12, L40` (line numbers only). `ingest` rejects a secret-named `attributes.<key>` (`secret-named field`) and a
  secret-shaped value before anything is printed: `rejected <id>: <reason>` - never the value. The agent copies
  no such line by hand either; a secret stays in `/opt/hermes-secrets` and the inventory holds its NAME only
  (`sudo_secret_ref`).
- `confidence`: `high` = the line states the value literally; `medium` = a link or an obvious abbreviation;
  `low` = an interpretation of prose. Low-confidence proposals go to the owner's review list, never to `--select`
  without a confirmation.

### What notes cannot carry (use these instead)

| Fact (A2) | Path |
|-----------|------|
| Storage volumes and exports | the survey (`storage` / `export` lines); a value the survey cannot see is an owner gap (section 5) |
| Physical disks, filesystem sizes from notes (0.2.0) | the survey (`lsblk` / `disk` lines); for a host the survey cannot reach, a reviewed `PUT /v1/hosts/HOST/facts` body with `disks` / `storage` and a `notes` source per value citing the line (`vault:<file>#<host>:L<n>`), e.g. `{"disks": [{"size_bytes": 4000000000000, "kind": "hdd", "rotational": true, "sources": {...}}]}` - a nominal size, no device name. A notes size like `/data 8.1 G` (df) is a FILESYSTEM (`storage`), a label like `476.9 GB NVMe` (lsblk) a DISK |
| IP / ifname of a non-primary interface | the survey; or `inventory set HOST --file nics.json --source vault:...#<host>:L<n>` with the full `interfaces` list |
| Services, MetalLB endpoints | `inventory service add NAME host=HOST kind=k8s-app ... lb_ip=<address> --source vault:...#<host>:L<n>` after the owner's review (one command per service, citing the line) |

## 3. Review step (owner)

1. `inventory ingest proposals.json --dry-run` prints one line per proposal (`id host field = value (source)`)
   and the rejected ones (`rejected <id>: <reason>`). A rejected proposal blocks the whole file: fix or drop it.
2. The agent shows the owner the summary (counts per host and field, every `low` proposal verbatim).
3. The owner names the ids to write; the agent runs `inventory ingest proposals.json --select <ids>`.
4. `inventory gaps` lists what is still missing (exit 1 while gaps exist).

## 4. Read-only probes: survey ingest and conflicts

Only for what section 1-3 left open, one host at a time:

1. The owner unlocks the host for the survey task (G16); the survey runs read-only (`ssh HOST sh -s -- NAME <
   survey/host-survey.sh > FILE`, NAME = the inventory name every line is labelled with; stdout only, no sudo,
   nothing changed on the host); the host is relocked right after, before anything is ingested.
   ADB devices: `survey/adb-survey.sh SERIAL NAME > FILE`. Only files of the current scripts (`msm-survey/3`,
   0.2.0+) are ingested: a `msm-survey/2` file (0.1.1 scripts: no disks) or `msm-survey/1` file (older scripts:
   `cpu_cores` counted logical CPUs) is refused with `survey the host again` - re-survey, never edit the format
   line.
2. `inventory survey-ingest HOST FILE --dry-run` - the file is checked strictly first (size, line length, types,
   `line N: <rule>`, never a value), then the identity (P2-D7 B1, R5): the label is only the caller's word, so
   the stored primary IP must be among the addresses of the surveyed NON-virtual interfaces (each interface
   line carries all its addresses in `addrs`, IPv6 included; docker0, cni0, tailscale0 and the other virtual
   interfaces below prove nothing) and, when the host has a stored `device_hostname`, the survey's
   `device_hostname` must equal it (case-insensitive) - else `survey refused: identity not proven: <reason>`,
   exit 2, nothing written. `device_hostname` is `uname -n` on a host; on an ADB device it is `getprop
   net.hostname`, else `settings get global device_name` - store the form the script reports. Without a stored
   `device_hostname` the identity rests on the primary IP alone: `notice: identity rests on the primary IP
   only ...` names the surveyed value; store it (`device_hostname` proposal, `--source owner:<date>`) to make
   it a second proof. The plan and the conflicts are printed; nothing is written.
3. `inventory survey-ingest HOST FILE` - writes in ONE request (one API transaction: a refusal leaves nothing
   written).

- Each survey fact is compared with the stored value: absent -> written with the survey source; equal ->
  nothing; different -> `conflict <path>: stored <value> (<source kind>), survey <value>` and the stored value
  stays. Exit 1 while a conflict is open.
- Interfaces: `ip -o addr` prints ADDRESS/PREFIX - the prefix is dropped; `ip` is the first IPv4 address,
  `addrs` every address (identity proof only, never stored). Loopback (`lo`, 127.0.0.0/8),
  virtual interfaces (veth, docker, br-, virbr, cni, flannel, cali, vxlan, tunl, kube-, lxc, podman, dummy,
  tun, tap, wg, tailscale, zt, cilium, nodelocaldns, and the tunnels sit, ip6tnl, gre) and interfaces without an
  address are not ingested; they are counted in `not ingested`. A surveyed address that is the stored primary
  address sets ifname and MAC on that interface. Link addresses (P2-D7 B2): 1-20 colon-joined hex bytes are
  accepted; only a 6-byte one is a MAC; another length (e.g. IPoIB, 20 bytes) keeps the interface without a
  MAC (`non-ethernet-mac`); an all-zero address of any length (a NAS's `sit0` reports `00:00:00:00`) is no
  address; anything else (non-hex) refuses the file.
- Storage: one volume per source device - bind mounts of one filesystem (a NAS lists its app share
  directories as extra `df` lines of the same device) collapse to the device's shortest mount path (P2-D7 B3);
  pseudo filesystems such as proc, sysfs, tmpfs are skipped. `size_mb` is a positive integer or null - the
  ingest refuses 0: the script rounds the `df` KiB up to whole MiB (a filesystem below 1 MiB is 1 MiB), and a
  filesystem that reports size 0 is listed without a size (null). A storage or export line with a
  secret-shaped value is skipped and counted (`flagged-storage` / `flagged-export`) and listed as `skipped N
  line(s): L<n> (<reason>)` - the line number, never the value; look the line up in the file and remove the
  secret there. A flagged hardware or os value still refuses the file. A broadcast link address
  (`ff:ff:ff:ff:ff:ff`) is no MAC.
- Disks (P2-D8, 0.2.0): host-survey.sh prints ONE `lsblk` line - the `lsblk -J -b -d -e 1,7` document (ram and
  loop devices left out) plus the SD/MMC type of every mmcblk device - or, without lsblk, one `disk` line per
  `/sys/block` device (size in 512-byte sectors, rotational, removable, model, the transport from the device
  path). An lsblk document the ingest could not read (longer than one survey line - 16384 characters, about 140
  block devices - or with the `\xNN` escapes of an old util-linux) takes the `/sys/block` path instead (R7).
  adb-survey.sh prints the eMMC (`/sys/block/mmcblk0` size and `device/type`; only a positive sector count
  and the type `SD` / `MMC`, no disk line when neither is valid - R1) and `storage` lines of
  `/data`, `/system` and `/cache` (`df -k`, KiB; the filesystem type from `/proc/mounts`; `/system` may show as `/`
  on system-as-root devices). A device that is no physical disk (loop, ram, zram, dm-, md RAID, sr, nbd,
  mtdblock, zd (ZFS), rbd, drbd, pmem, nullb, an iSCSI LUN, mmcblk boot/RPMB, `synoboot`, a removable device
  without a size) is counted as `excluded-disk`; a disk entry with a secret-shaped value is skipped
  (`flagged-disk`), one with neither a size nor a kind (unreadable block device files) too
  (`unreadable-disk`); an mmc type other than `SD` / `MMC` is dropped and counted (`invalid-mmc-type`). kind: `nvme`, `sd` / `emmc` (mmcblk by
  its type), `usb` (removable on USB), else `hdd` / `ssd` by rotational, `unknown`. The disk list is written as
  ONE replace: a first survey sets every disk; a stored list whose values are ALL notes-sourced is replaced by
  the measured disks (`set disks = [...] (was [...])` in the dry-run, A9) when every notes disk gets a
  measured disk WITH a size - else the list stays and is ONE `conflict disks` (fewer measured disks, e.g. one
  skipped, or a disk without a size; R2), resolved only by `--prefer survey`; when a measured kind differs from
  the kind of the paired notes disk (same transport, nearest size; a USB bridge reports an SSD as rotational)
  that is a conflict and the notes kind stays unless `--prefer survey`; otherwise disks are matched by device
  name (a new device is added, a different value is a conflict, a disk the survey did not see stays). A
  survey without any disk line changes no disk (SELinux may hide them on Android).
- Hardware conventions (P2-D7): `hardware.cpu_cores` = PHYSICAL cores (lscpu sockets x cores per socket, or
  per cluster on ARM), `hardware.cpu_threads` = LOGICAL CPUs (processor lines, `nproc`); `hardware.cpu` = lscpu
  `Model name` (ARM: `Cortex-A72`, ...), else `/proc/cpuinfo` `model name`; `hardware.model` = DMI product_name,
  on LENOVO `<product_version> (<product_name>)` when product_version is a real name (`ThinkPad Omega Gen 9
  (21XX000OMG)` form), else the device-tree model (ARM boards). `os.os_name` = the distro NAME only (`Ubuntu`,
  `Kali GNU/Linux`), the version goes to `os.os_version`.
- The owner decides each conflict: keep the stored value (nothing to do); take the survey value for EVERY
  conflict of that host with `--prefer survey` (each is overwritten and re-stamped with the survey source); or
  decide per field with an `msm-proposals/1` file (one proposal per conflict, field `hardware.*` / `os.*`,
  source `survey:<host>@<at>` for a measured value or `owner:<date>` for an owner choice) and `inventory ingest
  FILE --dry-run`, then `inventory ingest FILE --select <ids>` - written with `PUT .../facts`, merged per column.
  (`inventory set` cannot do this: hardware and os are no host fields, the API answers 422.)
- Kinds the survey reports that are not table facts (services, listening ports, containers) are counted, not
  ingested; services are added with `inventory service add` after review (section 2 table).
- Host-controlled text is printed JSON-escaped; unknown kinds are counted as `unknown`, never printed.

## 5. Gap report to the owner

After each population round the agent sends the owner: the `inventory gaps` table (missing required facts per
host, values without a source, open conflicts), the open survey conflicts, the facts neither notes nor survey
could carry (section 2 table), and the hosts not surveyed yet. The owner answers with values
(`--source owner:<date>`), with a survey unlock (G16) or with "leave it open".

## 6. Rules that always hold

- Survey one host at a time: G16 unlocks it for the survey task, and the relock comes right after it.
- Read-modify-write: `survey-ingest`, `ingest` and `set` read the host, then write; a concurrent writer in
  between is not detected (the API has no host revision). Run population steps one at a time.
- `set HOST attributes.<k>=null` removes the attribute; `service set NAME key=null` clears the value and its
  source (B12-F1).
