# Server Groups

Synthetic overview of the example home lab (test fixture).

## cluster

Example cluster nodes.

| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-alpha-server | 192.0.2.10 | svcuser | ssh key, sudo | control node, active |
| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |

### mr-alpha-server

- **CPU:** example-cpu-1
- **MAC:** 00:00:5e:00:53:10

### mr-gamma-nas

- **MAC:** 00:00:5e:00:53:30
- Storage export for the example cluster.

## compute

Example compute nodes.

| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-beta-server | 192.0.2.20 | svcuser | ssh key, sudo | LLM inference, active |
| mr-delta-server | 192.0.2.21 (DHCP, hostname `delta-box`) | svcuser (example administrators) | password | LLM fallback, idle |

### mr-beta-server

- **MAC:** 00:00:5e:00:53:20

### mr-delta-server

- **MAC:** 00:00:5e:00:53:21

## media

Example media devices. HARD: media only.

| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-epsilon-device | 192.0.2.40 (wlx1 Wi-Fi, DHCP, hostname `epsilon-box`) | svcuser | ssh key, sudo | media player |
| mr-zeta-device | 192.0.2.41 (eth0) | - (ADB, no user) | ADB key `/opt/example/adb/example-key`, port 5555 (example) | media stick |

### mr-epsilon-device

- **MAC:** 00:00:5e:00:53:40

### mr-zeta-device

- **MAC:** 00:00:5e:00:53:41

## lab

Example lab hosts.

| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-eta-device | 192.0.2.50 (wlan7, hostname `eta-box`) = eta-box, lab container host | svcuser | ssh key, sudo | lab container host |

### mr-eta-device

- **MAC:** 00:00:5e:00:53:50

## spare

No hosts yet.

| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|

## Notes

Free notes section that belongs to no group.
