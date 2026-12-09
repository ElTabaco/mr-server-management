# Server Groups

Synthetic overview of the example home lab (test fixture).

## cluster

Example cluster nodes.

<!-- msm:begin group=cluster sha256=306d512c7248b9dc8571fd63e1da87122d5aa67d0991be50fb22390a260d59ed -->
| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-alpha-server | 192.0.2.10 | svcuser | ssh key, sudo | control node, active |
| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |
<!-- msm:end group=cluster -->

### mr-alpha-server

- **CPU:** example-cpu-1
- **MAC:** 00:00:5e:00:53:10

### mr-gamma-nas

- **MAC:** 00:00:5e:00:53:30
- Storage export for the example cluster.

## compute

Example compute nodes.

<!-- msm:begin group=compute sha256=9ca98e2eed6e954490c90fe830cefc852abe97bb0864009b2206f0eae0b2449a -->
| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-beta-server | 192.0.2.20 | svcuser | ssh key, sudo | LLM inference, active |
| mr-delta-server | 192.0.2.21 (DHCP, hostname `delta-box`) | svcuser (example administrators) | password | LLM fallback, idle |
<!-- msm:end group=compute -->

### mr-beta-server

- **MAC:** 00:00:5e:00:53:20

### mr-delta-server

- **MAC:** 00:00:5e:00:53:21

## media

Example media devices. HARD: media only.

<!-- msm:begin group=media sha256=cda6234cb1dc8059e464a03fea629c294169fd34d6eb9f0970b03ab97cdd7e58 -->
| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-epsilon-device | 192.0.2.40 (wlx1 Wi-Fi, DHCP, hostname `epsilon-box`) | svcuser | ssh key, sudo | media player |
| mr-zeta-device | 192.0.2.41 (eth0) | - (ADB, no user) | ADB key `/opt/example/adb/example-key`, port 5555 (example) | media stick |
<!-- msm:end group=media -->

### mr-epsilon-device

- **MAC:** 00:00:5e:00:53:40

### mr-zeta-device

- **MAC:** 00:00:5e:00:53:41

## lab

Example lab hosts.

<!-- msm:begin group=lab sha256=ff39e7c640f4238d1add8a8bd2facf1cc197703922bd731fa1cf7b0c625b2299 -->
| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
| mr-eta-device | 192.0.2.50 (wlan7, hostname `eta-box`) = eta-box, lab container host | svcuser | ssh key, sudo | lab container host |
<!-- msm:end group=lab -->

### mr-eta-device

- **MAC:** 00:00:5e:00:53:50

## spare

No hosts yet.

<!-- msm:begin group=spare sha256=3395691d0626168cd7b093f25f7887d9b4e805655914388b70ae7c3c6bd6a13b -->
| Host | IP | User | Access | Role/Status |
|---|---|---|---|---|
<!-- msm:end group=spare -->

## Notes

Free notes section that belongs to no group.
