# Running OpenROS-Rust in Docker

A minimal container runtime for `openrosd` with the same management protocols as
the appliance image: WinBox 4, WebFig (HTTP/HTTPS), RouterOS API, and native
Dropbear SSH. The container runs the static `openrosd` binary from source and
keeps all persistent state under `/rw`.

> **Container scope:** This image is tested as a containerized OpenROS-Rust
> instance for **VPN server and lab use**. It is not a full replacement for a
> router with dedicated WAN/LAN ports; see [Container scope and
> limitations](#container-scope-and-limitations).

## Container scope and limitations

The container shares the host kernel and network namespace controls with the
host. It can create nftables rules, qdiscs, bridges, VLANs, and WireGuard
interfaces, but it cannot load kernel modules or manage physical NICs directly.

- **VPN server / lab use is the supported container use case.** WireGuard and
  other TUN-based features require `NET_ADMIN`, `NET_RAW`, and `/dev/net/tun`.
- **WAN/LAN router duties stay on the host.** PPPoE, physical WAN/LAN port
  handling, host routing/NAT, and interface discovery depend on the host kernel
  and host networking; do not assume the container replaces an edge router.
- **Optional appliance daemons are not bundled.** FRR, BIRD 3, strongSwan,
  accel-ppp, `crun`, and the optional `.orospkg` package set are only available
  if you add their binaries to the image.
- **Persistent state is only under `/rw`.** Back up that directory before
  upgrades or container replacement.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build: static `openrosd` (musl) + Debian slim runtime |
| `docker-compose.yml` | Example compose file with capabilities, ports, `/rw` volume, and healthcheck |
| `entrypoint.sh` | Creates `/rw` layout, persistent Dropbear host keys, TLS cert, and starts Dropbear |
| `openrosd-ssh-shell` | RouterOS CLI wrapper used as the login shell for OpenROS users |

## Prerequisites

- Linux host with Docker and Docker Compose v2
- `NET_ADMIN` and `NET_RAW` capabilities
- `/dev/net/tun` for WireGuard and other TUN-based features (`sudo modprobe tun`)
- Host kernel with `nftables` and `tc` support

## Build

From the repository root:

```sh
docker build -f contrib/docker/Dockerfile -t openros-rust:local .
```

Or with Compose from this directory:

```sh
cd contrib/docker
docker compose build
```

`RUST_IMAGE` can be overridden with `--build-arg RUST_IMAGE=<tag>` to pin a different Rust builder image.

The Dockerfile selects the Rust target from BuildKit's `TARGETARCH` (BuildKit
is required; legacy `DOCKER_BUILDKIT=0` builds are not supported):

| Target architecture | Rust target |
|---|---|
| `amd64` | `x86_64-unknown-linux-musl` |
| `arm64` | `aarch64-unknown-linux-musl` |

Build natively on the target host (recommended):

```sh
# On an amd64 or arm64 host; the resulting image matches the host architecture.
docker build -f contrib/docker/Dockerfile -t openros-rust:local .
```

For a multi-architecture build with Buildx, use a builder that can execute both
architectures (for example with QEMU emulation installed) or build separately on
native amd64 and arm64 hosts:

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -f contrib/docker/Dockerfile \
  -t <registry>/openros-rust:<tag> \
  --push .
```

The runtime stage uses `debian:bookworm-slim`, which is available for both
`linux/amd64` and `linux/arm64`.

### Tested configurations

| Platform | Host / runtime | Verified |
|---|---|---|
| `linux/amd64` | Linux x86_64, Docker 29.8.1 | native build, container run, healthcheck, CLI, WireGuard interface creation, backup save |
| `linux/arm64` | Armbian 26.8.3 trixie, Docker 29.7.2, Compose v5.5.0 | native build, container run, healthcheck, WebFig HTTP 200, CLI, WireGuard interface creation, backup save |

These checks cover the container runtime and VPN-server/lab scope described
above; they do not claim WAN/LAN router parity.

## Run

```sh
cd contrib/docker
docker compose up -d
docker compose logs -f openros
docker compose ps
```

The example binds management ports to `127.0.0.1` by default. Use an SSH
tunnel, a reverse proxy, or a trusted management network address to reach
WebFig/WinBox/API/SSH; never publish those ports publicly before setting an
admin password. If you change a port in `/ip service`, update the matching
mapping in `docker-compose.yml`. Publish only the WireGuard UDP port needed for
the tunnel.

Persistent state is stored in `./rw` on the host:

```text
rw/
├── etc/openros/       # config.json, TLS certificates, authorized_keys
├── etc/dropbear/      # SSH host keys
├── files/             # RouterOS /file storage
├── packages/          # optional .orospkg packages
└── upgrade/           # package update staging
```

Back up the `rw/` directory before upgrading or replacing the container.

## Recommended container deployment

- **Keep the default bridge network.** Use `network_mode: host` only for
  isolated labs where you accept that the container shares the host network
  stack and host port conflicts.
- **Publish only the ports you use.** Keep management ports (`22`, `80`, `443`,
  `8291`, `8728`, `8729`) bound to `127.0.0.1` or a management VLAN/address, and
  publish the WireGuard UDP port only on the interface that terminates the
  tunnel. Never expose WinBox/API/WebFig/SSH publicly before setting an admin
  password and restricting access.
- **Run as a VPN server behind a host firewall.** Enable `net.ipv4.ip_forward=1`
  on the host, add host forwarding/NAT rules for the tunnel subnet, and map only
  the required UDP port to the container. Verify host firewall rules before
  exposing the tunnel.
- **Use a dedicated `/rw` directory** with restrictive permissions (`0700`) and
  include it in backups. For disaster recovery on a replacement VPS, create a
  portable backup with `password=` rather than relying only on the container's
  DeviceKey.
- **Pin the image tag** (and digest when deploying from a registry), set
  restart/resource/logging limits in Compose, and keep the container's clock and
  DNS settings aligned with the host.
- **Do not mount the Docker socket or host root filesystem** into the
  container. Add capabilities only when a feature needs them.

## First login and security

The container has no default password. `admin` starts with a blank password,
but OpenROS rejects blank passwords on network protocols (WebFig, WinBox, API,
SSH) and only accepts them on the local console. Bootstrap the password through
the local CLI over the container's IPC socket:

```sh
docker compose exec openros openrosd cli
# then: /user set admin password=<new-password>
```

After setting a password, use WebFig/WinBox or SSH as `admin`. Dropbear is
started by the entrypoint and is reconciled by `openrosd` when `/ip service ssh`
is changed; its port is controlled by `/ip service ssh` (default `22`). Root
SSH login is always rejected (`-w`).

Environment options supported by `entrypoint.sh`:

| Variable | Default | Meaning |
|---|---|---|
| `OPENROS_ENABLE_SSH` | `1` | Start Dropbear SSH inside the container |

Persistent state must be mounted at `/rw`; `openrosd` reads its config, keys,
and marker files from that fixed path.

## Container hardening

The example `docker-compose.yml` applies these defaults:

- `security_opt: no-new-privileges:true`.
- `cap_drop: ALL` followed by only `NET_ADMIN`, `NET_RAW`, `NET_BIND_SERVICE`,
  `CHOWN`, `SETGID`, and `SETUID`. The latter three are required by the
  entrypoint and Dropbear when OpenROS switches to the account shell; add any
  other capability only when a feature explicitly needs it.
- Writable container root filesystem (do **not** add `read_only: true`): the
  daemon updates `/etc/passwd`, `/etc/shadow`, and `/etc/resolv.conf` when
  accounts or DNS settings change. The image pre-creates `/etc/dropbear` as a
  symlink to `/rw/etc/dropbear` and adds `/bin/openrosd-ssh-shell` to
  `/etc/shells`, while `/run` and `/tmp` remain writable tmpfs mounts.
- Management ports bound to `127.0.0.1`; publish the WireGuard UDP port only
  when needed.
- `pids_limit`, `mem_limit`, `cpus`, and bounded `json-file` logging to limit
  resource and disk exhaustion.
- `init: true` and a healthcheck over the container IPC socket.

Run OpenROS as root inside the container (nftables, netlink, Dropbear, and the
entrypoint's ownership changes need it), but do not mount the Docker socket,
host root filesystem, or unrelated host paths into the container. Pin the image
tag or digest in production, back up `/rw`, and rotate credentials after any
suspected exposure. If you enable WebFig HTTPS or API TLS, terminate it with
valid certificates rather than disabling verification.

## Capabilities and networking

Unlike a VM, the container shares the host kernel. It can create nftables
rules, qdiscs, bridges, VLANs, and WireGuard interfaces through the kernel, but
cannot load kernel modules or manage host physical NICs.

For routed networks, enable IP forwarding on the host and allow the container's
network namespace to reach the interfaces you intend to route. Adding
`network_mode: host` is possible for lab use but removes network isolation and
requires extra care with host ports; the default compose file uses a bridge
network.

## Included and not included

The runtime image includes `openrosd`, `nftables`, `iproute2` (`ip`/`tc`),
`dropbear`, `wireguard-tools`, `curl`, `openssl`, and basic network utilities.

The full appliance image also bundles optional daemons and extra tools that are
not installed here by default: FRR, BIRD 3, strongSwan, accel-ppp, `crun`, and
the optional `.orospkg` package set. Those features remain available only if
their binaries are added to the image; the core CLI, WinBox, WebFig, firewall,
queues, WireGuard, and DNS features run without them.

## Shutdown

Compose sets `init: true` so PID 1 forwards `SIGTERM` to `openrosd`. Without an
init process, `openrosd serve` does not install a signal handler and `docker stop`
would wait for the grace period before `SIGKILL`.

## Healthcheck

`docker-compose.yml` checks the daemon over its IPC socket:

```sh
docker compose exec openros openrosd exec "/system identity print"
```

The container is healthy when that command exits successfully.
