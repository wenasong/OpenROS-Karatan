# Tailscale Connector (Exit Node, Funnel, Subnet Router & Headscale) + WinBox 4 GUI

**OpenROS-Karatan** includes a native, zero-`unsafe` **Tailscale Connector** controller (`crates/openros-vpn/src/tailscale.rs`, `/interface tailscale` & `/interface tailscale funnel`), automatic `boot-init` replay, REST API support, and a **native WinBox 4 GUI module** (`gui/tailscale.jg.gz`, handler namespace `[148, 1..=3]`).

---

## 1. Supported Operating Modes

| Mode (`mode=`) | WinBox Enum | Behavior |
| --- | :---: | --- |
| `connector` | `0` | Standard mesh node + optional Subnet Router (`advertise-routes=`) and client Exit Node (`use-exit-node=`) |
| `exit-node` | `1` | Automatically advertises this router as a Tailscale Exit Node (`--advertise-exit-node`) and enables IPv4/IPv6 forwarding |
| `funnel` | `2` | Publishes configured `/interface tailscale funnel` rules to the public internet (`443`, `8443`, or `10000`) or tailnet-only Serve |
| `exit-node+funnel` | `3` | Combines Exit Node advertisement and public Funnel / tailnet Serve simultaneously |

Both official **Tailscale Control** (`login-server=""`) and self-hosted **Headscale** (`login-server=https://headscale.example.com`) are supported.

---

## 2. Security Design

- **Zero `unsafe` Rust**: Built under `[workspace.lints.rust] unsafe_code = "forbid"` across all 18 crates.
- **No `auth-key` in Process `argv` or Read Outputs**: `auth-key` is passed strictly via the `TS_AUTHKEY` environment variable (never visible in `/proc/<pid>/cmdline`), scrubbed from error strings, and automatically redacted across `/interface tailscale print`, `/export` (unless `show-sensitive` with `Policy::Sensitive`), REST `GET`, ROSAPI `print`, WinBox 4 `GET`, and `/log`.
- **Hardened State Directory**: `tailscaled` state is stored under `/rw/etc/openros/tailscale` (`0700`) with bounded 15-second command execution timeouts.
- **Strict Input & Funnel Port Validation**: Rejects invalid hostnames, non-HTTPS `login-server` URLs, malformed CIDRs, path traversal (`..`), CLI flag injection (leading `-`), and enforces Tailscale's allowed public Funnel ports (`443`, `8443`, `10000`) when `funnel=yes` (tailnet-only Serve with `funnel=no` allows `1..=65535`).
- **RBAC & HTTP `GET` Safety**: Read-only users (`group=read`) can inspect status/peers (`print`/`monitor`/`GET`), while all mutations (`set`, `up`, `down`, `logout`, `enable`, `disable`, and Funnel CRUD) require `Policy::Write` and return `405 Method Not Allowed` on HTTP `GET`.

---

## 3. Native WinBox 4 GUI (`Tailscale`, `[148, 1..=3]`)

When connecting with **WinBox 4**, OpenROS-Karatan automatically advertises `tailscale.jg.gz` and adds a top-level **Tailscale** menu (`icon: 37`, `prio: 145`) with 3 tabs:

1. **Connector (`[148, 1]`)**
   - Configuration fields: **Enabled**, **Mode** (`connector`, `exit-node`, `funnel`, `exit-node+funnel`), **Hostname**, **Login Server** (blank for Tailscale, or `https://...` for Headscale), **Auth Key** (masked write-only `secret` field — never echoed on GET), **Advertise Exit Node**, **Use Exit Node**, **Exit Node Allow LAN**, **Advertise Routes**, **Accept Routes**, **Accept DNS**, **SNAT Subnet Routes**, **Tailscale SSH**, and **Shields Up**.
   - Live Status block: **State**, **Tailscale IPv4**, **Tailscale IPv6**, **DNS Name**, **DERP Region**, **Auth URL**, **Exit Node Active**, and **Funnel Active**.
   - Action buttons (`doit`): **Connect** (`cmd=1`), **Disconnect** (`cmd=2`), and **Logout** (`cmd=3`).
2. **Funnel / Serve (`[148, 2]`)**
   - Full CRUD table (`Add`, `Edit`, `Enable`, `Disable`, `Remove`) for public **Funnel** (`funnel=yes`, ports `443`/`8443`/`10000`) and tailnet-only **Serve** (`funnel=no`) rules with live computed **Public URL**.
3. **Peers (`[148, 3]`, Read-Only, Auto-Refresh 3s)**
   - Live tailnet peer inventory showing **Host Name**, **DNS Name**, **Tailscale IP**, **OS**, **Online**, **Exit Node**, **Relay**, **Rx Bytes**, and **Tx Bytes**.

---

## 4. RouterOS-Style CLI & REST Usage

### Connector + Exit Node + Subnet Router

```text
# Configure Connector as Exit Node + Subnet Router (Headscale optional via login-server=https://...)
/interface tailscale set enabled=yes mode=exit-node hostname=openros-edge \
  advertise-routes=192.168.88.0/24 accept-routes=yes auth-key=tskey-auth-...

# Connect immediately (persists enabled=yes and applies Funnel rules)
/interface tailscale up

# Inspect configuration & live status (auth-key is never echoed)
/interface tailscale print
/interface tailscale monitor

# Disconnect or log out (clears stored auth-key)
/interface tailscale down
/interface tailscale logout
```

### Public Tailscale Funnel & Tailnet-Only Serve

```text
# Expose local HTTP service publicly over HTTPS on port 443 via Tailscale Funnel
/interface tailscale set mode=exit-node+funnel
/interface tailscale funnel add name=web-public funnel=yes protocol=https port=443 path=/ target=http://127.0.0.1:8080

# Expose an internal dashboard to your tailnet only (Serve: funnel=no, any port 1..=65535)
/interface tailscale funnel add name=internal-ui funnel=no protocol=https port=8443 path=/admin target=http://127.0.0.1:3000

# Inspect, toggle, or remove Funnel / Serve rules
/interface tailscale funnel print
/interface tailscale funnel disable web-public
/interface tailscale funnel remove web-public
```

### REST API

```bash
# Read-only status/config (auth-key automatically stripped)
curl -u admin: https://192.168.88.1/rest/interface/tailscale
curl -u admin: https://192.168.88.1/rest/interface/tailscale/funnel

# Mutating actions require POST/PUT/PATCH with X-OpenROS-Request: 1 (GET returns 405)
curl -X POST -u admin: -H 'X-OpenROS-Request: 1' -H 'Content-Type: application/json' \
  -d '{"command":"/interface tailscale up"}' https://192.168.88.1/rest/exec
```

---

## 5. Image Staging & `boot-init` Auto-Start

- Both `image/kernel.config` and `image/m90n-iot/kernel.config` compile `CONFIG_TUN=y` built-in for `tailscaled`.
- `image/build.sh` and `image/build-m90n-iot.sh` automatically stage `tailscale` and `tailscaled` into `/usr/sbin/` when installed on the build host.
- On every boot, `openrosd boot-init` calls `openros_engine::apply_boot_tailscale_from_tables()` after networking and VPN replay to automatically reconnect the Tailscale Connector and reapply enabled Funnel/Serve rules whenever `enabled=yes`.

---

## Related Documentation

- [README.md](../README.md) — OpenROS-Karatan overview & fork features
- [docs/USER_GUIDE.md](USER_GUIDE.md) — Panduan pengguna lengkap (Bahasa Indonesia)
- [docs/MIKROTIK_RBMAP2ND.md](MIKROTIK_RBMAP2ND.md) — MikroTik RouterBOARD mAP 2nD (`RBmAP2nD`) guide
