# Third-Party Notices

This file documents upstream open-source projects, adapted files, and design
references used by **OpenROS-Rust**.

---

## 1. OpenROS (`PawanOsman/OpenROS`)

- **Repository**: https://github.com/PawanOsman/OpenROS
- **License**: MIT License
- **Upstream Copyright**: `Copyright (c) 2026 OpenROS contributors`

### Adapted / Derived Files

The following files in this repository are adapted or compacted from
`PawanOsman/OpenROS` (v0.5) under the MIT License:

| OpenROS-Rust Path | Upstream Source (`PawanOsman/OpenROS`) | Notes |
|---|---|---|
| `tools/create-data-disk.sh` | `tools/create-data-disk.sh` | Adapted data-disk helper script; upstream SPDX/copyright header restored |
| `crates/openros-model/src/data/routeros_7248_model.json` | `rootfs/usr/local/bin/openros_model.json` | Compacted 519-menu command schema (`above`, `exported`, `menus`) |
| `crates/openros-model/src/data/routeros_7248_refusals.json` | `rootfs/usr/local/bin/openros_refusals.json` | Compacted 379-table refusal property lists |

### Reference Implementations

In addition to the adapted files above, the following Rust modules reference
`PawanOsman/OpenROS` Python implementations for protocol, wire-format, or
behavioral compatibility:

| OpenROS-Rust Path | Referenced Upstream Module |
|---|---|
| `crates/openros-daemons/src/scheduler.rs` | `openros_scheduler.py` |
| `crates/openros-daemons/src/dns_proxy.rs` | `openros_dns_proxy.py` |
| `crates/openros-daemons/src/eoip.rs` | `openros_eoip.py` |
| `crates/openros-proto-winbox/src/lib.rs` | `openros_winbox_shell_session.py` |
| `crates/openros-sys/src/linux.rs` | `openros_ports.py` / `rc.boot` |

### Verbatim MIT License Text (`PawanOsman/OpenROS`)

```text
MIT License

Copyright (c) 2026 OpenROS contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. `rust-netlink/ethtool`

- **Repository**: https://github.com/rust-netlink/ethtool
- **License**: MIT License
- **Notes**: `crates/openros-sys/src/ethtool_sfp.rs` cross-checked NLA attribute
  shapes for `ETHTOOL_MSG_MODULE_EEPROM_GET` against Linux kernel UAPI headers
  (`include/uapi/linux/ethtool_netlink.h`) and `rust-netlink/ethtool`. No code
  from `rust-netlink/ethtool` is vendored as a dependency.

---

## 3. Bundled Runtime Components, Rust Crates & GPL Source Offer

The **MIT License** in [`LICENSE`](LICENSE) covers the **OpenROS-Rust** source
code and pure-Rust binaries (`openrosd`, `openros-verify`). All workspace Rust
crates in `Cargo.lock` use permissive licenses compatible with MIT (MIT,
Apache-2.0, BSD-3-Clause, ISC, BSL-1.0, Unlicense, Unicode-3.0).

Binary appliance distributions (`ISO`, `.qcow2`, `.orospkg`) additionally bundle
independent third-party open-source packages and redistributable NIC firmware in
separate rootfs/extra-package layers, each remaining governed by its own license:

- **GPLv2 / GPLv2+ / GPLv3 Components**: Linux 7.3 LTS kernel (GPL-2.0-only),
  BusyBox (GPL-2.0-only), GRUB (GPL-3.0-or-later), `nftables`, BIRD 3, FRR,
  strongSwan, `accel-ppp`, OpenVPN, HAProxy, FreeRADIUS, `iproute2`,
  `wireguard-tools`, `xl2tpd`, `pptpd`, `pppd`, `rp-pppoe`, `qemu-ga`, etc.
- **Permissive Components**: Dropbear (MIT), OpenSSH (BSD), OpenSSL
  (Apache-2.0), `curl` (MIT-like), `tcpdump` (BSD-3-Clause), etc.
- **Redistributable NIC Firmware (`linux-firmware`)**: Chelsio, Realtek, and
  Broadcom firmware blobs fetched verbatim from the upstream `linux-firmware`
  repository (`https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git`)
  and redistributed under their respective upstream firmware licenses.

Every release embeds a complete **CycloneDX 1.5 SBOM** at
`/etc/openros/sbom.json` and publishes `sbom-<version>.cdx.json` listing exact
versions of all Rust crates and bundled components.

### Corresponding Source Offer (GPLv2 §3 / GPLv3 §6)

All build scripts and configurations used to assemble the appliance images are
publicly available in this repository (`https://github.com/dionipe/OpenROS-Rust`):
- **Linux Kernel**: Unmodified upstream tarballs from `https://cdn.kernel.org/pub/linux/kernel/v7.x/` built with `image/kernel.config` (pinned by SHA-256 in `image/build.sh`).
- **Debian Upstream Packages**: Corresponding source packages for all bundled Debian binaries are publicly available via Debian's official source repositories (`apt source <pkg>` / `https://snapshot.debian.org/`).
- If you require a direct archive of the corresponding source for any GPL-licensed binary distributed in an official OpenROS-Rust release, please open an issue at `https://github.com/dionipe/OpenROS-Rust/issues` and we will provide it promptly.

---

## 4. Trademark Notice

`MikroTik`, `RouterOS`, `WinBox`, and `WebFig` are registered trademarks of
**MikroTikls SIA**. **OpenROS-Rust** is an independent, community-driven
open-source project and is not affiliated with, endorsed by, or sponsored by
MikroTikls SIA. References to RouterOS, WinBox, or WebFig are strictly for
protocol and operational compatibility (*nominative fair use*).
