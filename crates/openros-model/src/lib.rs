//! Typed RouterOS-compatible data model, menu registry, and 7.24.8 schema loader.

pub mod schema;

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Typed property value matching RouterOS 7.x semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Ip(IpAddr),
    Cidr { addr: IpAddr, prefix: u8 },
    List(Vec<String>),
}

impl Value {
    pub fn parse_bool(raw: &str) -> Option<bool> {
        match raw.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" | "on" => Some(true),
            "no" | "false" | "0" | "off" => Some(false),
            _ => None,
        }
    }

    pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
        let (ip_s, pfx_s) = raw.split_once('/')?;
        let addr = IpAddr::from_str(ip_s).ok()?;
        let prefix: u8 = pfx_s.parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix <= max {
            Some((addr, prefix))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Str(s) => write!(f, "{s}"),
            Value::Int(n) => write!(f, "{n}"),
            Value::Bool(b) => write!(f, "{}", if *b { "yes" } else { "no" }),
            Value::Ip(ip) => write!(f, "{ip}"),
            Value::Cidr { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Value::List(items) => write!(f, "{}", items.join(",")),
        }
    }
}

/// A single row/item in a RouterOS menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub flags: String,
    pub fields: BTreeMap<String, Value>,
}

impl Item {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            flags: String::new(),
            fields: BTreeMap::new(),
        }
    }

    pub fn with_flags(mut self, flags: impl Into<String>) -> Self {
        self.flags = flags.into();
        self
    }

    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.fields.insert(key.into(), value);
        self
    }

    pub fn get_display(&self, key: &str) -> String {
        self.fields
            .get(key)
            .map(ToString::to_string)
            .unwrap_or_default()
    }
}

/// Menu metadata used for path resolution, completion, and table rendering.
#[derive(Debug, Clone)]
pub struct MenuSpec {
    pub path: &'static str,
    pub singleton: bool,
    pub columns: &'static [&'static str],
    pub verbs: &'static [&'static str],
    pub description: &'static str,
}

/// Core RouterOS 7.x menu definitions for the MVP.
pub const MENUS: &[MenuSpec] = &[
    MenuSpec {
        path: "system/identity",
        singleton: true,
        columns: &["name"],
        verbs: &["print", "set", "export"],
        description: "Router host identity",
    },
    MenuSpec {
        path: "system/resource",
        singleton: true,
        columns: &[
            "version",
            "kernel",
            "architecture",
            "uptime",
            "free-memory",
            "total-memory",
            "cpu-count",
        ],
        verbs: &["print"],
        description: "Hardware and kernel resource status",
    },
    MenuSpec {
        path: "system/clock",
        singleton: true,
        columns: &[
            "time",
            "date",
            "time-zone-autodetect",
            "time-zone-name",
            "gmt-offset",
            "dst-active",
        ],
        verbs: &["print", "set", "export"],
        description: "System date, time, and IANA timezone",
    },
    MenuSpec {
        path: "system/clock/time-zone",
        singleton: false,
        columns: &["name", "gmt-offset"],
        verbs: &["print"],
        description: "Available IANA timezones",
    },
    MenuSpec {
        path: "system/ntp/server",
        singleton: true,
        columns: &["enabled", "broadcast", "multicast", "manycast", "vrf"],
        verbs: &["print", "set", "export"],
        description: "Native RFC 4330 NTP server (UDP 123)",
    },
    MenuSpec {
        path: "system/note",
        singleton: true,
        columns: &["show-at-login", "show-at-cli-login", "note"],
        verbs: &["print", "set", "export"],
        description: "Editable login banner and MOTD",
    },
    MenuSpec {
        path: "system/license",
        singleton: true,
        columns: &[
            "software-id",
            "license",
            "product",
            "version",
            "upstream-reference",
            "license-file",
            "third-party-notices",
        ],
        verbs: &["print", "export"],
        description: "OpenROS-Rust MIT license and installation ID",
    },
    MenuSpec {
        path: "system/logging",
        singleton: false,
        columns: &["topics", "prefix", "action", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Logging rules mapping topics to actions",
    },
    MenuSpec {
        path: "system/logging/action",
        singleton: false,
        columns: &[
            "name",
            "target",
            "memory-lines",
            "remote",
            "remote-port",
            "comment",
        ],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "Logging targets (memory, disk, echo, remote syslog, script)",
    },
    MenuSpec {
        path: "system/watchdog",
        singleton: true,
        columns: &[
            "watchdog-timer",
            "watch-address",
            "ping-start-after-boot",
            "ping-timeout",
            "automatic-supout",
        ],
        verbs: &["print", "set", "export"],
        description: "Hardware/software watchdog and ping auto-reboot monitor",
    },
    MenuSpec {
        path: "system/health",
        singleton: false,
        columns: &["name", "value", "type"],
        verbs: &["print"],
        description: "Hardware thermal, fan, and voltage sensors (hwmon/thermal)",
    },
    MenuSpec {
        path: "system/i2c",
        singleton: false,
        columns: &["bus", "device", "type", "name", "devices"],
        verbs: &["print", "scan", "get", "set", "dump", "m2-power"],
        description: "Linux I2C / SMBus bus discovery, scanning, register read/write, dumps, and M.2 slot power (pure Rust i2cdev)",
    },
    MenuSpec {
        path: "system/routerboard",
        singleton: true,
        columns: &[
            "model",
            "arch",
            "board-identifier",
            "serial-number",
            "mac-base",
            "firmware-version",
            "flash-size",
            "firmware-partition",
            "poe-out",
            "usb-power",
        ],
        verbs: &["print", "poe-out", "usb-power-reset"],
        description: "MikroTik RouterBOARD hardware metadata, 16 MB SPI NOR MTD layout, ETH2 PoE-Out, and USB power reset",
    },
    MenuSpec {
        path: "system/resource/cpu",
        singleton: false,
        columns: &["cpu", "load", "irq", "disk"],
        verbs: &["print"],
        description: "Per-core CPU utilization",
    },
    MenuSpec {
        path: "system/resource/pci",
        singleton: false,
        columns: &["device", "vendor", "name", "irq"],
        verbs: &["print"],
        description: "PCI hardware devices",
    },
    MenuSpec {
        path: "system/resource/usb",
        singleton: false,
        columns: &["device", "vendor", "name", "speed"],
        verbs: &["print"],
        description: "USB hardware devices",
    },
    MenuSpec {
        path: "system/resource/irq",
        singleton: false,
        columns: &["irq", "users", "cpu", "count"],
        verbs: &["print"],
        description: "Kernel interrupt counters",
    },
    MenuSpec {
        path: "system/sup-output",
        singleton: true,
        columns: &["name"],
        verbs: &["run"],
        description: "Generate diagnostic support bundle in /rw/files",
    },
    MenuSpec {
        path: "snmp",
        singleton: true,
        columns: &[
            "enabled",
            "contact",
            "location",
            "engine-id",
            "trap-target",
            "trap-community",
            "trap-version",
        ],
        verbs: &["print", "set", "export"],
        description: "Native SNMPv2c agent settings (UDP 161)",
    },
    MenuSpec {
        path: "snmp/community",
        singleton: false,
        columns: &[
            "name",
            "addresses",
            "security",
            "read-access",
            "write-access",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "SNMP community strings and access control",
    },
    MenuSpec {
        path: "certificate",
        singleton: false,
        columns: &[
            "name",
            "common-name",
            "key-size",
            "days-valid",
            "ca",
            "trusted",
            "fingerprint",
        ],
        verbs: &[
            "print",
            "add",
            "sign",
            "remove",
            "export-certificate",
            "import",
            "find",
            "export",
        ],
        description: "X.509 PKI certificate store (CA & leaf signing, PEM export/import)",
    },
    MenuSpec {
        path: "user/ssh-keys",
        singleton: false,
        columns: &["user", "key-owner", "bits", "key-type", "key"],
        verbs: &["print", "add", "remove", "import", "find"],
        description: "Authorized SSH public keys (synced to Dropbear)",
    },
    MenuSpec {
        path: "user/active",
        singleton: false,
        columns: &["name", "via", "address", "when"],
        verbs: &["print"],
        description: "Active administrative sessions (CLI/SSH/WinBox/WebFig)",
    },
    MenuSpec {
        path: "tool/netwatch",
        singleton: false,
        columns: &[
            "name",
            "host",
            "type",
            "port",
            "interval",
            "timeout",
            "status",
            "since",
            "done-tests",
            "failed-tests",
            "up-script",
            "down-script",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Active ICMP/TCP/HTTP/DNS host reachability monitor with up/down scripts",
    },
    MenuSpec {
        path: "tool/sniffer",
        singleton: true,
        columns: &[
            "interface",
            "file-name",
            "filter-ip-address",
            "filter-port",
            "filter-mac-protocol",
            "running",
        ],
        verbs: &["print", "set", "start", "stop"],
        description: "Packet sniffer capture to .pcap",
    },
    MenuSpec {
        path: "tool/fetch",
        singleton: true,
        columns: &["url", "dst-path", "mode"],
        verbs: &["run"],
        description: "Download or fetch files via HTTP/HTTPS into /rw/files",
    },
    MenuSpec {
        path: "tool/wol",
        singleton: true,
        columns: &["mac", "interface"],
        verbs: &["run"],
        description: "Send Wake-on-LAN magic packet",
    },
    MenuSpec {
        path: "tool/ip-scan",
        singleton: true,
        columns: &["address-range", "interface", "duration"],
        verbs: &["run"],
        description: "Scan subnet for active IPv4 hosts",
    },
    MenuSpec {
        path: "tool/profile",
        singleton: true,
        columns: &["name", "pid", "cpu"],
        verbs: &["run", "print"],
        description: "Live per-process CPU profiler from /proc",
    },
    MenuSpec {
        path: "tool/graphing",
        singleton: true,
        columns: &["store-every", "page-refresh"],
        verbs: &["print", "set"],
        description: "Interface & resource traffic graphing settings",
    },
    MenuSpec {
        path: "tool/graphing/interface",
        singleton: false,
        columns: &["interface", "allow-address", "store-on-disk", "disabled"],
        verbs: &["print", "add", "remove", "find"],
        description: "Interfaces tracked by traffic graphing",
    },
    MenuSpec {
        path: "tool/e-mail",
        singleton: true,
        columns: &["server", "port", "from", "user", "tls"],
        verbs: &["print", "set", "send"],
        description: "SMTP email client settings and send command",
    },
    MenuSpec {
        path: "tool/bandwidth-test",
        singleton: true,
        columns: &["address", "protocol", "duration"],
        verbs: &["run"],
        description: "TCP/UDP throughput test",
    },
    MenuSpec {
        path: "system/ntp/client",
        singleton: true,
        columns: &[
            "enabled",
            "mode",
            "servers",
            "status",
            "synced-server",
            "system-offset",
        ],
        verbs: &["print", "set", "export"],
        description: "SNTP/NTP network time synchronization client",
    },
    MenuSpec {
        path: "system/reboot",
        singleton: true,
        columns: &[],
        verbs: &["run"],
        description: "Reboot the router",
    },
    MenuSpec {
        path: "system/restart",
        singleton: true,
        columns: &[],
        verbs: &["run"],
        description: "Reboot the router (alias for /system reboot)",
    },
    MenuSpec {
        path: "system/shutdown",
        singleton: true,
        columns: &[],
        verbs: &["run"],
        description: "Power off the router",
    },
    MenuSpec {
        path: "disk",
        singleton: false,
        columns: &[
            "slot",
            "device",
            "type",
            "model",
            "size",
            "fs",
            "label",
            "mount-point",
        ],
        verbs: &["print"],
        description: "Detected storage block devices (/dev/vda, /dev/sda, /dev/nvme*)",
    },
    MenuSpec {
        path: "system/reset-configuration",
        singleton: true,
        columns: &[],
        verbs: &["run"],
        description: "Reset router configuration to factory defaults",
    },
    MenuSpec {
        path: "system/install",
        singleton: true,
        columns: &["disk", "status"],
        verbs: &["run", "print"],
        description: "Initialize persistent storage disk (OPENROS-DATA ext4) and sync config",
    },
    MenuSpec {
        path: "system/package",
        singleton: false,
        columns: &[
            "name",
            "version",
            "build-time",
            "size",
            "scheduled",
            "disabled",
        ],
        verbs: &[
            "print",
            "enable",
            "disable",
            "uninstall",
            "unschedule",
            "downgrade",
            "apply-changes",
            "find",
        ],
        description: "Installed base and modular extra packages (.orospkg)",
    },
    MenuSpec {
        path: "system/package/update",
        singleton: true,
        columns: &["channel", "installed-version", "latest-version", "status"],
        verbs: &["print", "set", "check-for-updates", "download", "install"],
        description: "Online and staged package upgrade manager",
    },
    MenuSpec {
        path: "tool/proxy-lb",
        singleton: true,
        columns: &["enabled", "maxconn", "mode", "status", "config-file"],
        verbs: &["print", "set", "apply", "reload", "status"],
        description: "HAProxy L4/L7 reverse proxy & load balancer settings",
    },
    MenuSpec {
        path: "tool/proxy-lb/frontend",
        singleton: false,
        columns: &[
            "name",
            "bind-address",
            "bind-port",
            "mode",
            "default-backend",
            "disabled",
            "comment",
        ],
        verbs: &["print", "add", "set", "remove", "enable", "disable", "find"],
        description: "HAProxy load balancer frontends",
    },
    MenuSpec {
        path: "tool/proxy-lb/backend",
        singleton: false,
        columns: &[
            "name", "mode", "balance", "servers", "check", "disabled", "comment",
        ],
        verbs: &["print", "add", "set", "remove", "enable", "disable", "find"],
        description: "HAProxy load balancer backend server pools",
    },
    MenuSpec {
        path: "log",
        singleton: false,
        columns: &["time", "topics", "message"],
        verbs: &["print"],
        description: "System and router event log",
    },
    MenuSpec {
        path: "file",
        singleton: false,
        columns: &["name", "type", "size"],
        verbs: &["print", "remove", "find"],
        description: "Local router file storage (/rw/files)",
    },
    MenuSpec {
        path: "interface",
        singleton: false,
        columns: &["name", "type", "mtu", "mac-address", "disabled"],
        verbs: &["print", "enable", "disable", "set", "find", "export"],
        description: "Network interfaces",
    },
    MenuSpec {
        path: "interface/ethernet",
        singleton: false,
        columns: &["name", "mtu", "mac-address", "disabled"],
        verbs: &[
            "print", "enable", "disable", "set", "find", "export", "monitor",
        ],
        description: "Physical Ethernet ports",
    },
    MenuSpec {
        path: "interface/lte",
        singleton: false,
        columns: &[
            "name",
            "model",
            "vid-pid",
            "generation",
            "driver",
            "netdev",
            "control-port",
            "apn-profile",
            "running",
            "disabled",
        ],
        verbs: &[
            "print",
            "monitor",
            "set",
            "enable",
            "disable",
            "fcc-unlock",
            "m2-power-on",
        ],
        description: "4G/5G WWAN cellular modems (Sierra EM7430, Dell DW5821e, QMI/MBIM/PCIe MHI)",
    },
    MenuSpec {
        path: "interface/lte/apn",
        singleton: false,
        columns: &[
            "name",
            "apn",
            "ip-type",
            "authentication",
            "use-peer-dns",
            "add-default-route",
        ],
        verbs: &["print", "add", "set", "remove"],
        description: "4G/5G LTE APN profiles",
    },
    MenuSpec {
        path: "interface/tailscale",
        singleton: true,
        columns: &[
            "enabled",
            "mode",
            "hostname",
            "login-server",
            "advertise-exit-node",
            "use-exit-node",
            "advertise-routes",
            "state",
            "ipv4",
            "dns-name",
        ],
        verbs: &[
            "print", "set", "monitor", "up", "down", "logout", "enable", "disable",
        ],
        description: "Tailscale Connector (Exit Node, public Funnel / tailnet Serve, Subnet Router, Headscale)",
    },
    MenuSpec {
        path: "interface/tailscale/funnel",
        singleton: false,
        columns: &[
            "name", "funnel", "protocol", "port", "path", "target", "disabled", "comment",
        ],
        verbs: &["print", "add", "set", "remove", "enable", "disable"],
        description: "Tailscale Funnel (public internet) and Serve (tailnet-only) ingress rules",
    },
    MenuSpec {
        path: "interface/bridge",
        singleton: false,
        columns: &[
            "name",
            "mtu",
            "protocol-mode",
            "vlan-filtering",
            "pvid",
            "frame-types",
            "ingress-filtering",
            "igmp-snooping",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Layer-2 software bridges",
    },
    MenuSpec {
        path: "interface/bridge/port",
        singleton: false,
        columns: &[
            "bridge",
            "interface",
            "pvid",
            "frame-types",
            "ingress-filtering",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Bridge member ports",
    },
    MenuSpec {
        path: "interface/bridge/vlan",
        singleton: false,
        columns: &[
            "bridge", "vlan-ids", "tagged", "untagged", "disabled", "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Bridge VLAN filtering table (802.1Q)",
    },
    MenuSpec {
        path: "interface/bridge/host",
        singleton: false,
        columns: &["mac-address", "on-interface", "bridge", "vid", "dynamic"],
        verbs: &["print"],
        description: "Live bridge forwarding database (FDB)",
    },
    MenuSpec {
        path: "interface/bridge/mdb",
        singleton: false,
        columns: &["bridge", "group", "ports", "vid"],
        verbs: &["print"],
        description: "Live bridge multicast database (IGMP/MLD snooping)",
    },
    MenuSpec {
        path: "interface/bridge/filter",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "in-interface",
            "mac-protocol",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Layer-2 bridge firewall filter rules (nftables bridge family)",
    },
    MenuSpec {
        path: "interface/bridge/nat",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "in-interface",
            "out-interface",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Layer-2 bridge NAT rules",
    },
    MenuSpec {
        path: "interface/vlan",
        singleton: false,
        columns: &["name", "interface", "vlan-id", "mtu", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "802.1Q VLAN interfaces",
    },
    MenuSpec {
        path: "interface/list",
        singleton: false,
        columns: &["name", "include", "exclude", "comment"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "Interface lists for firewall matching",
    },
    MenuSpec {
        path: "interface/list/member",
        singleton: false,
        columns: &["list", "interface", "comment"],
        verbs: &["print", "add", "remove", "find", "export"],
        description: "Interface list members",
    },
    MenuSpec {
        path: "interface/eoip",
        singleton: false,
        columns: &[
            "name",
            "local-address",
            "remote-address",
            "tunnel-id",
            "keepalive",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Ethernet over IP (EoIP / EoIPv6) tunnels",
    },
    MenuSpec {
        path: "interface/gre",
        singleton: false,
        columns: &[
            "name",
            "local-address",
            "remote-address",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Generic Routing Encapsulation (GRE) tunnels",
    },
    MenuSpec {
        path: "interface/ipip",
        singleton: false,
        columns: &[
            "name",
            "local-address",
            "remote-address",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IP-in-IP (IPIP) tunnels",
    },
    MenuSpec {
        path: "interface/6to4",
        singleton: false,
        columns: &[
            "name",
            "local-address",
            "remote-address",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "6to4 / SIT IPv6-in-IPv4 tunnels",
    },
    MenuSpec {
        path: "interface/vxlan",
        singleton: false,
        columns: &[
            "name",
            "vni",
            "port",
            "local-address",
            "remote-address",
            "interface",
            "mtu",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "VXLAN Layer-2 overlay tunnels (Linux kernel vxlan)",
    },
    MenuSpec {
        path: "interface/bonding",
        singleton: false,
        columns: &["name", "slaves", "mode", "mtu", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Link aggregation / bonding interfaces (802.3ad, active-backup)",
    },
    MenuSpec {
        path: "interface/vrrp",
        singleton: false,
        columns: &[
            "name",
            "interface",
            "vrid",
            "priority",
            "interval",
            "preemption-mode",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Virtual Router Redundancy Protocol (VRRP) interfaces",
    },
    MenuSpec {
        path: "interface/macvlan",
        singleton: false,
        columns: &["name", "interface", "mode", "mtu", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "MACVLAN virtual interfaces",
    },
    MenuSpec {
        path: "interface/veth",
        singleton: false,
        columns: &["name", "address", "gateway", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Virtual Ethernet pair (veth) interfaces",
    },
    MenuSpec {
        path: "system/scheduler",
        singleton: false,
        columns: &[
            "name",
            "interval",
            "on-event",
            "run-count",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Scheduled task runner",
    },
    MenuSpec {
        path: "system/script",
        singleton: false,
        columns: &["name", "source", "run-count", "comment"],
        verbs: &["print", "add", "set", "remove", "run", "find", "export"],
        description: "RouterOS automation scripts",
    },
    MenuSpec {
        path: "system/backup",
        singleton: true,
        columns: &["name"],
        verbs: &["save", "load", "verify"],
        description: "Encrypted binary router configuration backups",
    },
    MenuSpec {
        path: "user",
        singleton: false,
        columns: &["name", "group", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Router management users",
    },
    MenuSpec {
        path: "user/group",
        singleton: false,
        columns: &["name", "policy", "comment"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "User RBAC policy groups",
    },
    MenuSpec {
        path: "routing/bgp/connection",
        singleton: false,
        columns: &[
            "name",
            "local-as",
            "remote-as",
            "remote-address",
            "router-id",
            "input-filter",
            "output-filter",
            "use-bfd",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "BGP peering connections (FRR bgpd)",
    },
    MenuSpec {
        path: "routing/ospf/instance",
        singleton: false,
        columns: &["name", "router-id", "redistribute-static", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "OSPF routing instances (FRR ospfd)",
    },
    MenuSpec {
        path: "routing/ospf/area",
        singleton: false,
        columns: &["name", "area-id", "instance", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "OSPF areas (FRR ospfd)",
    },
    MenuSpec {
        path: "routing/ospf/interface-template",
        singleton: false,
        columns: &["area", "networks", "interfaces", "passive", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "OSPF interface templates (FRR ospfd)",
    },
    MenuSpec {
        path: "routing/filter/rule",
        singleton: false,
        columns: &["chain", "prefix", "action", "local-pref", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Routing filter chains (FRR route-map)",
    },
    MenuSpec {
        path: "routing/bfd/configuration",
        singleton: false,
        columns: &["interfaces", "min-tx", "min-rx", "multiplier", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Bidirectional Forwarding Detection (FRR bfdd)",
    },
    MenuSpec {
        path: "routing/table",
        singleton: false,
        columns: &["name", "fib", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Policy routing tables",
    },
    MenuSpec {
        path: "routing/rule",
        singleton: false,
        columns: &[
            "src-address",
            "dst-address",
            "interface",
            "action",
            "table",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Policy-based routing rules (ip rule)",
    },
    MenuSpec {
        path: "mpls/ldp",
        singleton: false,
        columns: &["lsr-id", "transport-addresses", "interfaces", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "MPLS Label Distribution Protocol (FRR ldpd)",
    },
    MenuSpec {
        path: "interface/wireguard",
        singleton: false,
        columns: &["name", "listen-port", "public-key", "mtu", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "WireGuard VPN interfaces",
    },
    MenuSpec {
        path: "interface/wireguard/peers",
        singleton: false,
        columns: &[
            "interface",
            "public-key",
            "allowed-address",
            "endpoint-address",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "WireGuard VPN peers",
    },
    MenuSpec {
        path: "ip/ipsec/peer",
        singleton: false,
        columns: &[
            "name",
            "address",
            "local-address",
            "profile",
            "exchange-mode",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPsec peers (strongSwan/swanctl)",
    },
    MenuSpec {
        path: "ip/ipsec/identity",
        singleton: false,
        columns: &["peer", "auth-method", "secret", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPsec peer identities & PSK secrets (strongSwan)",
    },
    MenuSpec {
        path: "ip/ipsec/policy",
        singleton: false,
        columns: &["peer", "src-address", "dst-address", "proposal", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPsec traffic selector policies (strongSwan)",
    },
    MenuSpec {
        path: "ip/ipsec/policy/group",
        singleton: false,
        columns: &["name"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "IPsec policy template groups",
    },
    MenuSpec {
        path: "ip/ipsec/mode-config",
        singleton: false,
        columns: &["name", "responder", "address", "address-prefix-length"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "IPsec IKEv2 mode configurations",
    },
    MenuSpec {
        path: "ip/ipsec/key",
        singleton: false,
        columns: &["name", "key-size"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "IPsec RSA keys",
    },
    MenuSpec {
        path: "ip/ipsec/settings",
        singleton: true,
        columns: &["xauth-use-radius", "accounting", "interim-update"],
        verbs: &["print", "set", "export"],
        description: "IPsec user & RADIUS settings",
    },
    MenuSpec {
        path: "ip/ipsec/profile",
        singleton: false,
        columns: &["name", "enc-algorithm", "hash-algorithm", "dh-group"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "IPsec IKEv2 security profiles",
    },
    MenuSpec {
        path: "ip/ipsec/proposal",
        singleton: false,
        columns: &["name", "enc-algorithms", "auth-algorithms", "pfs-group"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "IPsec ESP phase-2 proposals",
    },
    MenuSpec {
        path: "ip/ipsec/active-peers",
        singleton: false,
        columns: &["id", "state", "local-address", "remote-address"],
        verbs: &["print"],
        description: "Active IPsec IKEv2 peer sessions (swanctl)",
    },
    MenuSpec {
        path: "ip/ipsec/installed-sa",
        singleton: false,
        columns: &[
            "spi",
            "state",
            "src-address",
            "dst-address",
            "enc-algorithm",
        ],
        verbs: &["print"],
        description: "Installed kernel IPsec XFRM security associations",
    },
    MenuSpec {
        path: "interface/pppoe-client",
        singleton: false,
        columns: &[
            "name",
            "interface",
            "user",
            "profile",
            "add-default-route",
            "use-peer-dns",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "PPPoE WAN client interfaces (pppd + rp-pppoe)",
    },
    MenuSpec {
        path: "interface/pppoe-server/server",
        singleton: false,
        columns: &[
            "service-name",
            "interface",
            "default-profile",
            "max-mtu",
            "max-mru",
            "authentication",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "PPPoE concentrator server instances",
    },
    MenuSpec {
        path: "interface/pppoe-server",
        singleton: false,
        columns: &["name", "user", "service", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static PPPoE server user bindings",
    },
    MenuSpec {
        path: "interface/pptp-server/server",
        singleton: true,
        columns: &[
            "enabled",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
        ],
        verbs: &["print", "set", "export"],
        description: "PPTP VPN server settings (TCP 1723 + GRE)",
    },
    MenuSpec {
        path: "interface/pptp-server",
        singleton: false,
        columns: &["name", "user", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static PPTP server user bindings",
    },
    MenuSpec {
        path: "interface/pptp-client",
        singleton: false,
        columns: &["name", "connect-to", "user", "profile", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "PPTP VPN client interfaces",
    },
    MenuSpec {
        path: "interface/l2tp-server/server",
        singleton: true,
        columns: &[
            "enabled",
            "protocol",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "use-ipsec",
            "ipsec-secret",
            "one-session-per-host",
        ],
        verbs: &["print", "set", "export"],
        description: "L2TP VPN server settings (UDP 1701 + optional IPsec)",
    },
    MenuSpec {
        path: "interface/l2tp-server/l2tp-secret",
        singleton: false,
        columns: &["address", "secret", "comment"],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "Per-subnet L2TP shared secrets",
    },
    MenuSpec {
        path: "interface/l2tp-server",
        singleton: false,
        columns: &["name", "user", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static L2TP server user bindings",
    },
    MenuSpec {
        path: "interface/l2tp-client",
        singleton: false,
        columns: &[
            "name",
            "connect-to",
            "user",
            "profile",
            "use-ipsec",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "L2TP VPN client interfaces",
    },
    MenuSpec {
        path: "interface/sstp-server/server",
        singleton: true,
        columns: &[
            "enabled",
            "port",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "certificate",
            "tls-version",
            "verify-client-certificate",
            "pfs",
            "ciphers",
        ],
        verbs: &["print", "set", "export"],
        description: "SSTP VPN server settings (TLS/MS-SSTP)",
    },
    MenuSpec {
        path: "interface/sstp-server",
        singleton: false,
        columns: &["name", "user", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static SSTP server user bindings",
    },
    MenuSpec {
        path: "interface/sstp-client",
        singleton: false,
        columns: &["name", "connect-to", "port", "user", "profile", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "SSTP VPN client interfaces",
    },
    MenuSpec {
        path: "interface/ovpn-server/server",
        singleton: false,
        columns: &[
            "name",
            "port",
            "mode",
            "protocol",
            "netmask",
            "default-profile",
            "certificate",
            "cipher",
            "auth",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "OpenVPN server instances (TCP/UDP)",
    },
    MenuSpec {
        path: "interface/ovpn-server",
        singleton: false,
        columns: &["name", "user", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static OpenVPN server user bindings",
    },
    MenuSpec {
        path: "interface/ovpn-client",
        singleton: false,
        columns: &[
            "name",
            "connect-to",
            "port",
            "protocol",
            "user",
            "profile",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "OpenVPN client interfaces",
    },
    MenuSpec {
        path: "ppp/active",
        singleton: false,
        columns: &[
            "name",
            "service",
            "caller-id",
            "encoding",
            "address",
            "uptime",
        ],
        verbs: &["print", "remove"],
        description: "Active PPP / VPN sessions",
    },
    MenuSpec {
        path: "ppp/aaa",
        singleton: true,
        columns: &["use-radius", "accounting", "interim-update"],
        verbs: &["print", "set", "export"],
        description: "PPP authentication & accounting (RADIUS/local)",
    },
    MenuSpec {
        path: "ppp/secret",
        singleton: false,
        columns: &[
            "name",
            "service",
            "profile",
            "local-address",
            "remote-address",
            "caller-id",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "PPP / VPN user secrets (SSTP, L2TP, PPTP, OVPN, PPPoE)",
    },
    MenuSpec {
        path: "ppp/profile",
        singleton: false,
        columns: &[
            "name",
            "local-address",
            "remote-address",
            "dns-server",
            "use-encryption",
            "rate-limit",
            "only-one",
            "default",
            "comment",
        ],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "PPP connection profiles (built-in default & default-encryption)",
    },
    MenuSpec {
        path: "ip/service",
        singleton: false,
        columns: &["name", "port", "address", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "export",
        ],
        description: "Management services (api, api-ssl, winbox, www, ssh)",
    },
    MenuSpec {
        path: "queue/simple",
        singleton: false,
        columns: &[
            "name",
            "target",
            "max-limit",
            "priority",
            "queue",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "move", "remove", "enable", "disable", "comment", "find",
            "export",
        ],
        description: "Simple traffic shaping queues (Linux tc)",
    },
    MenuSpec {
        path: "queue/tree",
        singleton: false,
        columns: &[
            "name",
            "parent",
            "packet-mark",
            "max-limit",
            "priority",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Hierarchical queue trees (Linux tc HTB)",
    },
    MenuSpec {
        path: "queue/type",
        singleton: false,
        columns: &["name", "kind"],
        verbs: &["print", "add", "set", "remove", "find", "export"],
        description: "Queue discipline types (CAKE, FQ-CoDel, SFQ, PCQ)",
    },
    MenuSpec {
        path: "tool/ping",
        singleton: true,
        columns: &["host", "size", "ttl", "time"],
        verbs: &["run"],
        description: "Send ICMP echo requests to a host",
    },
    MenuSpec {
        path: "tool/traceroute",
        singleton: true,
        columns: &["hop", "address", "rtt"],
        verbs: &["run"],
        description: "Trace IP packet route to a destination host",
    },
    MenuSpec {
        path: "tool/torch",
        singleton: true,
        columns: &["src-address", "dst-address", "protocol", "tx", "rx"],
        verbs: &["print"],
        description: "Live per-flow traffic monitor (eBPF/XDP)",
    },
    MenuSpec {
        path: "tool/traffic-monitor",
        singleton: false,
        columns: &["name", "interface", "threshold", "trigger", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Interface traffic threshold monitor",
    },
    MenuSpec {
        path: "ip/address",
        singleton: false,
        columns: &["address", "network", "interface", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv4 interface addresses",
    },
    MenuSpec {
        path: "ip/route",
        singleton: false,
        columns: &[
            "dst-address",
            "gateway",
            "distance",
            "scope",
            "target-scope",
            "check-gateway",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv4 static routing table",
    },
    MenuSpec {
        path: "ip/arp",
        singleton: false,
        columns: &["address", "mac-address", "interface", "comment"],
        verbs: &["print", "add", "remove", "find", "export"],
        description: "IPv4 ARP table",
    },
    MenuSpec {
        path: "ip/vrf",
        singleton: false,
        columns: &["name", "interfaces", "table", "comment"],
        verbs: &["print", "add", "remove", "find", "export"],
        description: "Virtual Routing and Forwarding instances",
    },
    MenuSpec {
        path: "ip/settings",
        singleton: true,
        columns: &["ip-forward", "rp-filter", "tcp-syncookies"],
        verbs: &["print", "set", "export"],
        description: "Kernel IPv4 forwarding and sysctl settings",
    },
    MenuSpec {
        path: "ip/neighbor",
        singleton: false,
        columns: &[
            "interface",
            "address",
            "mac-address",
            "identity",
            "platform",
            "version",
        ],
        verbs: &["print"],
        description: "Live MNDP/LLDP discovered network neighbors",
    },
    MenuSpec {
        path: "ip/neighbor/discovery-settings",
        singleton: true,
        columns: &["discover-interface-list", "protocol"],
        verbs: &["print", "set", "export"],
        description: "Neighbor discovery interface list & protocol settings",
    },
    MenuSpec {
        path: "ipv6/settings",
        singleton: true,
        columns: &["forward", "accept-router-advertisements", "disable-ipv6"],
        verbs: &["print", "set", "export"],
        description: "Kernel IPv6 forwarding and sysctl settings",
    },
    MenuSpec {
        path: "ipv6/neighbor",
        singleton: false,
        columns: &["address", "interface", "mac-address", "status"],
        verbs: &["print"],
        description: "Live IPv6 Neighbor Discovery (NDP) cache",
    },
    MenuSpec {
        path: "ipv6/nd",
        singleton: false,
        columns: &[
            "interface",
            "ra-interval",
            "managed-address-configuration",
            "other-configuration",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "find", "export",
        ],
        description: "IPv6 Neighbor Discovery / Router Advertisement interfaces",
    },
    MenuSpec {
        path: "ipv6/nd/prefix",
        singleton: false,
        columns: &["interface", "prefix", "autonomous", "on-link", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "find", "export",
        ],
        description: "IPv6 Router Advertisement prefixes",
    },
    MenuSpec {
        path: "ipv6/pool",
        singleton: false,
        columns: &["name", "prefix", "prefix-length", "comment"],
        verbs: &["print", "add", "remove", "find", "export"],
        description: "IPv6 prefix delegation pools",
    },
    MenuSpec {
        path: "ipv6/dhcp-client",
        singleton: false,
        columns: &["interface", "request", "pool-name", "status", "disabled"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "find", "export",
        ],
        description: "DHCPv6 client (IA_NA / IA_PD prefix delegation)",
    },
    MenuSpec {
        path: "ipv6/dhcp-server",
        singleton: false,
        columns: &[
            "name",
            "interface",
            "address-pool",
            "lease-time",
            "disabled",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "find", "export",
        ],
        description: "Native Rust DHCPv6 server (UDP 547)",
    },
    MenuSpec {
        path: "ipv6/firewall/filter",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-port",
            "in-interface",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv6 firewall filter rules (nftables)",
    },
    MenuSpec {
        path: "ipv6/firewall/nat",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "out-interface",
            "to-addresses",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv6 firewall NAT rules (nftables ip6)",
    },
    MenuSpec {
        path: "ipv6/firewall/mangle",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv6 firewall mangle rules (nftables)",
    },
    MenuSpec {
        path: "ipv6/firewall/raw",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv6 firewall raw rules (nftables)",
    },
    MenuSpec {
        path: "ipv6/firewall/address-list",
        singleton: false,
        columns: &["list", "address", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv6 firewall address lists (nftables ip6 sets)",
    },
    MenuSpec {
        path: "ipv6/address",
        singleton: false,
        columns: &["address", "interface", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "find", "export",
        ],
        description: "IPv6 interface addresses",
    },
    MenuSpec {
        path: "ipv6/route",
        singleton: false,
        columns: &["dst-address", "gateway", "distance", "disabled", "comment"],
        verbs: &[
            "print", "add", "remove", "enable", "disable", "find", "export",
        ],
        description: "IPv6 static routing table",
    },
    MenuSpec {
        path: "ip/firewall/filter",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-port",
            "in-interface",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "move", "find",
            "export",
        ],
        description: "IPv4 firewall filter rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/nat",
        singleton: false,
        columns: &[
            "chain",
            "action",
            "out-interface",
            "to-addresses",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "move", "find",
            "export",
        ],
        description: "IPv4 firewall NAT rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/mangle",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "move", "find",
            "export",
        ],
        description: "IPv4 firewall mangle rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/raw",
        singleton: false,
        columns: &["chain", "action", "protocol", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "move", "find",
            "export",
        ],
        description: "IPv4 firewall raw rules (nftables)",
    },
    MenuSpec {
        path: "ip/firewall/cgnat-pba",
        singleton: false,
        columns: &[
            "name",
            "private-pool",
            "public-pool",
            "public-pool-mode",
            "drain-public-ips",
            "proxy-arp",
            "out-interface",
            "port-start",
            "port-end",
            "block-size",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Carrier-Grade NAT Deterministic Port Block Allocation (PBA) profiles",
    },
    MenuSpec {
        path: "ip/firewall/address-list",
        singleton: false,
        columns: &["list", "address", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv4 firewall address lists (nftables sets)",
    },
    MenuSpec {
        path: "ip/firewall/layer7-protocol",
        singleton: false,
        columns: &["name", "regexp", "comment"],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "Firewall Layer7 protocol regex matchers",
    },
    MenuSpec {
        path: "tool/romon",
        singleton: true,
        columns: &["enabled", "id", "secrets", "current-id"],
        verbs: &["print", "get", "set", "reset", "export"],
        description: "RoMON (Router Management Overlay Network) settings",
    },
    MenuSpec {
        path: "tool/romon/port",
        singleton: false,
        columns: &[
            "interface",
            "forbid",
            "cost",
            "secrets",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "RoMON L2 port rules (EtherType 0x88BF)",
    },
    MenuSpec {
        path: "ip/firewall/connection",
        singleton: false,
        columns: &["protocol", "src-address", "dst-address", "state", "timeout"],
        verbs: &["print"],
        description: "Live kernel Netfilter connection tracking table",
    },
    MenuSpec {
        path: "ip/pool",
        singleton: false,
        columns: &["name", "ranges", "next-pool", "comment"],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "IPv4 address pools (DHCP & PPP/VPN)",
    },
    MenuSpec {
        path: "ip/pool/used",
        singleton: false,
        columns: &[
            "pool",
            "address",
            "owner",
            "info",
            "service",
            "interface",
            "user",
            "mac-address",
            "conflict",
        ],
        verbs: &["print"],
        description: "Active IPv4 addresses allocated from IP pools",
    },
    MenuSpec {
        path: "ip/pool/inventory",
        singleton: false,
        columns: &[
            "pool",
            "total",
            "used",
            "free",
            "available",
            "conflicts",
            "free-ranges",
        ],
        verbs: &["print"],
        description: "Per-pool IPv4 inventory: total, used, free, conflicts, free ranges",
    },
    MenuSpec {
        path: "ip/dhcp-client",
        singleton: false,
        columns: &["interface", "status", "address", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "renew", "release", "comment",
            "find", "export",
        ],
        description: "IPv4 DHCP clients",
    },
    MenuSpec {
        path: "ip/dhcp-server",
        singleton: false,
        columns: &[
            "name",
            "interface",
            "address-pool",
            "lease-time",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv4 DHCP servers (native DHCPv4)",
    },
    MenuSpec {
        path: "ip/dhcp-server/network",
        singleton: false,
        columns: &["address", "gateway", "dns-server", "domain", "comment"],
        verbs: &["print", "add", "set", "remove", "comment", "find", "export"],
        description: "IPv4 DHCP server networks",
    },
    MenuSpec {
        path: "ip/dhcp-server/lease",
        singleton: false,
        columns: &["address", "mac-address", "server", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "IPv4 DHCP static leases",
    },
    MenuSpec {
        path: "ip/dns",
        singleton: true,
        columns: &["servers", "allow-remote-requests"],
        verbs: &["print", "set", "export"],
        description: "DNS resolver and forwarder settings",
    },
    MenuSpec {
        path: "ip/dns/static",
        singleton: false,
        columns: &["name", "address", "type", "disabled", "comment"],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Static DNS host records",
    },
    MenuSpec {
        path: "ip/dns/cache",
        singleton: false,
        columns: &["name", "type", "data", "ttl", "static"],
        verbs: &["print", "flush"],
        description: "Live DNS resolver cache entries",
    },
    MenuSpec {
        path: "ip/dns/adlist",
        singleton: false,
        columns: &[
            "url",
            "file",
            "ssl-verify",
            "match-count",
            "name-count",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "reload", "comment", "find",
            "export",
        ],
        description: "DNS adblock/sinkhole domain lists",
    },
    MenuSpec {
        path: "ip/dns/forwarders",
        singleton: false,
        columns: &[
            "name",
            "dns-servers",
            "doh-servers",
            "verify-doh-certificate",
            "disabled",
            "comment",
        ],
        verbs: &[
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ],
        description: "Named upstream DNS forwarders",
    },
    MenuSpec {
        path: "safe-mode",
        singleton: true,
        columns: &["active", "owner"],
        verbs: &["print", "take", "release", "rollback"],
        description: "Transactional configuration Safe Mode",
    },
];

/// Resolve an unambiguous prefix against candidate names (RouterOS style).
/// Example: `resolve_prefix("pr", &["print", "ping"])` -> `Err(ambiguous)`
/// Example: `resolve_prefix("add", &["address", "arp"])` -> `Ok("address")`
pub fn resolve_prefix<'a>(token: &str, candidates: &[&'a str]) -> Result<&'a str, String> {
    if let Some(&exact) = candidates.iter().find(|&&c| c == token) {
        return Ok(exact);
    }
    let matches: Vec<&'a str> = candidates
        .iter()
        .copied()
        .filter(|c| c.starts_with(token))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("unknown token '{token}'")),
        _ => Err(format!(
            "ambiguous token '{token}' (matches: {})",
            matches.join(", ")
        )),
    }
}

pub fn find_menu(path: &str) -> Option<&'static MenuSpec> {
    MENUS.iter().find(|m| m.path == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bool_and_cidr() {
        assert_eq!(Value::parse_bool("yes"), Some(true));
        assert_eq!(Value::parse_bool("NO"), Some(false));
        assert_eq!(Value::parse_bool("1"), Some(true));
        assert_eq!(Value::parse_bool("off"), Some(false));
        assert_eq!(Value::parse_bool("maybe"), None);

        let (ip, pfx) = Value::parse_cidr("192.168.88.1/24").unwrap();
        assert_eq!(ip.to_string(), "192.168.88.1");
        assert_eq!(pfx, 24);
        assert!(Value::parse_cidr("192.168.88.1/33").is_none());

        let (ip6, pfx6) = Value::parse_cidr("2001:db8::1/64").unwrap();
        assert_eq!(ip6.to_string(), "2001:db8::1");
        assert_eq!(pfx6, 64);
        assert!(Value::parse_cidr("2001:db8::1/129").is_none());
    }

    #[test]
    fn resolves_unambiguous_prefixes() {
        let cands = ["address", "arp", "firewall"];
        assert_eq!(resolve_prefix("add", &cands).unwrap(), "address");
        assert_eq!(resolve_prefix("f", &cands).unwrap(), "firewall");
        assert_eq!(resolve_prefix("arp", &cands).unwrap(), "arp");
        assert!(resolve_prefix("a", &cands).is_err());
        assert!(resolve_prefix("zzz", &cands).is_err());
    }

    #[test]
    fn item_and_value_display_work() {
        let item = Item::new("*1")
            .with_flags("R")
            .with_field("name", Value::Str("ether1".into()))
            .with_field("mtu", Value::Int(1500))
            .with_field("disabled", Value::Bool(false))
            .with_field("tags", Value::List(vec!["wan".into(), "uplink".into()]));

        assert_eq!(item.id, "*1");
        assert_eq!(item.flags, "R");
        assert_eq!(item.get_display("name"), "ether1");
        assert_eq!(item.get_display("mtu"), "1500");
        assert_eq!(item.get_display("disabled"), "no");
        assert_eq!(item.get_display("tags"), "wan,uplink");
        assert_eq!(item.get_display("missing"), "");
        assert!(find_menu("ip/address").is_some());
        let i2c_menu = find_menu("system/i2c").unwrap();
        assert!(i2c_menu.verbs.contains(&"m2-power"));
        let rb_menu = find_menu("system/routerboard").unwrap();
        assert!(rb_menu.verbs.contains(&"poe-out"));
        assert!(rb_menu.verbs.contains(&"usb-power-reset"));
        let lte_menu = find_menu("interface/lte").unwrap();
        assert!(lte_menu.verbs.contains(&"fcc-unlock"));
        assert!(lte_menu.verbs.contains(&"m2-power-on"));
        assert!(find_menu("interface/lte/apn").is_some());
        let ts_menu = find_menu("interface/tailscale").unwrap();
        assert!(ts_menu.verbs.contains(&"up"));
        assert!(ts_menu.verbs.contains(&"down"));
        assert!(ts_menu.verbs.contains(&"logout"));
        assert!(find_menu("interface/tailscale/funnel").is_some());
        assert!(find_menu("ip/nonexistent").is_none());
    }
}
