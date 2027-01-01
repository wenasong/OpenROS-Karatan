//! Pure-Rust 4G/5G WWAN modem discovery and control (Sierra Wireless EM7430, Dell DW5821e,
//! generic USB QMI/MBIM/NCM, and PCIe MHI/IOSM/T7XX modems).
//!
//! Keeps `#![forbid(unsafe_code)]` across the entire workspace by using safe Linux `sysfs`
//! enumeration (`/sys/bus/usb/devices`, `/sys/bus/pci/devices`, `/sys/class/net`, `/dev`) and
//! safe `std::process::Command` wrappers around `qmicli` / `mbimcli` / `ip` when installed.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Physical bus / kernel driver family hosting a WWAN modem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WwanTransport {
    Usb,
    PcieMhi,
    PcieIosm,
    PcieT7xx,
}

impl WwanTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::PcieMhi => "pcie-mhi",
            Self::PcieIosm => "pcie-iosm",
            Self::PcieT7xx => "pcie-t7xx",
        }
    }
}

impl fmt::Display for WwanTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// FCC radio unlock sequence required by certain laptop/embedded WWAN modules before RF comes online.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FccUnlockMethod {
    /// Modem powers RF online automatically without an FCC authentication handshake.
    None,
    /// Sierra Wireless QMI DMS FCC auth (`qmicli --dms-set-fcc-authentication`, with MBIM proxy fallback).
    SierraQmiDms,
    /// Foxconn/Dell SDX20/SDX55 QMI-over-MBIM FCC auth (`qmicli --device-open-mbim --dms-foxconn-set-fcc-authentication=0`).
    FoxconnQmiOverMbim,
}

impl FccUnlockMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SierraQmiDms => "sierra-qmi-dms",
            Self::FoxconnQmiOverMbim => "foxconn-qmi-over-mbim",
        }
    }
}

impl fmt::Display for FccUnlockMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static hardware profile entry for a known 4G/5G WWAN modem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModemSpec {
    pub vendor_id: u16,
    pub product_id: u16,
    pub vendor: &'static str,
    pub model: &'static str,
    pub generation: &'static str,
    pub transport: WwanTransport,
    pub preferred_driver: &'static str,
    pub fcc_unlock: FccUnlockMethod,
    pub qdl_mode: bool,
}

/// Known USB 4G/5G WWAN modem VID:PID catalog.
pub const KNOWN_USB_MODEMS: &[ModemSpec] = &[
    // --- Sierra Wireless EM7430 / EM7455 (MDM9230 Cat-6 LTE-A) ---
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x9071,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM7430 / EM7455",
        generation: "4G LTE-A Cat-6",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x9079,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM7430 / EM7455 (OEM)",
        generation: "4G LTE-A Cat-6",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x907b,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM7430",
        generation: "4G LTE-A Cat-6",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x9070,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM7430 / EM7455 (QDL)",
        generation: "4G LTE-A Cat-6",
        transport: WwanTransport::Usb,
        preferred_driver: "qcserial",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: true,
    },
    // --- Dell Wireless DW5821e / Foxconn T77W968 (SDX20 Cat-16 LTE-A) ---
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81d7,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5821e (Foxconn T77W968)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81e0,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5821e eSIM (Foxconn T77W968)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x0489,
        product_id: 0xe0b4,
        vendor: "Foxconn",
        model: "Foxconn T77W968 (Dell DW5821e)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81d8,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5821e (QDL)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "option",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: true,
    },
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81d9,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5821e (QDL)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "option",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: true,
    },
    // --- Sierra Wireless EM7565 / EM9190 / EM9191 / EM9291 ---
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x9091,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM7565",
        generation: "4G LTE-A Cat-12",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x90d2,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM9190 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x90d3,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM9191 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x90e1,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM9291 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1199,
        product_id: 0x90e3,
        vendor: "Sierra Wireless",
        model: "Sierra Wireless EM9291 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim/qmi_wwan",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    // --- Dell DW5930e / Foxconn T99W175 5G (USB mode) ---
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81e4,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5930e 5G (Foxconn T99W175)",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x413c,
        product_id: 0x81e6,
        vendor: "Dell / Foxconn",
        model: "Dell Wireless DW5930e eSIM 5G (Foxconn T99W175)",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_mbim",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    // --- Fibocom L850-GL (USB mode) ---
    ModemSpec {
        vendor_id: 0x2cb7,
        product_id: 0x0007,
        vendor: "Fibocom",
        model: "Fibocom L850-GL (USB)",
        generation: "4G LTE-A Cat-9",
        transport: WwanTransport::Usb,
        preferred_driver: "cdc_ncm/cdc_mbim",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    // --- Quectel 4G / 5G USB modems ---
    ModemSpec {
        vendor_id: 0x2c7c,
        product_id: 0x0125,
        vendor: "Quectel",
        model: "Quectel EC25",
        generation: "4G LTE Cat-4",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x2c7c,
        product_id: 0x0512,
        vendor: "Quectel",
        model: "Quectel EM12-G",
        generation: "4G LTE-A Cat-12",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x2c7c,
        product_id: 0x0620,
        vendor: "Quectel",
        model: "Quectel EM160R-GL",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x2c7c,
        product_id: 0x0800,
        vendor: "Quectel",
        model: "Quectel RM500Q-GL 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x2c7c,
        product_id: 0x0801,
        vendor: "Quectel",
        model: "Quectel RM520N-GL 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::Usb,
        preferred_driver: "qmi_wwan/cdc_mbim",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
];

/// Known PCIe 4G/5G WWAN modem VID:PID catalog (MHI, Intel IOSM, MediaTek T7XX).
pub const KNOWN_PCI_MODEMS: &[ModemSpec] = &[
    ModemSpec {
        vendor_id: 0x17cb,
        product_id: 0x0306,
        vendor: "Sierra Wireless / Qualcomm",
        model: "Sierra Wireless EM9190 / EM9191 5G (SDX55)",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x17cb,
        product_id: 0x0308,
        vendor: "Sierra Wireless / Qualcomm",
        model: "Sierra Wireless EM9291 5G (SDX62/65)",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::SierraQmiDms,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x105b,
        product_id: 0xe0b0,
        vendor: "Foxconn / Dell",
        model: "Foxconn T99W175 / Dell DW5930e 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x105b,
        product_id: 0xe0b1,
        vendor: "Foxconn / Dell",
        model: "Foxconn T99W175 / Dell DW5930e 5G",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::FoxconnQmiOverMbim,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x8086,
        product_id: 0x7360,
        vendor: "Intel / Fibocom",
        model: "Fibocom L850-GL (Intel XMM7360)",
        generation: "4G LTE-A Cat-9",
        transport: WwanTransport::PcieIosm,
        preferred_driver: "iosm",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x8086,
        product_id: 0x7560,
        vendor: "Intel / Fibocom",
        model: "Fibocom L860-GL (Intel XMM7560)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::PcieIosm,
        preferred_driver: "iosm",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x14c3,
        product_id: 0x4d75,
        vendor: "MediaTek / Fibocom",
        model: "Fibocom FM350-GL 5G (MediaTek T700)",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieT7xx,
        preferred_driver: "mtk_t7xx",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1eac,
        product_id: 0x1002,
        vendor: "Quectel",
        model: "Quectel EM160R-GL (PCIe MHI)",
        generation: "4G LTE-A Cat-16",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1eac,
        product_id: 0x1004,
        vendor: "Quectel",
        model: "Quectel RM500Q / RM520N-GL 5G (PCIe MHI)",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
    ModemSpec {
        vendor_id: 0x1eac,
        product_id: 0x1007,
        vendor: "Quectel",
        model: "Quectel RM520N-GL 5G (PCIe MHI)",
        generation: "5G NR / LTE",
        transport: WwanTransport::PcieMhi,
        preferred_driver: "mhi_pci_generic",
        fcc_unlock: FccUnlockMethod::None,
        qdl_mode: false,
    },
];

/// Look up a USB 4G/5G WWAN modem specification by `(vid, pid)`.
pub fn identify_usb_modem(vid: u16, pid: u16) -> Option<&'static ModemSpec> {
    KNOWN_USB_MODEMS
        .iter()
        .find(|m| m.vendor_id == vid && m.product_id == pid)
}

/// Look up a PCIe 4G/5G WWAN modem specification by `(vid, pid)`.
pub fn identify_pci_modem(vid: u16, pid: u16) -> Option<&'static ModemSpec> {
    KNOWN_PCI_MODEMS
        .iter()
        .find(|m| m.vendor_id == vid && m.product_id == pid)
}

/// Discovered live 4G/5G WWAN modem instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WwanModem {
    pub name: String,
    pub bus_id: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub vendor: String,
    pub model: String,
    pub generation: String,
    pub transport: WwanTransport,
    pub driver: String,
    pub netdev: Option<String>,
    pub control_port: Option<String>,
    pub at_ports: Vec<String>,
    pub fcc_unlock: FccUnlockMethod,
    pub qdl_mode: bool,
}

impl WwanModem {
    pub fn vid_pid(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor_id, self.product_id)
    }
}

/// Runtime signal / registration / link status returned by [`query_modem_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WwanStatus {
    pub netdev: Option<String>,
    pub link_up: bool,
    pub ipv4_address: Option<String>,
    pub registration: String,
    pub operator: Option<String>,
    pub access_tech: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub rsrp_dbm: Option<i32>,
    pub sinr_db: Option<String>,
    pub raw_detail: String,
}

/// APN profile configuration used by [`connect_modem`] and `/interface lte apn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LteApnConfig {
    pub name: String,
    pub apn: String,
    pub ip_type: String,
    pub auth: String,
    pub user: String,
    pub password: String,
    pub use_peer_dns: bool,
    pub add_default_route: bool,
}

impl Default for LteApnConfig {
    fn default() -> Self {
        Self {
            name: "default".into(),
            apn: "internet".into(),
            ip_type: "ipv4".into(),
            auth: "none".into(),
            user: String::new(),
            password: String::new(),
            use_peer_dns: true,
            add_default_route: true,
        }
    }
}

/// Result of running an FCC unlock sequence on a WWAN modem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FccUnlockReport {
    pub modem_model: String,
    pub control_port: String,
    pub method: FccUnlockMethod,
    pub unlocked: bool,
    pub commands_run: Vec<String>,
    pub output: String,
}

const USB_WWAN_DRIVERS: &[&str] = &[
    "qmi_wwan",
    "cdc_mbim",
    "cdc_ncm",
    "huawei_cdc_ncm",
    "sierra_net",
    "cdc_eem",
];

const PCI_WWAN_DRIVERS: &[&str] = &["mhi_pci_generic", "mhi_net", "iosm", "mtk_t7xx"];

fn parse_hex_u16(path: &Path) -> Option<u16> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u16::from_str_radix(trimmed, 16).ok()
}

fn read_driver_name(dev_dir: &Path) -> Option<String> {
    let drv_path = dev_dir.join("driver");
    if let Ok(target) = fs::read_link(&drv_path)
        && let Some(name) = target.file_name()
    {
        let s = name.to_string_lossy().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Ok(uevent) = fs::read_to_string(dev_dir.join("uevent")) {
        for line in uevent.lines() {
            if let Some(drv) = line.strip_prefix("DRIVER=") {
                let drv = drv.trim();
                if !drv.is_empty() {
                    return Some(drv.to_string());
                }
            }
        }
    }
    None
}

fn list_dir_names(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

fn is_wwan_netdev(name: &str) -> bool {
    name.starts_with("wwan") || name.starts_with("wwp") || name.starts_with("rmnet_mhi")
}

fn collect_usb_children(
    usb_root: &Path,
    bus_id: &str,
    dev_root: &Path,
) -> (Vec<String>, Option<String>, Option<String>, Vec<String>) {
    let prefix = format!("{bus_id}:");
    let mut drivers = Vec::new();
    let mut netdev = None;
    let mut control_port = None;
    let mut at_ports = Vec::new();

    for name in list_dir_names(usb_root) {
        if !name.starts_with(&prefix) {
            continue;
        }
        let iface_dir = usb_root.join(&name);
        if let Some(drv) = read_driver_name(&iface_dir)
            && !drivers.contains(&drv)
        {
            drivers.push(drv);
        }

        if netdev.is_none() {
            netdev = list_dir_names(&iface_dir.join("net")).into_iter().next();
        }

        if control_port.is_none() {
            for misc_name in list_dir_names(&iface_dir.join("usbmisc")) {
                if misc_name.starts_with("cdc-wdm") {
                    let cand = dev_root.join(&misc_name);
                    control_port = Some(cand.to_string_lossy().to_string());
                    break;
                }
            }
        }

        for child in list_dir_names(&iface_dir) {
            if child.starts_with("ttyUSB") {
                at_ports.push(dev_root.join(&child).to_string_lossy().to_string());
            } else if child == "tty" {
                for tty in list_dir_names(&iface_dir.join("tty")) {
                    if tty.starts_with("ttyACM") || tty.starts_with("ttyUSB") {
                        at_ports.push(dev_root.join(&tty).to_string_lossy().to_string());
                    }
                }
            }
        }
    }

    at_ports.sort();
    at_ports.dedup();
    (drivers, netdev, control_port, at_ports)
}

fn collect_pci_wwan_artifacts(
    pci_dir: &Path,
    dev_root: &Path,
) -> (Option<String>, Option<String>, Vec<String>) {
    let mut control_port = None;
    let mut at_ports = Vec::new();

    // Direct `<pci>/net/*`
    let mut netdev = list_dir_names(&pci_dir.join("net")).into_iter().next();

    // MHI sub-devices `<pci>/mhi*/*/net/*`
    if netdev.is_none() {
        for sub in list_dir_names(pci_dir) {
            if sub.starts_with("mhi") {
                let mhi_dir = pci_dir.join(&sub);
                for ch in list_dir_names(&mhi_dir) {
                    netdev = list_dir_names(&mhi_dir.join(&ch).join("net"))
                        .into_iter()
                        .next();
                    if netdev.is_some() {
                        break;
                    }
                }
            }
            if netdev.is_some() {
                break;
            }
        }
    }

    // WWAN subsystem `<pci>/wwan/wwan*/*`
    let wwan_root = pci_dir.join("wwan");
    for wdir_name in list_dir_names(&wwan_root) {
        let wdir = wwan_root.join(&wdir_name);
        if netdev.is_none() {
            netdev = list_dir_names(&wdir.join("net")).into_iter().next();
        }
        for port in list_dir_names(&wdir) {
            let full = dev_root.join(&port).to_string_lossy().to_string();
            if port.contains("mbim") || port.contains("qmi") {
                if control_port.is_none() || port.contains("mbim") {
                    control_port = Some(full);
                }
            } else if port.contains("at") {
                at_ports.push(full);
            }
        }
    }

    at_ports.sort();
    at_ports.dedup();
    (netdev, control_port, at_ports)
}

/// Discover all attached 4G/5G WWAN modems from live Linux `sysfs` and `/dev`.
pub fn discover_modems() -> Vec<WwanModem> {
    discover_modems_from_roots(
        Path::new("/sys/bus/usb/devices"),
        Path::new("/sys/bus/pci/devices"),
        Path::new("/sys/class/net"),
        Path::new("/dev"),
    )
}

/// Testable 4G/5G WWAN discovery scanning mock or live `usb`, `pci`, `net`, and `dev` roots.
pub fn discover_modems_from_roots(
    usb_root: &Path,
    pci_root: &Path,
    net_root: &Path,
    dev_root: &Path,
) -> Vec<WwanModem> {
    let mut modems = Vec::new();
    let mut claimed_netdevs = BTreeSet::new();

    // 1. Scan USB devices
    for entry_name in list_dir_names(usb_root) {
        if entry_name.contains(':') || entry_name.starts_with("usb") {
            continue;
        }
        let dev_dir = usb_root.join(&entry_name);
        let (Some(vid), Some(pid)) = (
            parse_hex_u16(&dev_dir.join("idVendor")),
            parse_hex_u16(&dev_dir.join("idProduct")),
        ) else {
            continue;
        };

        let spec = identify_usb_modem(vid, pid);
        let (drivers, netdev, control_port, at_ports) =
            collect_usb_children(usb_root, &entry_name, dev_root);

        let wwan_drv = drivers
            .iter()
            .find(|d| USB_WWAN_DRIVERS.contains(&d.as_str()))
            .cloned();

        if spec.is_none() && wwan_drv.is_none() {
            continue;
        }

        if let Some(ref nd) = netdev {
            claimed_netdevs.insert(nd.clone());
        }

        let driver = wwan_drv
            .or_else(|| drivers.first().cloned())
            .or_else(|| spec.map(|s| s.preferred_driver.to_string()))
            .unwrap_or_else(|| "unknown".into());

        let (vendor, model, generation, fcc_unlock, qdl_mode) = if let Some(s) = spec {
            (
                s.vendor.to_string(),
                s.model.to_string(),
                s.generation.to_string(),
                s.fcc_unlock,
                s.qdl_mode,
            )
        } else {
            let vendor = fs::read_to_string(dev_dir.join("manufacturer"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("USB 0x{vid:04x}"));
            let model = fs::read_to_string(dev_dir.join("product"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Generic USB WWAN ({vid:04x}:{pid:04x})"));
            (
                vendor,
                model,
                "4G/5G WWAN".into(),
                FccUnlockMethod::None,
                false,
            )
        };

        modems.push(WwanModem {
            name: String::new(),
            bus_id: entry_name,
            vendor_id: vid,
            product_id: pid,
            vendor,
            model,
            generation,
            transport: WwanTransport::Usb,
            driver,
            netdev,
            control_port,
            at_ports,
            fcc_unlock,
            qdl_mode,
        });
    }

    // 2. Scan PCIe devices (MHI, IOSM, MediaTek T7XX)
    for slot in list_dir_names(pci_root) {
        let pci_dir = pci_root.join(&slot);
        let (Some(vid), Some(pid)) = (
            parse_hex_u16(&pci_dir.join("vendor")),
            parse_hex_u16(&pci_dir.join("device")),
        ) else {
            continue;
        };

        let spec = identify_pci_modem(vid, pid);
        let bound_drv = read_driver_name(&pci_dir);
        let is_wwan_drv = bound_drv
            .as_deref()
            .is_some_and(|d| PCI_WWAN_DRIVERS.contains(&d));

        if spec.is_none() && !is_wwan_drv {
            continue;
        }

        let (netdev, control_port, at_ports) = collect_pci_wwan_artifacts(&pci_dir, dev_root);
        if let Some(ref nd) = netdev {
            claimed_netdevs.insert(nd.clone());
        }

        let transport = spec
            .map(|s| s.transport)
            .unwrap_or_else(|| match bound_drv.as_deref() {
                Some("iosm") => WwanTransport::PcieIosm,
                Some("mtk_t7xx") => WwanTransport::PcieT7xx,
                _ => WwanTransport::PcieMhi,
            });
        let driver = bound_drv
            .or_else(|| spec.map(|s| s.preferred_driver.to_string()))
            .unwrap_or_else(|| "unknown".into());
        let (vendor, model, generation, fcc_unlock, qdl_mode) = if let Some(s) = spec {
            (
                s.vendor.to_string(),
                s.model.to_string(),
                s.generation.to_string(),
                s.fcc_unlock,
                s.qdl_mode,
            )
        } else {
            (
                format!("PCI 0x{vid:04x}"),
                format!("Generic PCIe WWAN ({vid:04x}:{pid:04x})"),
                "4G/5G WWAN".into(),
                FccUnlockMethod::None,
                false,
            )
        };

        modems.push(WwanModem {
            name: String::new(),
            bus_id: slot,
            vendor_id: vid,
            product_id: pid,
            vendor,
            model,
            generation,
            transport,
            driver,
            netdev,
            control_port,
            at_ports,
            fcc_unlock,
            qdl_mode,
        });
    }

    // 3. Fallback: surface unclaimed `wwan*` / `wwp*` / `rmnet_mhi*` netdevs if not already matched
    for nd in list_dir_names(net_root) {
        if !is_wwan_netdev(&nd) || claimed_netdevs.contains(&nd) {
            continue;
        }
        let drv =
            read_driver_name(&net_root.join(&nd).join("device")).unwrap_or_else(|| "wwan".into());
        let transport = if nd.starts_with("rmnet_mhi") || drv.starts_with("mhi") {
            WwanTransport::PcieMhi
        } else if drv == "iosm" {
            WwanTransport::PcieIosm
        } else if drv == "mtk_t7xx" {
            WwanTransport::PcieT7xx
        } else {
            WwanTransport::Usb
        };
        modems.push(WwanModem {
            name: String::new(),
            bus_id: format!("net:{nd}"),
            vendor_id: 0,
            product_id: 0,
            vendor: "Generic".into(),
            model: format!("WWAN Network Device ({nd})"),
            generation: "4G/5G WWAN".into(),
            transport,
            driver: drv,
            netdev: Some(nd),
            control_port: None,
            at_ports: Vec::new(),
            fcc_unlock: FccUnlockMethod::None,
            qdl_mode: false,
        });
    }

    modems.sort_by(|a, b| a.transport.cmp(&b.transport).then(a.bus_id.cmp(&b.bus_id)));
    for (idx, m) in modems.iter_mut().enumerate() {
        m.name = format!("lte{}", idx + 1);
    }
    modems
}

/// Build the ordered external CLI commands required to FCC-unlock a WWAN modem.
pub fn build_fcc_unlock_commands(modem: &WwanModem) -> Vec<(String, Vec<String>)> {
    let ctrl = modem
        .control_port
        .as_deref()
        .unwrap_or("/dev/cdc-wdm0")
        .to_string();

    match modem.fcc_unlock {
        FccUnlockMethod::None => Vec::new(),
        FccUnlockMethod::SierraQmiDms => vec![
            (
                "qmicli".into(),
                vec![
                    "-d".into(),
                    ctrl.clone(),
                    "--dms-set-fcc-authentication".into(),
                ],
            ),
            (
                "qmicli".into(),
                vec![
                    "-d".into(),
                    ctrl.clone(),
                    "-p".into(),
                    "--device-open-mbim".into(),
                    "--dms-set-fcc-authentication".into(),
                ],
            ),
            (
                "qmicli".into(),
                vec!["-d".into(), ctrl, "--dms-set-operating-mode=online".into()],
            ),
        ],
        FccUnlockMethod::FoxconnQmiOverMbim => vec![
            (
                "qmicli".into(),
                vec![
                    "-d".into(),
                    ctrl.clone(),
                    "-p".into(),
                    "--device-open-mbim".into(),
                    "--dms-foxconn-set-fcc-authentication=0".into(),
                ],
            ),
            (
                "qmicli".into(),
                vec![
                    "-d".into(),
                    ctrl,
                    "-p".into(),
                    "--device-open-mbim".into(),
                    "--dms-set-operating-mode=online".into(),
                ],
            ),
        ],
    }
}

/// Default timeout for external WWAN utilities (`qmicli`, `mbimcli`, `ip`).
pub const WWAN_CMD_TIMEOUT_SECS: u64 = 15;

/// Validate an APN configuration text field (`apn`, `user`, `password`) against option/delimiter injection.
pub fn validate_apn_field(label: &str, val: &str) -> Result<(), String> {
    if val.starts_with('-') {
        return Err(format!("invalid LTE {label}: cannot start with '-'"));
    }
    if val
        .chars()
        .any(|c| matches!(c, ',' | '\'' | '"' | '\n' | '\r' | '\0'))
    {
        return Err(format!(
            "invalid LTE {label}: contains disallowed delimiter or control character"
        ));
    }
    Ok(())
}

/// Validate a WWAN control device path (`/dev/cdc-wdm<N>` or `/dev/wwan<N>(mbim|qmi)<M>`).
pub fn validate_control_port(ctrl: &str) -> Result<(), String> {
    let Some(name) = ctrl.strip_prefix("/dev/") else {
        return Err(format!(
            "invalid WWAN control port '{ctrl}' (must be under /dev/)"
        ));
    };
    if let Some(rest) = name.strip_prefix("cdc-wdm")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(());
    }
    if let Some(rest) = name.strip_prefix("wwan") {
        let digits1: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let after1 = &rest[digits1.len()..];
        let after_kind = after1
            .strip_prefix("mbim")
            .or_else(|| after1.strip_prefix("qmi"));
        if !digits1.is_empty()
            && let Some(digits2) = after_kind
            && !digits2.is_empty()
            && digits2.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(());
        }
    }
    Err(format!(
        "invalid WWAN control port '{ctrl}' (expected /dev/cdc-wdm<N> or /dev/wwan<N>(mbim|qmi)<M>)"
    ))
}

/// Validate a Linux network interface name (`1..=15` ASCII alnum/`_`/`.`/`-`, never starting with `-` or containing `..`).
pub fn validate_netdev_name(nd: &str) -> Result<(), String> {
    if nd.is_empty()
        || nd.len() > 15
        || nd.starts_with('-')
        || nd == "."
        || nd == ".."
        || nd.contains("..")
        || !nd
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(format!("invalid WWAN network interface name '{nd}'"));
    }
    Ok(())
}

/// Redact any occurrence of a non-empty secret string from diagnostic output.
pub fn redact_secret_from_text(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "********")
    }
}

/// Execute an external command with a strict wall-clock timeout to prevent wedged modems from
/// blocking callers or holding global daemon locks indefinitely.
pub fn run_command_with_timeout(
    prog: &str,
    args: &[String],
    timeout: std::time::Duration,
) -> Result<std::process::Output, std::io::Error> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("command '{prog}' timed out after {}s", timeout.as_secs()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Execute the FCC unlock sequence for a modem using `qmicli` (returns a structured report or error).
pub fn fcc_unlock_modem(modem: &WwanModem) -> Result<FccUnlockReport, String> {
    let ctrl = modem
        .control_port
        .clone()
        .unwrap_or_else(|| "/dev/cdc-wdm0".into());
    validate_control_port(&ctrl)?;

    if modem.qdl_mode {
        return Err(format!(
            "{} ({}) is in QDL firmware download mode; flash/reset firmware before FCC unlock",
            modem.model,
            modem.vid_pid()
        ));
    }

    if modem.fcc_unlock == FccUnlockMethod::None {
        return Ok(FccUnlockReport {
            modem_model: modem.model.clone(),
            control_port: ctrl,
            method: FccUnlockMethod::None,
            unlocked: true,
            commands_run: Vec::new(),
            output: "FCC unlock not required for this modem".into(),
        });
    }

    let cmds = build_fcc_unlock_commands(modem);
    let mut commands_run = Vec::new();
    let mut outputs = Vec::new();
    let mut unlocked = false;
    let timeout = std::time::Duration::from_secs(WWAN_CMD_TIMEOUT_SECS);

    for (prog, args) in cmds {
        let rendered = format!("{prog} {}", args.join(" "));
        commands_run.push(rendered.clone());
        match run_command_with_timeout(&prog, &args, timeout) {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let combined = [stdout, stderr]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                if out.status.success() {
                    unlocked = true;
                    outputs.push(format!("OK ({rendered}): {combined}"));
                } else {
                    outputs.push(format!("ERR ({rendered}): {combined}"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "required modem utility '{prog}' not found on system (install libqmi-utils / qmicli)"
                ));
            }
            Err(e) => {
                outputs.push(format!("EXEC-ERR ({rendered}): {e}"));
            }
        }
    }

    if unlocked {
        Ok(FccUnlockReport {
            modem_model: modem.model.clone(),
            control_port: ctrl,
            method: modem.fcc_unlock,
            unlocked: true,
            commands_run,
            output: outputs.join("\n"),
        })
    } else {
        Err(format!(
            "FCC unlock failed for {} on {ctrl}: {}",
            modem.model,
            outputs.join("; ")
        ))
    }
}

fn parse_first_i32_after(text: &str, marker: &str) -> Option<i32> {
    let idx = text.find(marker)?;
    let rest = &text[idx + marker.len()..];
    let tok: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit() && *c != '-')
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    tok.parse::<i32>().ok()
}

/// Query live link, IPv4, registration, and RF signal metrics for a WWAN modem (gracefully degrades
/// when `qmicli`/`mbimcli`/`ip` are unavailable or the modem is offline).
pub fn query_modem_status(modem: &WwanModem) -> WwanStatus {
    let mut link_up = false;
    let mut ipv4_address = None;
    let timeout = std::time::Duration::from_secs(WWAN_CMD_TIMEOUT_SECS);

    if let Some(ref nd) = modem.netdev
        && validate_netdev_name(nd).is_ok()
    {
        if let Ok(oper) = fs::read_to_string(format!("/sys/class/net/{nd}/operstate")) {
            link_up = oper.trim().eq_ignore_ascii_case("up");
        }
        let ip_args = vec![
            "-4".into(),
            "-o".into(),
            "addr".into(),
            "show".into(),
            "dev".into(),
            nd.clone(),
        ];
        if let Ok(out) = run_command_with_timeout("ip", &ip_args, timeout)
            && out.status.success()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = parts.iter().position(|&p| p == "inet")
                    && let Some(cidr) = parts.get(pos + 1)
                {
                    ipv4_address = Some((*cidr).to_string());
                    break;
                }
            }
        }
    }

    let mut registration = if modem.qdl_mode {
        "qdl-mode".to_string()
    } else if link_up {
        "connected".to_string()
    } else {
        "disconnected".to_string()
    };
    let mut operator = None;
    let mut access_tech = None;
    let mut rssi_dbm = None;
    let mut rsrp_dbm = None;
    let mut sinr_db = None;
    let mut details = Vec::new();

    if let Some(ref ctrl) = modem.control_port
        && validate_control_port(ctrl).is_ok()
    {
        let use_mbim = ctrl.contains("mbim") || modem.driver.contains("mbim");
        if use_mbim {
            let mbim_args = vec![
                "-d".into(),
                ctrl.clone(),
                "-p".into(),
                "--query-registration-state".into(),
            ];
            if let Ok(out) = run_command_with_timeout("mbimcli", &mbim_args, timeout)
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout).to_string();
                if txt.contains("home") || txt.contains("roaming") {
                    registration = "registered".into();
                } else if txt.contains("searching") {
                    registration = "searching".into();
                }
                for line in txt.lines() {
                    if let Some((_, val)) = line.split_once("Provider name:") {
                        let v = val.trim().trim_matches('\'');
                        if !v.is_empty() && v != "unknown" {
                            operator = Some(v.to_string());
                        }
                    } else if let Some((_, val)) = line.split_once("Available data classes:") {
                        let v = val.trim().trim_matches('\'');
                        if !v.is_empty() {
                            access_tech = Some(v.to_string());
                        }
                    }
                }
                details.push(txt.trim().to_string());
            }
        } else {
            let qmi_args = vec![
                "-d".into(),
                ctrl.clone(),
                "--nas-get-signal-strength".into(),
            ];
            if let Ok(out) = run_command_with_timeout("qmicli", &qmi_args, timeout)
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout).to_string();
                rssi_dbm = parse_first_i32_after(&txt, "RSSI:");
                rsrp_dbm = parse_first_i32_after(&txt, "RSRP:");
                if let Some(sinr) = parse_first_i32_after(&txt, "SINR") {
                    sinr_db = Some(format!("{sinr} dB"));
                }
                details.push(txt.trim().to_string());
            }
        }
    }

    WwanStatus {
        netdev: modem.netdev.clone(),
        link_up,
        ipv4_address,
        registration,
        operator,
        access_tech,
        rssi_dbm,
        rsrp_dbm,
        sinr_db,
        raw_detail: details.join("\n"),
    }
}

/// Start a cellular data session on `modem` using `apn` via `mbimcli` or `qmicli`.
pub fn connect_modem(modem: &WwanModem, apn: &LteApnConfig) -> Result<String, String> {
    if modem.qdl_mode {
        return Err(format!(
            "{} is in QDL download mode and cannot connect",
            modem.model
        ));
    }
    let ctrl = modem.control_port.as_deref().ok_or_else(|| {
        format!(
            "modem {} ({}) has no control device (/dev/cdc-wdm* or /dev/wwan*)",
            modem.model, modem.bus_id
        )
    })?;
    validate_control_port(ctrl)?;
    if let Some(ref nd) = modem.netdev {
        validate_netdev_name(nd)?;
    }

    validate_apn_field("apn", &apn.apn)?;
    validate_apn_field("user", &apn.user)?;
    validate_apn_field("password", &apn.password)?;
    if !apn.ip_type.is_empty() && !matches!(apn.ip_type.as_str(), "ipv4" | "ipv6" | "ipv4v6") {
        return Err(format!(
            "invalid LTE ip-type '{}' (expected ipv4, ipv6, or ipv4v6)",
            apn.ip_type
        ));
    }
    if !apn.auth.is_empty() && !matches!(apn.auth.as_str(), "none" | "pap" | "chap") {
        return Err(format!(
            "invalid LTE auth '{}' (expected none, pap, or chap)",
            apn.auth
        ));
    }

    let use_mbim = ctrl.contains("mbim") || modem.driver.contains("mbim");
    let (prog, args): (&str, Vec<String>) = if use_mbim {
        let mut connect_spec = format!("apn={}", apn.apn);
        if !apn.ip_type.is_empty() {
            connect_spec.push_str(&format!(",ip-type={}", apn.ip_type));
        }
        if !apn.auth.is_empty() && apn.auth != "none" {
            connect_spec.push_str(&format!(",auth={}", apn.auth));
        }
        if !apn.user.is_empty() {
            connect_spec.push_str(&format!(",username={}", apn.user));
        }
        if !apn.password.is_empty() {
            connect_spec.push_str(&format!(",password={}", apn.password));
        }
        (
            "mbimcli",
            vec![
                "-d".into(),
                ctrl.into(),
                "-p".into(),
                format!("--connect={connect_spec}"),
            ],
        )
    } else {
        let mut start_spec = format!("apn='{}'", apn.apn);
        match apn.ip_type.as_str() {
            "ipv4" => start_spec.push_str(",ip-type=4"),
            "ipv6" => start_spec.push_str(",ip-type=6"),
            // Omit ip-type for ipv4v6 / empty so QMI WDS negotiates dual-stack rather than forcing IPv4-only
            _ => {}
        }
        if !apn.auth.is_empty() && apn.auth != "none" {
            start_spec.push_str(&format!(",auth={}", apn.auth));
        }
        if !apn.user.is_empty() {
            start_spec.push_str(&format!(",username='{}'", apn.user));
        }
        if !apn.password.is_empty() {
            start_spec.push_str(&format!(",password='{}'", apn.password));
        }
        (
            "qmicli",
            vec![
                "-d".into(),
                ctrl.into(),
                "-p".into(),
                format!("--wds-start-network={start_spec}"),
                "--client-no-release-cid".into(),
            ],
        )
    };

    let timeout = std::time::Duration::from_secs(WWAN_CMD_TIMEOUT_SECS);
    let out = run_command_with_timeout(prog, &args, timeout).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("required WWAN utility '{prog}' not found on system")
        } else {
            redact_secret_from_text(&format!("failed to invoke {prog}: {e}"), &apn.password)
        }
    })?;

    if let Some(ref nd) = modem.netdev {
        let ip_args = vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            nd.clone(),
            "up".into(),
        ];
        let _ = run_command_with_timeout("ip", &ip_args, timeout);
    }

    if out.status.success() {
        Ok(redact_secret_from_text(
            String::from_utf8_lossy(&out.stdout).trim(),
            &apn.password,
        ))
    } else {
        let err =
            redact_secret_from_text(String::from_utf8_lossy(&out.stderr).trim(), &apn.password);
        Err(format!("{prog} connect failed on {ctrl}: {err}"))
    }
}

/// Tear down an active cellular data session on `modem` via `mbimcli` / `qmicli` and bring netdev down.
pub fn disconnect_modem(modem: &WwanModem) -> Result<String, String> {
    let mut notes = Vec::new();
    let timeout = std::time::Duration::from_secs(WWAN_CMD_TIMEOUT_SECS);

    if let Some(ref ctrl) = modem.control_port {
        validate_control_port(ctrl)?;
        let use_mbim = ctrl.contains("mbim") || modem.driver.contains("mbim");
        let (prog, args): (&str, Vec<String>) = if use_mbim {
            (
                "mbimcli",
                vec![
                    "-d".into(),
                    ctrl.clone(),
                    "-p".into(),
                    "--disconnect".into(),
                ],
            )
        } else {
            (
                "qmicli",
                vec![
                    "-d".into(),
                    ctrl.clone(),
                    "-p".into(),
                    "--wds-stop-network=disable-autoconnect".into(),
                ],
            )
        };
        match run_command_with_timeout(prog, &args, timeout) {
            Ok(out) if out.status.success() => {
                notes.push(format!("{prog} disconnected {ctrl}"));
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                notes.push(format!("{prog} disconnect returned error: {err}"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                notes.push(format!(
                    "{prog} not installed; skipped control-plane disconnect"
                ));
            }
            Err(e) => {
                notes.push(format!("failed invoking {prog}: {e}"));
            }
        }
    }

    if let Some(ref nd) = modem.netdev {
        validate_netdev_name(nd)?;
        let ip_args = vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            nd.clone(),
            "down".into(),
        ];
        let _ = run_command_with_timeout("ip", &ip_args, timeout);
        notes.push(format!("link {nd} set down"));
    }

    Ok(notes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "openros-wwan-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp wwan test dir");
        dir
    }

    #[test]
    fn identifies_em7430_dw5821e_and_5g_modems() {
        // Sierra Wireless EM7430 / EM7455
        let em7430 = identify_usb_modem(0x1199, 0x907b).unwrap();
        assert!(em7430.model.contains("EM7430"));
        assert_eq!(em7430.fcc_unlock, FccUnlockMethod::SierraQmiDms);
        assert!(!em7430.qdl_mode);

        let em7430_qdl = identify_usb_modem(0x1199, 0x9070).unwrap();
        assert!(em7430_qdl.qdl_mode);

        // Dell DW5821e / Foxconn T77W968
        let dw5821e = identify_usb_modem(0x413c, 0x81d7).unwrap();
        assert!(dw5821e.model.contains("DW5821e"));
        assert_eq!(dw5821e.fcc_unlock, FccUnlockMethod::FoxconnQmiOverMbim);
        assert!(!dw5821e.qdl_mode);

        let dw5821e_esim = identify_usb_modem(0x413c, 0x81e0).unwrap();
        assert!(dw5821e_esim.model.contains("eSIM"));
        let foxconn = identify_usb_modem(0x0489, 0xe0b4).unwrap();
        assert!(foxconn.model.contains("T77W968"));
        assert!(identify_usb_modem(0x413c, 0x81d8).unwrap().qdl_mode);

        // 5G PCIe & USB modems
        let em9190 = identify_pci_modem(0x17cb, 0x0306).unwrap();
        assert_eq!(em9190.transport, WwanTransport::PcieMhi);
        let l850 = identify_pci_modem(0x8086, 0x7360).unwrap();
        assert_eq!(l850.transport, WwanTransport::PcieIosm);
        let fm350 = identify_pci_modem(0x14c3, 0x4d75).unwrap();
        assert_eq!(fm350.transport, WwanTransport::PcieT7xx);
        let rm520 = identify_usb_modem(0x2c7c, 0x0801).unwrap();
        assert!(rm520.model.contains("RM520N"));
        let rm520_pci = identify_pci_modem(0x1eac, 0x1007).unwrap();
        assert_eq!(rm520_pci.transport, WwanTransport::PcieMhi);
        assert!(identify_usb_modem(0x0000, 0x0000).is_none());
    }

    #[test]
    fn discovers_em7430_dw5821e_and_5g_pcie_modems_from_mock_sysfs() {
        let root = temp_dir("discover");
        let usb = root.join("usb");
        let pci = root.join("pci");
        let net = root.join("net");
        let dev = root.join("dev");
        fs::create_dir_all(&usb).unwrap();
        fs::create_dir_all(&pci).unwrap();
        fs::create_dir_all(&net).unwrap();
        fs::create_dir_all(&dev).unwrap();

        // 1. Sierra Wireless EM7430 on USB 1-4 (qmi_wwan + cdc-wdm0 + ttyUSB2 + wwan0)
        fs::create_dir_all(usb.join("1-4")).unwrap();
        fs::write(usb.join("1-4/idVendor"), "1199\n").unwrap();
        fs::write(usb.join("1-4/idProduct"), "9071\n").unwrap();
        fs::create_dir_all(usb.join("1-4:1.8/net/wwan0")).unwrap();
        fs::create_dir_all(usb.join("1-4:1.8/usbmisc/cdc-wdm0")).unwrap();
        fs::write(usb.join("1-4:1.8/uevent"), "DRIVER=qmi_wwan\n").unwrap();
        fs::create_dir_all(usb.join("1-4:1.3/ttyUSB2")).unwrap();
        fs::write(usb.join("1-4:1.3/uevent"), "DRIVER=qcserial\n").unwrap();

        // 2. Dell DW5821e on USB 2-3 (cdc_mbim + cdc-wdm1 + ttyUSB3 + wwp0s20f0u3)
        fs::create_dir_all(usb.join("2-3")).unwrap();
        fs::write(usb.join("2-3/idVendor"), "413c\n").unwrap();
        fs::write(usb.join("2-3/idProduct"), "81d7\n").unwrap();
        fs::create_dir_all(usb.join("2-3:1.0/net/wwp0s20f0u3")).unwrap();
        fs::create_dir_all(usb.join("2-3:1.0/usbmisc/cdc-wdm1")).unwrap();
        fs::write(usb.join("2-3:1.0/uevent"), "DRIVER=cdc_mbim\n").unwrap();
        fs::create_dir_all(usb.join("2-3:1.2/ttyUSB3")).unwrap();
        fs::write(usb.join("2-3:1.2/uevent"), "DRIVER=option\n").unwrap();

        // 3. Sierra EM9190 / Foxconn T99W175 5G PCIe MHI at 0000:02:00.0
        fs::create_dir_all(pci.join("0000:02:00.0/mhi0/mhi0_IP_HW0/net/rmnet_mhi0")).unwrap();
        fs::create_dir_all(pci.join("0000:02:00.0/wwan/wwan0/wwan0mbim0")).unwrap();
        fs::create_dir_all(pci.join("0000:02:00.0/wwan/wwan0/wwan0at0")).unwrap();
        fs::write(pci.join("0000:02:00.0/vendor"), "0x105b\n").unwrap();
        fs::write(pci.join("0000:02:00.0/device"), "0xe0b0\n").unwrap();
        fs::write(pci.join("0000:02:00.0/uevent"), "DRIVER=mhi_pci_generic\n").unwrap();

        let modems = discover_modems_from_roots(&usb, &pci, &net, &dev);
        assert_eq!(modems.len(), 3);

        let em = modems.iter().find(|m| m.vendor_id == 0x1199).unwrap();
        assert!(em.model.contains("EM7430"));
        assert_eq!(em.driver, "qmi_wwan");
        assert_eq!(em.netdev.as_deref(), Some("wwan0"));
        assert!(em.control_port.as_deref().unwrap().ends_with("cdc-wdm0"));
        assert_eq!(em.at_ports.len(), 1);
        assert!(em.at_ports[0].ends_with("ttyUSB2"));

        let dw = modems.iter().find(|m| m.vendor_id == 0x413c).unwrap();
        assert!(dw.model.contains("DW5821e"));
        assert_eq!(dw.driver, "cdc_mbim");
        assert_eq!(dw.netdev.as_deref(), Some("wwp0s20f0u3"));
        assert!(dw.control_port.as_deref().unwrap().ends_with("cdc-wdm1"));

        let pcie5g = modems.iter().find(|m| m.vendor_id == 0x105b).unwrap();
        assert_eq!(pcie5g.transport, WwanTransport::PcieMhi);
        assert_eq!(pcie5g.driver, "mhi_pci_generic");
        assert_eq!(pcie5g.netdev.as_deref(), Some("rmnet_mhi0"));
        assert!(
            pcie5g
                .control_port
                .as_deref()
                .unwrap()
                .ends_with("wwan0mbim0")
        );
        assert!(pcie5g.at_ports[0].ends_with("wwan0at0"));

        // Verify FCC unlock command construction
        let em_cmds = build_fcc_unlock_commands(em);
        assert_eq!(em_cmds.len(), 3);
        assert_eq!(em_cmds[0].0, "qmicli");
        assert!(
            em_cmds[0]
                .1
                .contains(&"--dms-set-fcc-authentication".to_string())
        );
        assert!(em_cmds[1].1.contains(&"--device-open-mbim".to_string()));

        let dw_cmds = build_fcc_unlock_commands(dw);
        assert_eq!(dw_cmds.len(), 2);
        assert!(dw_cmds[0].1.contains(&"--device-open-mbim".to_string()));
        assert!(
            dw_cmds[0]
                .1
                .contains(&"--dms-foxconn-set-fcc-authentication=0".to_string())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validates_wwan_apn_fields_ports_netdevs_and_redacts_secrets() {
        // APN field injection blocked
        assert!(validate_apn_field("apn", "internet").is_ok());
        assert!(validate_apn_field("apn", "-flag").is_err());
        assert!(validate_apn_field("apn", "internet,auth=pap").is_err());
        assert!(validate_apn_field("user", "alice'bob").is_err());
        assert!(validate_apn_field("password", "p\"w").is_err());
        assert!(validate_apn_field("password", "pw\nnext").is_err());

        // Control port allowlist
        assert!(validate_control_port("/dev/cdc-wdm0").is_ok());
        assert!(validate_control_port("/dev/wwan0mbim0").is_ok());
        assert!(validate_control_port("/dev/wwan1qmi0").is_ok());
        assert!(validate_control_port("/etc/passwd").is_err());
        assert!(validate_control_port("/dev/../etc/shadow").is_err());
        assert!(validate_control_port("-d").is_err());
        assert!(validate_control_port("/dev/cdc-wdm0;id").is_err());

        // Netdev validation
        assert!(validate_netdev_name("wwan0").is_ok());
        assert!(validate_netdev_name("wwp0s20f0u3").is_ok());
        assert!(validate_netdev_name("rmnet_mhi0").is_ok());
        assert!(validate_netdev_name("-eth0").is_err());
        assert!(validate_netdev_name("../lo").is_err());
        assert!(validate_netdev_name("waytoolonginterface").is_err());

        // Secret redaction
        let redacted = redact_secret_from_text("err password=SuperSecret123!", "SuperSecret123!");
        assert!(!redacted.contains("SuperSecret123!"));
        assert!(redacted.contains("********"));

        // Timeout enforcement kills slow subprocesses cleanly
        let err = run_command_with_timeout(
            "sleep",
            &["5".into()],
            std::time::Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
