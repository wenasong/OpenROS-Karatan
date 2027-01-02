//! Pure-Rust Linux I2C / SMBus tooling (`i2cdetect`, `i2cget`, `i2cset`, `i2cdump` equivalents)
//! and SMBus hardware health sensor decoding (JC42, LM75/TMP75, INA219, SMBus hwmon).
//!
//! Keeps `#![forbid(unsafe_code)]` across the entire workspace by delegating `/dev/i2c-*`
//! kernel `I2C_SMBUS` ioctls to the `i2cdev` crate on Linux, paired with safe `sysfs`
//! adapter/driver discovery under `/sys/bus/i2c/devices/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Minimum valid 7-bit user-addressable I2C/SMBus address (`0x00..=0x02` are reserved).
pub const MIN_I2C_ADDR: u8 = 0x03;
/// Maximum valid 7-bit user-addressable I2C/SMBus address (`0x78..=0x7F` are reserved).
pub const MAX_I2C_ADDR: u8 = 0x77;
/// Maximum allowed M.2 reset pulse sleep duration in milliseconds (prevents daemon/boot hangs).
pub const MAX_M2_RESET_PULSE_MS: u64 = 5_000;
/// Maximum allowed M.2 rail settle sleep duration in milliseconds (prevents daemon/boot hangs).
pub const MAX_M2_SETTLE_MS: u64 = 15_000;

/// Returns `true` if `addr` is a sensitive SMBus/I2C target that raw writes must refuse:
/// - `0x50..=0x57`: DDR4/DDR5 DIMM SPD EEPROMs (writes can permanently brick RAM POST)
/// - `0x30..=0x37`: SPD EEPROM write-protect / page-select addresses
/// - `0x08`: SMBus Host
/// - `0x0C`: SMBus Alert Response Address (ARA)
/// - `0x61`: SMBus Device Default Address
pub fn is_sensitive_i2c_write_address(addr: u8) -> bool {
    (0x50..=0x57).contains(&addr)
        || (0x30..=0x37).contains(&addr)
        || matches!(addr, 0x08 | 0x0C | 0x61)
}

/// Kernel-bound child device discovered under `/sys/bus/i2c/devices/<bus>-00<addr>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I2cBoundDevice {
    pub bus: u32,
    pub address: u8,
    pub name: String,
    pub driver: Option<String>,
}

/// Summary of an I2C / SMBus controller exposed by Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I2cBusInfo {
    pub bus: u32,
    pub device: String,
    pub name: String,
    pub adapter_type: String,
    pub has_dev_node: bool,
    pub bound_devices: Vec<I2cBoundDevice>,
}

/// Slot status produced when scanning a 7-bit I2C/SMBus address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I2cSlotStatus {
    /// No ACK received.
    Empty,
    /// Device ACKed the SMBus probe.
    Present,
    /// Address is bound by a Linux kernel driver (`UU` in `i2cdetect`); skipped to avoid interference.
    BusyByDriver,
}

/// Single address entry returned by [`scan_bus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I2cScanEntry {
    pub address: u8,
    pub status: I2cSlotStatus,
    pub name: Option<String>,
    pub driver: Option<String>,
}

/// SMBus transfer width/mode matching `i2cget` / `i2cset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmbusMode {
    /// Single-byte register read/write (`b`, default).
    Byte,
    /// 16-bit word register read/write (`w`).
    Word,
    /// Single-byte read without command/register byte (`c`, read-only).
    ByteNoReg,
}

impl SmbusMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "b" | "byte" => Ok(Self::Byte),
            "w" | "word" => Ok(Self::Word),
            "c" | "noreg" | "byte-no-reg" => Ok(Self::ByteNoReg),
            other => Err(format!(
                "invalid SMBus mode '{other}' (expected b|byte, w|word, or c|noreg)"
            )),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Byte => "byte",
            Self::Word => "word",
            Self::ByteNoReg => "byte-no-reg",
        }
    }
}

/// Hardware health reading sourced from SMBus hwmon or direct SMBus sensor probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbusHealthSensor {
    pub name: String,
    pub value: String,
    pub unit: String,
    pub bus: u32,
    pub address: u8,
    pub source: String,
}

/// Parse an unsigned 8-bit integer from decimal (`72`) or hex (`0x48`).
pub fn parse_u8_hex_or_dec(raw: &str) -> Result<u8, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).map_err(|_| format!("invalid hex byte '{raw}'"))
    } else {
        s.parse::<u8>()
            .map_err(|_| format!("invalid byte value '{raw}' (use 0..255 or 0x00..0xff)"))
    }
}

/// Parse an unsigned 16-bit integer from decimal or hex (`0x1234`).
pub fn parse_u16_hex_or_dec(raw: &str) -> Result<u16, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|_| format!("invalid hex word '{raw}'"))
    } else {
        s.parse::<u16>()
            .map_err(|_| format!("invalid word value '{raw}' (use 0..65535 or 0x0000..0xffff)"))
    }
}

/// Validate a 7-bit user-addressable I2C/SMBus address (`0x03..=0x77`).
pub fn validate_i2c_address(addr: u8) -> Result<u8, String> {
    if (MIN_I2C_ADDR..=MAX_I2C_ADDR).contains(&addr) {
        Ok(addr)
    } else {
        Err(format!(
            "I2C/SMBus address 0x{addr:02x} out of valid 7-bit range (0x{MIN_I2C_ADDR:02x}..=0x{MAX_I2C_ADDR:02x})"
        ))
    }
}

fn classify_adapter(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("smbus")
        || lower.contains("i801")
        || lower.contains("piix4")
        || lower.contains("isch")
    {
        "smbus".to_string()
    } else {
        "i2c".to_string()
    }
}

/// Discover all I2C/SMBus buses under `/sys/bus/i2c/devices` and `/dev/i2c-*`.
pub fn list_buses() -> Vec<I2cBusInfo> {
    list_buses_in(Path::new("/sys/bus/i2c/devices"), Path::new("/dev"))
}

/// Testable sysfs/devfs I2C bus discovery.
pub fn list_buses_in(sys_i2c_devices: &Path, dev_dir: &Path) -> Vec<I2cBusInfo> {
    let mut buses: BTreeMap<u32, I2cBusInfo> = BTreeMap::new();
    let mut bound_by_bus: BTreeMap<u32, Vec<I2cBoundDevice>> = BTreeMap::new();

    if let Ok(rd) = fs::read_dir(sys_i2c_devices) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            let path = ent.path();
            if let Some(rest) = fname.strip_prefix("i2c-")
                && let Ok(bus) = rest.parse::<u32>()
            {
                let name = fs::read_to_string(path.join("name"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("i2c-{bus}"));
                let adapter_type = classify_adapter(&name);
                let dev_path = dev_dir.join(format!("i2c-{bus}"));
                buses.insert(
                    bus,
                    I2cBusInfo {
                        bus,
                        device: format!("/dev/i2c-{bus}"),
                        name,
                        adapter_type,
                        has_dev_node: dev_path.exists(),
                        bound_devices: Vec::new(),
                    },
                );
            } else if let Some((bus_s, addr_s)) = fname.split_once('-')
                && let Ok(bus) = bus_s.parse::<u32>()
                && let Ok(addr_u16) = u16::from_str_radix(addr_s, 16)
                && let Ok(address) = u8::try_from(addr_u16)
            {
                let name = fs::read_to_string(path.join("name"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| fname.clone());
                let driver = fs::read_link(path.join("driver"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
                bound_by_bus.entry(bus).or_default().push(I2cBoundDevice {
                    bus,
                    address,
                    name,
                    driver,
                });
            }
        }
    }

    for (bus, mut devs) in bound_by_bus {
        devs.sort_by_key(|d| d.address);
        if let Some(info) = buses.get_mut(&bus) {
            info.bound_devices = devs;
        }
    }

    buses.into_values().collect()
}

/// Format scan results as a classic `i2cdetect -y` 16×8 hex grid.
pub fn format_scan_grid(bus: u32, entries: &[I2cScanEntry]) -> String {
    let mut by_addr: BTreeMap<u8, I2cSlotStatus> = BTreeMap::new();
    for e in entries {
        by_addr.insert(e.address, e.status);
    }

    let mut lines = Vec::with_capacity(10);
    lines.push(format!(
        "     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f  (i2c-{bus})"
    ));
    for row in 0u8..8 {
        let mut line = format!("{:02x}:", row * 16);
        for col in 0u8..16 {
            let addr = row * 16 + col;
            match by_addr.get(&addr) {
                None => line.push_str("   "),
                Some(I2cSlotStatus::Empty) => line.push_str(" --"),
                Some(I2cSlotStatus::BusyByDriver) => line.push_str(" UU"),
                Some(I2cSlotStatus::Present) => line.push_str(&format!(" {addr:02x}")),
            }
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Format an SMBus register dump (`start..=end`) as a classic `i2cdump` hex + ASCII matrix.
pub fn format_dump_table(
    bus: u32,
    addr: u8,
    start: u8,
    end: u8,
    bytes: &BTreeMap<u8, Option<u8>>,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f    0123456789abcdef  (i2c-{bus} @ 0x{addr:02x})"
    ));
    let first_row = start / 16;
    let last_row = end / 16;
    for row in first_row..=last_row {
        let base = row * 16;
        let mut hex_part = format!("{base:02x}:");
        let mut ascii_part = String::with_capacity(16);
        for col in 0u8..16 {
            let reg = base + col;
            if reg < start || reg > end {
                hex_part.push_str("   ");
                ascii_part.push(' ');
            } else {
                match bytes.get(&reg).copied().flatten() {
                    Some(b) => {
                        hex_part.push_str(&format!(" {b:02x}"));
                        if (0x20..=0x7E).contains(&b) {
                            ascii_part.push(b as char);
                        } else {
                            ascii_part.push('.');
                        }
                    }
                    None => {
                        hex_part.push_str(" XX");
                        ascii_part.push('X');
                    }
                }
            }
        }
        lines.push(format!("{hex_part}    {ascii_part}"));
    }
    lines.join("\n")
}

/// Decode a JEDEC JC42.4 DDR4/SMBus ambient temperature register (`0x05`, big-endian 16-bit).
///
/// Bits `[11:0]` store magnitude at 0.0625 °C/LSB; bit 12 is the sign bit (two's complement).
/// Returns `None` if the decoded temperature is outside plausible hardware range `[-40.0, 125.0]`.
pub fn decode_jc42_temp_c(raw_be16: u16) -> Option<f64> {
    let masked = raw_be16 & 0x1FFF;
    let signed: i16 = if (masked & 0x1000) != 0 {
        (masked as i16) - 8192
    } else {
        masked as i16
    };
    let c = (signed as f64) * 0.0625;
    if (-40.0..=125.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

/// Decode an LM75 / TMP75 / TMP102 / PCT2075 temperature register (`0x00`, big-endian 16-bit).
///
/// Top 12 bits are signed temperature in 0.0625 °C increments (9-bit LM75 leaves low 3 bits zero).
pub fn decode_lm75_temp_c(raw_be16: u16) -> Option<f64> {
    let signed12 = (raw_be16 as i16) >> 4;
    let c = (signed12 as f64) * 0.0625;
    if (-40.0..=125.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

/// Decode an INA219 bus voltage register (`0x02`, big-endian 16-bit): bits `[15:3]` × 4 mV.
pub fn decode_ina219_bus_volts(raw_be16: u16) -> Option<f64> {
    // Bit 0 is overflow (OVF); reject invalid 0xFFFF bus reads.
    if raw_be16 == 0xFFFF || (raw_be16 & 0x0001) != 0 {
        return None;
    }
    let mv = ((raw_be16 >> 3) as f64) * 4.0;
    let volts = mv / 1000.0;
    if (0.0..=32.0).contains(&volts) {
        Some(volts)
    } else {
        None
    }
}

/// Read hwmon sensor entries attached specifically to I2C/SMBus devices under `sys_i2c_devices`,
/// returning `(sensors, seen_hwmon_dir_names)` so generic `/sys/class/hwmon` readers can avoid duplicates.
pub fn read_smbus_hwmon_sensors_in(
    sys_i2c_devices: &Path,
) -> (Vec<SmbusHealthSensor>, BTreeSet<String>) {
    let mut sensors = Vec::new();
    let mut seen_hwmon = BTreeSet::new();

    let Ok(rd) = fs::read_dir(sys_i2c_devices) else {
        return (sensors, seen_hwmon);
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for ent in entries {
        let fname = ent.file_name().to_string_lossy().to_string();
        let Some((bus_s, addr_s)) = fname.split_once('-') else {
            continue;
        };
        let (Ok(bus), Ok(addr_u16)) = (bus_s.parse::<u32>(), u16::from_str_radix(addr_s, 16))
        else {
            continue;
        };
        let Ok(address) = u8::try_from(addr_u16) else {
            continue;
        };

        let hwmon_root = ent.path().join("hwmon");
        let Ok(hw_rd) = fs::read_dir(&hwmon_root) else {
            continue;
        };
        let mut hw_dirs: Vec<_> = hw_rd.flatten().collect();
        hw_dirs.sort_by_key(|e| e.file_name());

        for hw in hw_dirs {
            let hw_name = hw.file_name().to_string_lossy().to_string();
            seen_hwmon.insert(hw_name);
            let chip = fs::read_to_string(hw.path().join("name"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("i2c{bus}-0x{address:02x}"));

            let Ok(files) = fs::read_dir(hw.path()) else {
                continue;
            };
            let mut file_list: Vec<_> = files.flatten().collect();
            file_list.sort_by_key(|e| e.file_name());

            for f in file_list {
                let fnm = f.file_name().to_string_lossy().to_string();
                if !fnm.ends_with("_input") {
                    continue;
                }
                let Some(val) = fs::read_to_string(f.path())
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                else {
                    continue;
                };
                let stem = fnm.trim_end_matches("_input");
                let label = fs::read_to_string(hw.path().join(format!("{stem}_label")))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let sensor_name = match label {
                    Some(lbl) => format!("smbus-{chip}-{lbl}"),
                    None => format!("smbus-{chip}-{stem}"),
                };

                let (formatted, unit) = if fnm.starts_with("temp") {
                    (format!("{:.1}", (val as f64) / 1000.0), "C")
                } else if fnm.starts_with("in") {
                    (format!("{:.2}", (val as f64) / 1000.0), "V")
                } else if fnm.starts_with("curr") {
                    (format!("{:.2}", (val as f64) / 1000.0), "A")
                } else if fnm.starts_with("power") {
                    (format!("{:.2}", (val as f64) / 1_000_000.0), "W")
                } else if fnm.starts_with("fan") {
                    (val.to_string(), "RPM")
                } else {
                    continue;
                };

                sensors.push(SmbusHealthSensor {
                    name: sensor_name,
                    value: formatted,
                    unit: unit.to_string(),
                    bus,
                    address,
                    source: format!("i2c-{bus}@0x{address:02x}"),
                });
            }
        }
    }

    (sensors, seen_hwmon)
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use i2cdev::core::I2CDevice;
    use i2cdev::linux::LinuxI2CDevice;

    fn dev_path(bus: u32) -> PathBuf {
        PathBuf::from(format!("/dev/i2c-{bus}"))
    }

    fn open_device(bus: u32, addr: u8) -> Result<LinuxI2CDevice, String> {
        let addr = validate_i2c_address(addr)?;
        let path = dev_path(bus);
        if !path.exists() {
            return Err(format!(
                "I2C/SMBus device '{}' does not exist (ensure CONFIG_I2C_CHARDEV=y / i2c-dev is loaded)",
                path.display()
            ));
        }
        LinuxI2CDevice::new(&path, u16::from(addr))
            .map_err(|e| format!("failed to open {} at 0x{addr:02x}: {e}", path.display()))
    }

    /// Scan 7-bit addresses `first..=last` on `/dev/i2c-<bus>` safely (skipping kernel-bound addresses).
    pub fn scan_bus(bus: u32, first: u8, last: u8) -> Result<Vec<I2cScanEntry>, String> {
        let first = validate_i2c_address(first)?;
        let last = validate_i2c_address(last)?;
        if first > last {
            return Err(format!(
                "invalid scan range: first 0x{first:02x} > last 0x{last:02x}"
            ));
        }
        let path = dev_path(bus);
        if !path.exists() {
            return Err(format!(
                "I2C/SMBus device '{}' does not exist (ensure CONFIG_I2C_CHARDEV=y / i2c-dev is loaded)",
                path.display()
            ));
        }

        let bound: BTreeMap<u8, I2cBoundDevice> = list_buses()
            .into_iter()
            .find(|b| b.bus == bus)
            .map(|b| {
                b.bound_devices
                    .into_iter()
                    .map(|d| (d.address, d))
                    .collect()
            })
            .unwrap_or_default();

        let mut results = Vec::with_capacity(usize::from(last - first) + 1);
        for addr in first..=last {
            if let Some(dev) = bound.get(&addr)
                && dev.driver.is_some()
            {
                results.push(I2cScanEntry {
                    address: addr,
                    status: I2cSlotStatus::BusyByDriver,
                    name: Some(dev.name.clone()),
                    driver: dev.driver.clone(),
                });
                continue;
            }

            let probe_ok = match LinuxI2CDevice::new(&path, u16::from(addr)) {
                Ok(mut dev) => {
                    // Match `i2cdetect` safety: read-byte in EEPROM/SMBus thermal ranges,
                    // quick-write elsewhere (falling back to read-byte if quick isn't supported).
                    let prefer_read =
                        (0x30..=0x37).contains(&addr) || (0x50..=0x5F).contains(&addr);
                    if prefer_read {
                        dev.smbus_read_byte().is_ok()
                    } else {
                        dev.smbus_write_quick(false).is_ok() || dev.smbus_read_byte().is_ok()
                    }
                }
                Err(_) => false,
            };

            let meta = bound.get(&addr);
            results.push(I2cScanEntry {
                address: addr,
                status: if probe_ok {
                    I2cSlotStatus::Present
                } else {
                    I2cSlotStatus::Empty
                },
                name: meta.map(|d| d.name.clone()),
                driver: meta.and_then(|d| d.driver.clone()),
            });
        }
        Ok(results)
    }

    /// Scan 7-bit addresses `first..=last` on `/dev/i2c-<bus>` strictly read-only (`smbus_read_byte` only;
    /// never issues `smbus_write_quick` or any write transaction).
    pub fn scan_bus_read_only(bus: u32, first: u8, last: u8) -> Result<Vec<I2cScanEntry>, String> {
        let first = validate_i2c_address(first)?;
        let last = validate_i2c_address(last)?;
        if first > last {
            return Err(format!(
                "invalid scan range: first 0x{first:02x} > last 0x{last:02x}"
            ));
        }
        let path = dev_path(bus);
        if !path.exists() {
            return Err(format!(
                "I2C/SMBus device '{}' does not exist (ensure CONFIG_I2C_CHARDEV=y / i2c-dev is loaded)",
                path.display()
            ));
        }

        let bound: BTreeMap<u8, I2cBoundDevice> = list_buses()
            .into_iter()
            .find(|b| b.bus == bus)
            .map(|b| {
                b.bound_devices
                    .into_iter()
                    .map(|d| (d.address, d))
                    .collect()
            })
            .unwrap_or_default();

        let mut results = Vec::with_capacity(usize::from(last - first) + 1);
        for addr in first..=last {
            if let Some(dev) = bound.get(&addr)
                && dev.driver.is_some()
            {
                results.push(I2cScanEntry {
                    address: addr,
                    status: I2cSlotStatus::BusyByDriver,
                    name: Some(dev.name.clone()),
                    driver: dev.driver.clone(),
                });
                continue;
            }

            let probe_ok = LinuxI2CDevice::new(&path, u16::from(addr))
                .ok()
                .is_some_and(|mut dev| dev.smbus_read_byte().is_ok());

            let meta = bound.get(&addr);
            results.push(I2cScanEntry {
                address: addr,
                status: if probe_ok {
                    I2cSlotStatus::Present
                } else {
                    I2cSlotStatus::Empty
                },
                name: meta.map(|d| d.name.clone()),
                driver: meta.and_then(|d| d.driver.clone()),
            });
        }
        Ok(results)
    }

    /// Perform an SMBus read (`i2cget` equivalent).
    pub fn smbus_get(bus: u32, addr: u8, reg: Option<u8>, mode: SmbusMode) -> Result<u16, String> {
        let mut dev = open_device(bus, addr)?;
        match mode {
            SmbusMode::ByteNoReg => dev
                .smbus_read_byte()
                .map(u16::from)
                .map_err(|e| format!("SMBus read_byte failed on i2c-{bus}@0x{addr:02x}: {e}")),
            SmbusMode::Byte => {
                let r = reg.ok_or_else(|| {
                    "missing 'register' parameter for byte read (or pass mode=c)".to_string()
                })?;
                dev.smbus_read_byte_data(r).map(u16::from).map_err(|e| {
                    format!(
                        "SMBus read_byte_data failed on i2c-{bus}@0x{addr:02x} reg 0x{r:02x}: {e}"
                    )
                })
            }
            SmbusMode::Word => {
                let r =
                    reg.ok_or_else(|| "missing 'register' parameter for word read".to_string())?;
                dev.smbus_read_word_data(r).map_err(|e| {
                    format!(
                        "SMBus read_word_data failed on i2c-{bus}@0x{addr:02x} reg 0x{r:02x}: {e}"
                    )
                })
            }
        }
    }

    /// Perform an SMBus write (`i2cset` equivalent).
    pub fn smbus_set(
        bus: u32,
        addr: u8,
        reg: u8,
        value: u16,
        mode: SmbusMode,
    ) -> Result<(), String> {
        let addr = validate_i2c_address(addr)?;
        if is_sensitive_i2c_write_address(addr) {
            return Err(format!(
                "refusing raw SMBus write to sensitive hardware address 0x{addr:02x} (SPD EEPROM / SMBus system address)"
            ));
        }
        let mut dev = open_device(bus, addr)?;
        match mode {
            SmbusMode::Byte => {
                let byte = u8::try_from(value).map_err(|_| {
                    format!("value 0x{value:04x} exceeds 8-bit byte range (pass mode=w for 16-bit)")
                })?;
                dev.smbus_write_byte_data(reg, byte).map_err(|e| {
                    format!(
                        "SMBus write_byte_data failed on i2c-{bus}@0x{addr:02x} reg 0x{reg:02x}: {e}"
                    )
                })
            }
            SmbusMode::Word => dev.smbus_write_word_data(reg, value).map_err(|e| {
                format!(
                    "SMBus write_word_data failed on i2c-{bus}@0x{addr:02x} reg 0x{reg:02x}: {e}"
                )
            }),
            SmbusMode::ByteNoReg => {
                let byte = u8::try_from(value)
                    .map_err(|_| format!("value 0x{value:04x} exceeds 8-bit byte range"))?;
                dev.smbus_write_byte(byte)
                    .map_err(|e| format!("SMBus write_byte failed on i2c-{bus}@0x{addr:02x}: {e}"))
            }
        }
    }

    /// Dump register range `start..=end` on `/dev/i2c-<bus>` at `addr` (`i2cdump` equivalent).
    pub fn smbus_dump(
        bus: u32,
        addr: u8,
        start: u8,
        end: u8,
    ) -> Result<BTreeMap<u8, Option<u8>>, String> {
        if start > end {
            return Err(format!(
                "invalid dump range: start 0x{start:02x} > end 0x{end:02x}"
            ));
        }
        let mut dev = open_device(bus, addr)?;
        let mut out = BTreeMap::new();
        for reg in start..=end {
            out.insert(reg, dev.smbus_read_byte_data(reg).ok());
        }
        Ok(out)
    }

    /// Probe unbound JEDEC JC42.4 thermal sensors (`0x18..=0x1F`) on SMBus adapters via `i2cdev`,
    /// combined with SMBus-attached sysfs hwmon sensors.
    pub fn read_smbus_health_sensors() -> (Vec<SmbusHealthSensor>, BTreeSet<String>) {
        let (mut sensors, seen_hwmon) =
            read_smbus_hwmon_sensors_in(Path::new("/sys/bus/i2c/devices"));

        for bus in list_buses() {
            if bus.adapter_type != "smbus" || !bus.has_dev_node {
                continue;
            }
            let bound_addrs: BTreeSet<u8> = bus
                .bound_devices
                .iter()
                .filter(|d| d.driver.is_some())
                .map(|d| d.address)
                .collect();

            // Probe unbound JC42.4 DIMM/board thermal sensors at 0x18..=0x1F safely:
            // read-only verification of JEDEC Manufacturer ID (reg 0x06) + Device ID (reg 0x07).
            for addr in 0x18u8..=0x1Fu8 {
                if bound_addrs.contains(&addr) {
                    continue;
                }
                let Ok(mut dev) = LinuxI2CDevice::new(dev_path(bus.bus), u16::from(addr)) else {
                    continue;
                };
                // SMBus word reads return little-endian on x86; JC42 registers are big-endian.
                let Ok(mfr_le) = dev.smbus_read_word_data(0x06) else {
                    continue;
                };
                let mfr = mfr_le.swap_bytes();
                if mfr == 0x0000 || mfr == 0xFFFF {
                    continue;
                }
                let Ok(devid_le) = dev.smbus_read_word_data(0x07) else {
                    continue;
                };
                let devid = devid_le.swap_bytes();
                if devid == 0x0000 || devid == 0xFFFF {
                    continue;
                }
                let Ok(temp_le) = dev.smbus_read_word_data(0x05) else {
                    continue;
                };
                if let Some(temp_c) = decode_jc42_temp_c(temp_le.swap_bytes()) {
                    sensors.push(SmbusHealthSensor {
                        name: format!("smbus-jc42-i2c{}-0x{addr:02x}", bus.bus),
                        value: format!("{temp_c:.1}"),
                        unit: "C".into(),
                        bus: bus.bus,
                        address: addr,
                        source: format!("i2c-{}@0x{addr:02x}", bus.bus),
                    });
                }
            }
        }

        (sensors, seen_hwmon)
    }
}

#[cfg(not(target_os = "linux"))]
mod linux_impl {
    use super::*;

    pub fn scan_bus(_bus: u32, _first: u8, _last: u8) -> Result<Vec<I2cScanEntry>, String> {
        Err("I2C/SMBus device access is only supported on Linux".into())
    }

    pub fn scan_bus_read_only(
        _bus: u32,
        _first: u8,
        _last: u8,
    ) -> Result<Vec<I2cScanEntry>, String> {
        Err("I2C/SMBus device access is only supported on Linux".into())
    }

    pub fn smbus_get(
        _bus: u32,
        _addr: u8,
        _reg: Option<u8>,
        _mode: SmbusMode,
    ) -> Result<u16, String> {
        Err("I2C/SMBus device access is only supported on Linux".into())
    }

    pub fn smbus_set(
        _bus: u32,
        _addr: u8,
        _reg: u8,
        _value: u16,
        _mode: SmbusMode,
    ) -> Result<(), String> {
        Err("I2C/SMBus device access is only supported on Linux".into())
    }

    pub fn smbus_dump(
        _bus: u32,
        _addr: u8,
        _start: u8,
        _end: u8,
    ) -> Result<BTreeMap<u8, Option<u8>>, String> {
        Err("I2C/SMBus device access is only supported on Linux".into())
    }

    pub fn read_smbus_health_sensors() -> (Vec<SmbusHealthSensor>, BTreeSet<String>) {
        (Vec::new(), BTreeSet::new())
    }
}

pub use linux_impl::{
    read_smbus_health_sensors, scan_bus, scan_bus_read_only, smbus_dump, smbus_get, smbus_set,
};

/// Supported I2C GPIO expander profiles for M.2 WWAN slot power control (`W_DISABLE#` / `PERST#` / `VCC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum M2PowerProfile {
    /// NXP PCA9534 8-bit I2C GPIO expander (direction reg `0x03`, output reg `0x01`).
    Pca9534,
    /// TI TCA9534 8-bit I2C GPIO expander (direction reg `0x03`, output reg `0x01`).
    Tca9534,
    /// NXP PCA9535 16-bit I2C GPIO expander (port 0: direction `0x06`, output `0x02`; port 1: `0x07`/`0x03`).
    Pca9535,
    /// TI TCA9535 16-bit I2C GPIO expander (port 0: direction `0x06`, output `0x02`; port 1: `0x07`/`0x03`).
    Tca9535,
    /// NXP/TI PCF8574 quasi-bidirectional 8-bit I2C GPIO expander (direct byte RMW).
    Pcf8574,
    /// Custom I2C register write / masked read-modify-write.
    Custom,
}

impl M2PowerProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pca9534" => Ok(Self::Pca9534),
            "tca9534" => Ok(Self::Tca9534),
            "pca9535" => Ok(Self::Pca9535),
            "tca9535" => Ok(Self::Tca9535),
            "pcf8574" => Ok(Self::Pcf8574),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "invalid M.2 power profile '{other}' (expected pca9534, tca9534, pca9535, tca9535, pcf8574, or custom)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pca9534 => "pca9534",
            Self::Tca9534 => "tca9534",
            Self::Pca9535 => "pca9535",
            Self::Tca9535 => "tca9535",
            Self::Pcf8574 => "pcf8574",
            Self::Custom => "custom",
        }
    }

    /// Default `(config_reg, output_reg)` pair for this expander family.
    pub fn default_regs(self) -> (Option<u8>, Option<u8>) {
        match self {
            Self::Pca9534 | Self::Tca9534 => (Some(0x03), Some(0x01)),
            Self::Pca9535 | Self::Tca9535 => (Some(0x06), Some(0x02)),
            Self::Pcf8574 | Self::Custom => (None, None),
        }
    }
}

impl fmt::Display for M2PowerProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for driving an I2C/SMBus GPIO expander or power controller wired to an M.2 WWAN slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M2PowerConfig {
    pub bus: u32,
    pub address: u16,
    pub profile: M2PowerProfile,
    pub config_reg: Option<u8>,
    pub output_reg: Option<u8>,
    pub bit_mask: u8,
    pub active_low: bool,
    pub raw_value: Option<u8>,
    pub reset_pulse_ms: u64,
    pub settle_ms: u64,
    pub pci_rescan: bool,
}

impl Default for M2PowerConfig {
    fn default() -> Self {
        Self {
            bus: 0,
            address: 0x20,
            profile: M2PowerProfile::Pca9534,
            config_reg: None,
            output_reg: None,
            bit_mask: 0x01,
            active_low: false,
            raw_value: None,
            reset_pulse_ms: 0,
            settle_ms: 1500,
            pci_rescan: true,
        }
    }
}

impl M2PowerConfig {
    /// Validate address range, sensitive-address denylist, bounded sleep caps, bit mask,
    /// and profile-specific register parameters.
    pub fn validate(&self) -> Result<u8, String> {
        let addr_u8 = u8::try_from(self.address).map_err(|_| {
            format!(
                "I2C/SMBus address 0x{:x} exceeds 7-bit address range (0x{MIN_I2C_ADDR:02x}..=0x{MAX_I2C_ADDR:02x})",
                self.address
            )
        })?;
        let addr = validate_i2c_address(addr_u8)?;
        if is_sensitive_i2c_write_address(addr) {
            return Err(format!(
                "refusing M.2 power control on sensitive SMBus address 0x{addr:02x} (SPD EEPROM / SMBus system address)"
            ));
        }
        if self.reset_pulse_ms > MAX_M2_RESET_PULSE_MS {
            return Err(format!(
                "reset_pulse_ms {} exceeds safe maximum ({MAX_M2_RESET_PULSE_MS} ms)",
                self.reset_pulse_ms
            ));
        }
        if self.settle_ms > MAX_M2_SETTLE_MS {
            return Err(format!(
                "settle_ms {} exceeds safe maximum ({MAX_M2_SETTLE_MS} ms)",
                self.settle_ms
            ));
        }
        match self.profile {
            M2PowerProfile::Pca9534
            | M2PowerProfile::Tca9534
            | M2PowerProfile::Pca9535
            | M2PowerProfile::Tca9535
            | M2PowerProfile::Pcf8574 => {
                if self.bit_mask == 0 {
                    return Err(format!(
                        "bit_mask must be non-zero for M.2 power profile '{}'",
                        self.profile
                    ));
                }
            }
            M2PowerProfile::Custom => {
                if self.output_reg.is_none() {
                    return Err(
                        "custom M.2 power profile requires 'output_reg' (e.g. output-reg=0x01)"
                            .into(),
                    );
                }
                if self.raw_value.is_none() {
                    return Err(
                        "custom M.2 power profile requires 'raw_value' (e.g. value=0x01)".into(),
                    );
                }
            }
        }
        Ok(addr)
    }
}

/// Single register or bus operation performed during an M.2 power transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M2PowerStep {
    pub action: String,
    pub register: Option<u8>,
    pub before: Option<u8>,
    pub after: Option<u8>,
    pub detail: String,
}

/// Full audit trail returned by [`apply_m2_power_on`] and [`apply_m2_power_off`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M2PowerReport {
    pub bus: u32,
    pub address: u16,
    pub profile: M2PowerProfile,
    pub power_on: bool,
    pub steps: Vec<M2PowerStep>,
    pub pci_rescan_status: String,
}

/// Candidate I2C GPIO expander discovered in standard expander address ranges (`0x20..=0x27`, `0x38..=0x3F`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M2ExpanderCandidate {
    pub bus: u32,
    pub device: String,
    pub bus_name: String,
    pub address: u8,
    pub status: I2cSlotStatus,
    pub guessed_family: String,
    pub bound_name: Option<String>,
    pub bound_driver: Option<String>,
}

/// Read-modify-write helper that updates only bits selected by `mask` with corresponding bits from `value`.
pub fn compute_masked_byte(cur: u8, mask: u8, value: u8) -> u8 {
    (cur & !mask) | (value & mask)
}

/// Compute `(next_direction_reg, next_output_reg)` for PCA9534/TCA9534/PCA9535/TCA9535 expanders.
///
/// On PCA953x/TCA953x chips, direction bit `0` selects output and `1` selects input.
/// Output bits covered by `bit_mask` are driven high when `assert_on ^ active_low` is true, else low.
pub fn compute_pca953x_dir_and_out(
    cur_dir: u8,
    cur_out: u8,
    bit_mask: u8,
    assert_on: bool,
    active_low: bool,
) -> (u8, u8) {
    let next_dir = cur_dir & !bit_mask;
    let drive_high = assert_on ^ active_low;
    let next_out = if drive_high {
        cur_out | bit_mask
    } else {
        cur_out & !bit_mask
    };
    (next_dir, next_out)
}

/// Compute the next 8-bit port latch byte for PCF8574 expanders.
pub fn compute_pcf8574_out(cur_out: u8, bit_mask: u8, assert_on: bool, active_low: bool) -> u8 {
    if assert_on ^ active_low {
        cur_out | bit_mask
    } else {
        cur_out & !bit_mask
    }
}

/// Non-destructively scan all available Linux I2C buses across standard GPIO expander address ranges
/// (`0x20..=0x27` for PCA9534/TCA9534/PCA9535/PCF8574 and `0x38..=0x3F` for A-suffix variants).
///
/// Never performs any I2C write operations.
pub fn discover_m2_power_expanders() -> Result<Vec<M2ExpanderCandidate>, String> {
    let mut candidates = Vec::new();
    let ranges: &[(u8, u8, &str)] = &[
        (0x20, 0x27, "pca9534/tca9534/pca9535/pcf8574"),
        (0x38, 0x3F, "pca9534a/tca9534a/pcf8574a"),
    ];

    for bus in list_buses() {
        let mut seen_addrs = BTreeSet::new();
        if bus.has_dev_node {
            for &(first, last, family) in ranges {
                if let Ok(entries) = scan_bus_read_only(bus.bus, first, last) {
                    for e in entries {
                        if matches!(
                            e.status,
                            I2cSlotStatus::Present | I2cSlotStatus::BusyByDriver
                        ) {
                            seen_addrs.insert(e.address);
                            candidates.push(M2ExpanderCandidate {
                                bus: bus.bus,
                                device: bus.device.clone(),
                                bus_name: bus.name.clone(),
                                address: e.address,
                                status: e.status,
                                guessed_family: family.to_string(),
                                bound_name: e.name,
                                bound_driver: e.driver,
                            });
                        }
                    }
                }
            }
        }

        // Also surface any kernel-bound expander in sysfs even if `/dev/i2c-*` is unavailable.
        for dev in bus.bound_devices {
            if seen_addrs.contains(&dev.address) {
                continue;
            }
            if let Some(&(_, _, family)) = ranges
                .iter()
                .find(|&&(first, last, _)| (first..=last).contains(&dev.address))
            {
                candidates.push(M2ExpanderCandidate {
                    bus: bus.bus,
                    device: bus.device.clone(),
                    bus_name: bus.name.clone(),
                    address: dev.address,
                    status: if dev.driver.is_some() {
                        I2cSlotStatus::BusyByDriver
                    } else {
                        I2cSlotStatus::Present
                    },
                    guessed_family: family.to_string(),
                    bound_name: Some(dev.name),
                    bound_driver: dev.driver,
                });
            }
        }
    }

    candidates.sort_by_key(|c| (c.bus, c.address));
    Ok(candidates)
}

fn drive_m2_pins(
    cfg: &M2PowerConfig,
    addr: u8,
    target_on: bool,
    steps: &mut Vec<M2PowerStep>,
) -> Result<(), String> {
    let phase = if target_on { "on" } else { "off" };
    match cfg.profile {
        M2PowerProfile::Pca9534
        | M2PowerProfile::Tca9534
        | M2PowerProfile::Pca9535
        | M2PowerProfile::Tca9535 => {
            let (def_cfg, def_out) = cfg.profile.default_regs();
            let dir_reg = cfg.config_reg.or(def_cfg).unwrap_or(0x03);
            let out_reg = cfg.output_reg.or(def_out).unwrap_or(0x01);

            let cur_dir = smbus_get(cfg.bus, addr, Some(dir_reg), SmbusMode::Byte)? as u8;
            let cur_out = smbus_get(cfg.bus, addr, Some(out_reg), SmbusMode::Byte)? as u8;
            let (next_dir, next_out) = compute_pca953x_dir_and_out(
                cur_dir,
                cur_out,
                cfg.bit_mask,
                target_on,
                cfg.active_low,
            );

            // Program output latch before switching direction to output to avoid glitches.
            smbus_set(cfg.bus, addr, out_reg, u16::from(next_out), SmbusMode::Byte)?;
            steps.push(M2PowerStep {
                action: format!("write-output-{phase}"),
                register: Some(out_reg),
                before: Some(cur_out),
                after: Some(next_out),
                detail: format!(
                    "{} output reg 0x{out_reg:02x}: 0x{cur_out:02x} -> 0x{next_out:02x} (mask=0x{:02x}, active_low={})",
                    cfg.profile, cfg.bit_mask, cfg.active_low
                ),
            });

            smbus_set(cfg.bus, addr, dir_reg, u16::from(next_dir), SmbusMode::Byte)?;
            steps.push(M2PowerStep {
                action: format!("write-direction-{phase}"),
                register: Some(dir_reg),
                before: Some(cur_dir),
                after: Some(next_dir),
                detail: format!(
                    "{} direction reg 0x{dir_reg:02x}: 0x{cur_dir:02x} -> 0x{next_dir:02x} (0=output)",
                    cfg.profile
                ),
            });
            Ok(())
        }
        M2PowerProfile::Pcf8574 => {
            if let Some(out_reg) = cfg.output_reg {
                let cur = smbus_get(cfg.bus, addr, Some(out_reg), SmbusMode::Byte)? as u8;
                let next = compute_pcf8574_out(cur, cfg.bit_mask, target_on, cfg.active_low);
                smbus_set(cfg.bus, addr, out_reg, u16::from(next), SmbusMode::Byte)?;
                steps.push(M2PowerStep {
                    action: format!("write-pcf8574-{phase}"),
                    register: Some(out_reg),
                    before: Some(cur),
                    after: Some(next),
                    detail: format!(
                        "pcf8574 reg 0x{out_reg:02x}: 0x{cur:02x} -> 0x{next:02x} (mask=0x{:02x}, active_low={})",
                        cfg.bit_mask, cfg.active_low
                    ),
                });
            } else {
                let cur = smbus_get(cfg.bus, addr, None, SmbusMode::ByteNoReg)? as u8;
                let next = compute_pcf8574_out(cur, cfg.bit_mask, target_on, cfg.active_low);
                smbus_set(cfg.bus, addr, 0, u16::from(next), SmbusMode::ByteNoReg)?;
                steps.push(M2PowerStep {
                    action: format!("write-pcf8574-{phase}"),
                    register: None,
                    before: Some(cur),
                    after: Some(next),
                    detail: format!(
                        "pcf8574 direct byte: 0x{cur:02x} -> 0x{next:02x} (mask=0x{:02x}, active_low={})",
                        cfg.bit_mask, cfg.active_low
                    ),
                });
            }
            Ok(())
        }
        M2PowerProfile::Custom => {
            let out_reg = cfg
                .output_reg
                .ok_or_else(|| "custom M.2 power profile requires 'output_reg'".to_string())?;
            let raw_val = cfg
                .raw_value
                .ok_or_else(|| "custom M.2 power profile requires 'raw_value'".to_string())?;
            let desired = if target_on { raw_val } else { !raw_val };
            if cfg.bit_mask != 0 {
                let cur = smbus_get(cfg.bus, addr, Some(out_reg), SmbusMode::Byte)? as u8;
                let next = compute_masked_byte(cur, cfg.bit_mask, desired);
                smbus_set(cfg.bus, addr, out_reg, u16::from(next), SmbusMode::Byte)?;
                steps.push(M2PowerStep {
                    action: format!("write-custom-rmw-{phase}"),
                    register: Some(out_reg),
                    before: Some(cur),
                    after: Some(next),
                    detail: format!(
                        "custom masked RMW reg 0x{out_reg:02x}: 0x{cur:02x} -> 0x{next:02x} (mask=0x{:02x}, desired=0x{desired:02x})",
                        cfg.bit_mask
                    ),
                });
            } else {
                let next = if target_on { raw_val } else { 0x00 };
                smbus_set(cfg.bus, addr, out_reg, u16::from(next), SmbusMode::Byte)?;
                steps.push(M2PowerStep {
                    action: format!("write-custom-direct-{phase}"),
                    register: Some(out_reg),
                    before: None,
                    after: Some(next),
                    detail: format!("custom direct write reg 0x{out_reg:02x} = 0x{next:02x}"),
                });
            }
            Ok(())
        }
    }
}

/// OR-64: Hard cap for M.2 power reset-pulse and settle delays so a huge value can never
/// stall management or hang boot indefinitely.
pub const MAX_M2_POWER_DELAY_MS: u64 = 5_000;

fn apply_m2_power_state(cfg: &M2PowerConfig, power_on: bool) -> Result<M2PowerReport, String> {
    let addr = cfg.validate()?;
    let mut steps = Vec::new();
    let reset_pulse_ms = cfg.reset_pulse_ms.min(MAX_M2_POWER_DELAY_MS);
    let settle_ms = cfg.settle_ms.min(MAX_M2_POWER_DELAY_MS);

    if power_on && reset_pulse_ms > 0 {
        drive_m2_pins(cfg, addr, false, &mut steps)?;
        std::thread::sleep(Duration::from_millis(reset_pulse_ms));
        steps.push(M2PowerStep {
            action: "reset-pulse".into(),
            register: None,
            before: None,
            after: None,
            detail: format!("held power off for {reset_pulse_ms} ms before asserting power on"),
        });
    }

    drive_m2_pins(cfg, addr, power_on, &mut steps)?;

    let pci_rescan_status = if power_on {
        if settle_ms > 0 {
            std::thread::sleep(Duration::from_millis(settle_ms));
            steps.push(M2PowerStep {
                action: "settle".into(),
                register: None,
                before: None,
                after: None,
                detail: format!("waited {settle_ms} ms for M.2 modem rails to settle"),
            });
        }
        if cfg.pci_rescan {
            match fs::write("/sys/bus/pci/rescan", "1\n") {
                Ok(()) => {
                    steps.push(M2PowerStep {
                        action: "pci-rescan".into(),
                        register: None,
                        before: None,
                        after: None,
                        detail: "triggered /sys/bus/pci/rescan".into(),
                    });
                    "rescanned".to_string()
                }
                Err(e) => {
                    steps.push(M2PowerStep {
                        action: "pci-rescan".into(),
                        register: None,
                        before: None,
                        after: None,
                        detail: format!("skipped /sys/bus/pci/rescan ({e})"),
                    });
                    format!("skipped ({e})")
                }
            }
        } else {
            "disabled".to_string()
        }
    } else {
        "not-applicable".to_string()
    };

    Ok(M2PowerReport {
        bus: cfg.bus,
        address: cfg.address,
        profile: cfg.profile,
        power_on,
        steps,
        pci_rescan_status,
    })
}

/// Assert M.2 WWAN slot power ON via pure-Rust I2C/SMBus (`i2cdev`), with optional reset pulse & PCI rescan.
pub fn apply_m2_power_on(cfg: &M2PowerConfig) -> Result<M2PowerReport, String> {
    apply_m2_power_state(cfg, true)
}

/// De-assert M.2 WWAN slot power OFF via pure-Rust I2C/SMBus (`i2cdev`).
pub fn apply_m2_power_off(cfg: &M2PowerConfig) -> Result<M2PowerReport, String> {
    apply_m2_power_state(cfg, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "openros-i2c-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn parses_hex_and_decimal_and_validates_7bit_range() {
        assert_eq!(parse_u8_hex_or_dec("0x48").unwrap(), 0x48);
        assert_eq!(parse_u8_hex_or_dec("0X1a").unwrap(), 0x1A);
        assert_eq!(parse_u8_hex_or_dec("72").unwrap(), 72);
        assert!(parse_u8_hex_or_dec("0x100").is_err());

        assert_eq!(parse_u16_hex_or_dec("0x1234").unwrap(), 0x1234);
        assert_eq!(parse_u16_hex_or_dec("4660").unwrap(), 4660);

        assert!(validate_i2c_address(0x02).is_err());
        assert_eq!(validate_i2c_address(0x03).unwrap(), 0x03);
        assert_eq!(validate_i2c_address(0x77).unwrap(), 0x77);
        assert!(validate_i2c_address(0x78).is_err());

        assert_eq!(SmbusMode::parse("b").unwrap(), SmbusMode::Byte);
        assert_eq!(SmbusMode::parse("word").unwrap(), SmbusMode::Word);
        assert_eq!(SmbusMode::parse("c").unwrap(), SmbusMode::ByteNoReg);
        assert!(SmbusMode::parse("invalid").is_err());
    }

    #[test]
    fn decodes_jc42_lm75_and_ina219_smbus_registers() {
        // JC42: +42.5 C = 42.5 / 0.0625 = 680 = 0x02A8 (with upper status bits set in [15:13])
        let jc_pos = decode_jc42_temp_c(0xC2A8).unwrap();
        assert!((jc_pos - 42.5).abs() < 1e-6);

        // JC42: -10.25 C = -164 => 8192 - 164 = 8028 = 0x1F5C
        let jc_neg = decode_jc42_temp_c(0x1F5C).unwrap();
        assert!((jc_neg - (-10.25)).abs() < 1e-6);

        // LM75/TMP75: +35.5 C => 35.5 / 0.0625 = 568 = 0x0238; << 4 = 0x2380
        let lm_pos = decode_lm75_temp_c(0x2380).unwrap();
        assert!((lm_pos - 35.5).abs() < 1e-6);

        // LM75: -5.0 C => -80 = 0xFFB0; << 4 = 0xFB00
        let lm_neg = decode_lm75_temp_c(0xFB00).unwrap();
        assert!((lm_neg - (-5.0)).abs() < 1e-6);

        // INA219: 12.00 V => 3000 * 4mV => (3000 << 3) = 0x5DC0
        let volts = decode_ina219_bus_volts(3000u16 << 3).unwrap();
        assert!((volts - 12.0).abs() < 1e-6);
        assert!(decode_ina219_bus_volts(0xFFFF).is_none());
        assert!(decode_ina219_bus_volts((3000u16 << 3) | 1).is_none());
    }

    #[test]
    fn discovers_sysfs_smbus_buses_and_hwmon_sensors() {
        let root = temp_dir("sysfs");
        let sys_i2c = root.join("sys_i2c");
        let dev_dir = root.join("dev");
        fs::create_dir_all(sys_i2c.join("i2c-0")).unwrap();
        fs::create_dir_all(sys_i2c.join("i2c-1")).unwrap();
        fs::create_dir_all(sys_i2c.join("0-0018/hwmon/hwmon3")).unwrap();
        fs::create_dir_all(&dev_dir).unwrap();

        fs::write(sys_i2c.join("i2c-0/name"), "SMBus I801 adapter at efa0\n").unwrap();
        fs::write(sys_i2c.join("i2c-1/name"), "i915 gmbus dpb\n").unwrap();
        fs::write(dev_dir.join("i2c-0"), "").unwrap();

        fs::write(sys_i2c.join("0-0018/name"), "jc42\n").unwrap();
        fs::write(sys_i2c.join("0-0018/hwmon/hwmon3/name"), "jc42\n").unwrap();
        fs::write(sys_i2c.join("0-0018/hwmon/hwmon3/temp1_input"), "41250\n").unwrap();
        fs::write(sys_i2c.join("0-0018/hwmon/hwmon3/temp1_label"), "SODIMM\n").unwrap();
        fs::write(sys_i2c.join("0-0018/hwmon/hwmon3/in0_input"), "3310\n").unwrap();

        let buses = list_buses_in(&sys_i2c, &dev_dir);
        assert_eq!(buses.len(), 2);
        assert_eq!(buses[0].bus, 0);
        assert_eq!(buses[0].adapter_type, "smbus");
        assert!(buses[0].has_dev_node);
        assert_eq!(buses[0].bound_devices.len(), 1);
        assert_eq!(buses[0].bound_devices[0].address, 0x18);
        assert_eq!(buses[1].adapter_type, "i2c");
        assert!(!buses[1].has_dev_node);

        let (sensors, seen) = read_smbus_hwmon_sensors_in(&sys_i2c);
        assert!(seen.contains("hwmon3"));
        assert_eq!(sensors.len(), 2);
        assert_eq!(sensors[0].name, "smbus-jc42-in0");
        assert_eq!(sensors[0].value, "3.31");
        assert_eq!(sensors[0].unit, "V");
        assert_eq!(sensors[1].name, "smbus-jc42-SODIMM");
        assert_eq!(sensors[1].value, "41.2");
        assert_eq!(sensors[1].unit, "C");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn formats_scan_grid_and_dump_table() {
        let entries = vec![
            I2cScanEntry {
                address: 0x18,
                status: I2cSlotStatus::BusyByDriver,
                name: Some("jc42".into()),
                driver: Some("jc42".into()),
            },
            I2cScanEntry {
                address: 0x48,
                status: I2cSlotStatus::Present,
                name: None,
                driver: None,
            },
            I2cScanEntry {
                address: 0x49,
                status: I2cSlotStatus::Empty,
                name: None,
                driver: None,
            },
        ];
        let grid = format_scan_grid(0, &entries);
        assert!(grid.contains("(i2c-0)"));
        assert!(grid.contains("UU"));
        assert!(grid.contains("48"));
        assert!(grid.contains("--"));

        let mut bytes = BTreeMap::new();
        bytes.insert(0x00, Some(0x41)); // 'A'
        bytes.insert(0x01, Some(0x00)); // '.'
        bytes.insert(0x02, None); // 'X'
        let dump = format_dump_table(0, 0x50, 0x00, 0x02, &bytes);
        assert!(dump.contains("41 00 XX"));
        assert!(dump.contains("A.X"));
    }

    #[test]
    fn m2_power_profiles_bit_math_and_validation() {
        assert_eq!(
            M2PowerProfile::parse("pca9534").unwrap(),
            M2PowerProfile::Pca9534
        );
        assert_eq!(
            M2PowerProfile::parse("TCA9534").unwrap(),
            M2PowerProfile::Tca9534
        );
        assert_eq!(
            M2PowerProfile::parse("pca9535").unwrap(),
            M2PowerProfile::Pca9535
        );
        assert_eq!(
            M2PowerProfile::parse("tca9535").unwrap(),
            M2PowerProfile::Tca9535
        );
        assert_eq!(
            M2PowerProfile::parse("pcf8574").unwrap(),
            M2PowerProfile::Pcf8574
        );
        assert_eq!(
            M2PowerProfile::parse("custom").unwrap(),
            M2PowerProfile::Custom
        );
        assert!(M2PowerProfile::parse("unknown").is_err());
        assert_eq!(M2PowerProfile::Pca9534.to_string(), "pca9534");
        assert_eq!(
            M2PowerProfile::Pca9534.default_regs(),
            (Some(0x03), Some(0x01))
        );
        assert_eq!(
            M2PowerProfile::Tca9535.default_regs(),
            (Some(0x06), Some(0x02))
        );

        // PCA953x active-high: asserting ON clears dir bits (output) and sets output bits
        let (dir_on, out_on) = compute_pca953x_dir_and_out(0xFF, 0x80, 0x03, true, false);
        assert_eq!(dir_on, 0xFC);
        assert_eq!(out_on, 0x83);

        // PCA953x active-high: asserting OFF keeps dir output and clears output bits (preserving bit 7)
        let (dir_off, out_off) = compute_pca953x_dir_and_out(0xFC, 0x83, 0x03, false, false);
        assert_eq!(dir_off, 0xFC);
        assert_eq!(out_off, 0x80);

        // PCA953x active-low (e.g. active-low reset/enable pin): asserting ON drives bits LOW
        let (dir_al_on, out_al_on) = compute_pca953x_dir_and_out(0xFF, 0xFF, 0x04, true, true);
        assert_eq!(dir_al_on, 0xFB);
        assert_eq!(out_al_on, 0xFB);

        // PCA953x active-low: asserting OFF drives bits HIGH
        let (dir_al_off, out_al_off) = compute_pca953x_dir_and_out(0xFB, 0xFB, 0x04, false, true);
        assert_eq!(dir_al_off, 0xFB);
        assert_eq!(out_al_off, 0xFF);

        // PCF8574 active-high and active-low
        assert_eq!(compute_pcf8574_out(0xF0, 0x02, true, false), 0xF2);
        assert_eq!(compute_pcf8574_out(0xF2, 0x02, false, false), 0xF0);
        assert_eq!(compute_pcf8574_out(0xFF, 0x08, true, true), 0xF7);

        // Masked RMW preserves unmasked bits
        assert_eq!(
            compute_masked_byte(0b1010_0101, 0b0000_1111, 0b1111_0010),
            0b1010_0010
        );

        // Config validation
        let valid_default = M2PowerConfig::default();
        assert_eq!(valid_default.validate().unwrap(), 0x20);

        let bad_addr = M2PowerConfig {
            address: 0x02,
            ..Default::default()
        };
        assert!(bad_addr.validate().is_err());

        let bad_addr_wide = M2PowerConfig {
            address: 0x100,
            ..Default::default()
        };
        assert!(bad_addr_wide.validate().is_err());

        for &sens in &[0x08u8, 0x0C, 0x30, 0x37, 0x50, 0x57, 0x61] {
            assert!(is_sensitive_i2c_write_address(sens));
            let sens_cfg = M2PowerConfig {
                address: u16::from(sens),
                ..Default::default()
            };
            assert!(sens_cfg.validate().is_err());
            assert!(smbus_set(0, sens, 0x00, 0x01, SmbusMode::Byte).is_err());
        }
        assert!(!is_sensitive_i2c_write_address(0x20));

        let bad_pulse = M2PowerConfig {
            reset_pulse_ms: MAX_M2_RESET_PULSE_MS + 1,
            ..Default::default()
        };
        assert!(bad_pulse.validate().is_err());

        let bad_settle = M2PowerConfig {
            settle_ms: MAX_M2_SETTLE_MS + 1,
            ..Default::default()
        };
        assert!(bad_settle.validate().is_err());

        let bad_mask = M2PowerConfig {
            bit_mask: 0,
            ..Default::default()
        };
        assert!(bad_mask.validate().is_err());

        let bad_custom = M2PowerConfig {
            profile: M2PowerProfile::Custom,
            output_reg: Some(0x01),
            raw_value: None,
            ..Default::default()
        };
        assert!(bad_custom.validate().is_err());

        let ok_custom = M2PowerConfig {
            profile: M2PowerProfile::Custom,
            output_reg: Some(0x01),
            raw_value: Some(0x05),
            bit_mask: 0x0F,
            ..Default::default()
        };
        assert_eq!(ok_custom.validate().unwrap(), 0x20);

        // Non-destructive discovery should never panic/fail even without I2C hardware
        assert!(discover_m2_power_expanders().is_ok());
    }
}
