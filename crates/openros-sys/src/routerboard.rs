//! Pure-Rust MikroTik RouterBOARD & SPI NOR MTD hardware inspection and GPIO control.
//!
//! Targets MIPSBE MikroTik RouterBOARD 16 MB SPI NOR devices such as the **mAP 2nD (`RBmAP2nD`,
//! QCA9531/QCA9533 `ath79`, 64 MB RAM, 16 MB SPI NOR Flash)**. Keeps `#![forbid(unsafe_code)]`
//! across the entire workspace by interacting solely with Linux `/sys/firmware/mikrotik/hard_config`,
//! `/proc/mtd`, and `/sys/class/gpio`.

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Usable `firmware` MTD partition ceiling on 16 MB SPI NOR MikroTik RouterBOARDs (`16256 KiB`).
pub const RBMAP2ND_FIRMWARE_MAX_BYTES: u64 = 16_256 * 1024;
/// Default minimum JFFS2 overlay headroom (`1 MiB`) reserved above kernel+SquashFS on 16 MB SPI.
pub const DEFAULT_MIN_JFFS2_RESERVE_BYTES: u64 = 1_048_576;
/// Minimum allowed USB power-reset pulse duration in milliseconds.
pub const MIN_USB_RESET_MS: u64 = 100;
/// Maximum allowed USB power-reset pulse duration in milliseconds (prevents daemon/boot hangs).
pub const MAX_USB_RESET_MS: u64 = 10_000;

/// Single Linux MTD flash partition parsed from `/proc/mtd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtdPartition {
    pub index: u32,
    pub dev: String,
    pub size_bytes: u64,
    pub erasesize_bytes: u64,
    pub name: String,
}

/// Hardware summary for a MikroTik RouterBOARD (or generic host fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterBoardInfo {
    pub arch: String,
    pub model: String,
    pub board_identifier: Option<String>,
    pub serial_number: Option<String>,
    pub mac_base: Option<String>,
    pub firmware_version: Option<String>,
    pub flash_total_bytes: u64,
    pub firmware_partition_bytes: Option<u64>,
    pub mtd_partitions: Vec<MtdPartition>,
    pub poe_out_state: Option<bool>,
    pub usb_power_state: Option<bool>,
}

/// Parse Linux `/proc/mtd` content into structured [`MtdPartition`] records.
///
/// Expected line format: `mtd4: 00fe0000 00010000 "firmware"`
pub fn parse_proc_mtd(content: &str) -> Vec<MtdPartition> {
    let mut parts = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("dev:") {
            continue;
        }
        let Some((dev_part, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let dev_name = dev_part.trim();
        let Some(idx_str) = dev_name.strip_prefix("mtd") else {
            continue;
        };
        let Ok(index) = idx_str.parse::<u32>() else {
            continue;
        };

        let mut tokens = rest.split_whitespace();
        let Some(size_hex) = tokens.next() else {
            continue;
        };
        let Some(erase_hex) = tokens.next() else {
            continue;
        };
        let (Ok(size_bytes), Ok(erasesize_bytes)) = (
            u64::from_str_radix(size_hex, 16),
            u64::from_str_radix(erase_hex, 16),
        ) else {
            continue;
        };

        let name = if let (Some(q1), Some(q2)) = (rest.find('"'), rest.rfind('"'))
            && q2 > q1
        {
            rest[q1 + 1..q2].to_string()
        } else {
            tokens.next().unwrap_or("").trim_matches('"').to_string()
        };

        parts.push(MtdPartition {
            index,
            dev: format!("/dev/{dev_name}"),
            size_bytes,
            erasesize_bytes,
            name,
        });
    }
    parts.sort_by_key(|p| p.index);
    parts
}

/// Validate that a `sysupgrade.bin` image fits inside the SPI NOR `firmware` MTD partition while
/// preserving at least `min_jffs2_reserve_bytes` for the writable JFFS2 `rootfs_data` overlay.
///
/// Returns `Ok(remaining_jffs2_bytes)` on success or a descriptive error if the image is empty or
/// exceeds the safe budget.
pub fn validate_spi_flash_image(
    image_bytes: u64,
    firmware_part_bytes: u64,
    min_jffs2_reserve_bytes: u64,
) -> Result<u64, String> {
    if image_bytes == 0 {
        return Err("SPI flash image size cannot be zero".into());
    }
    if firmware_part_bytes == 0 {
        return Err("target SPI firmware MTD partition size cannot be zero".into());
    }
    if min_jffs2_reserve_bytes >= firmware_part_bytes {
        return Err(format!(
            "JFFS2 reserve ({min_jffs2_reserve_bytes} B) exceeds or equals firmware partition ({firmware_part_bytes} B)"
        ));
    }
    let max_allowed = firmware_part_bytes - min_jffs2_reserve_bytes;
    if image_bytes > max_allowed {
        return Err(format!(
            "SPI flash image ({} KiB / {image_bytes} B) exceeds safe 16 MB flash budget ({} KiB max, preserving {} KiB JFFS2 overlay inside {} KiB firmware partition)",
            image_bytes.div_ceil(1024),
            max_allowed / 1024,
            min_jffs2_reserve_bytes / 1024,
            firmware_part_bytes / 1024
        ));
    }
    Ok(firmware_part_bytes - image_bytes)
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| {
            s.trim_matches(|c: char| c.is_whitespace() || c == '\0')
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

fn read_gpio_bool(gpio_root: &Path, candidates: &[&str], active_low: bool) -> Option<bool> {
    for name in candidates {
        let val_path = gpio_root.join(name).join("value");
        if let Some(raw) = read_trimmed_file(&val_path) {
            let level = match raw.as_str() {
                "1" => true,
                "0" => false,
                _ => continue,
            };
            return Some(if active_low { !level } else { level });
        }
    }
    None
}

/// Read live MikroTik RouterBOARD hardware metadata, MTD layout, and PoE/USB GPIO states.
pub fn read_routerboard_info() -> RouterBoardInfo {
    read_routerboard_info_from_roots(
        Path::new("/sys/firmware/mikrotik/hard_config"),
        Path::new("/proc/mtd"),
        Path::new("/sys/class/gpio"),
    )
}

/// Testable RouterBOARD hardware reader accepting mock `rb_sysfs`, `proc_mtd`, and `gpio_root` paths.
pub fn read_routerboard_info_from_roots(
    rb_sysfs: &Path,
    proc_mtd: &Path,
    gpio_root: &Path,
) -> RouterBoardInfo {
    let model = read_trimmed_file(&rb_sysfs.join("product_name"))
        .unwrap_or_else(|| format!("Generic {}", std::env::consts::ARCH));
    let board_identifier = read_trimmed_file(&rb_sysfs.join("board_identifier"));
    let serial_number = read_trimmed_file(&rb_sysfs.join("serial_number"));
    let mac_base = read_trimmed_file(&rb_sysfs.join("mac_base"));
    let firmware_version = read_trimmed_file(&rb_sysfs.join("booter_version"));

    let mtd_partitions = fs::read_to_string(proc_mtd)
        .map(|s| parse_proc_mtd(&s))
        .unwrap_or_default();

    // Sum top-level partitions (avoid double-counting sub-partitions if `firmware` contains kernel/rootfs)
    let has_split_subparts = mtd_partitions.iter().any(|p| p.name == "firmware")
        && mtd_partitions
            .iter()
            .any(|p| p.name == "kernel" || p.name == "rootfs" || p.name == "rootfs_data");
    let flash_total_bytes: u64 = mtd_partitions
        .iter()
        .filter(|p| {
            if has_split_subparts {
                !matches!(p.name.as_str(), "kernel" | "rootfs" | "rootfs_data")
            } else {
                true
            }
        })
        .map(|p| p.size_bytes)
        .fold(0u64, u64::saturating_add);

    let firmware_partition_bytes = mtd_partitions
        .iter()
        .find(|p| p.name == "firmware")
        .map(|p| p.size_bytes);

    // RBmAP2nD: ETH2 passive PoE-Out is SoC GPIO 14 (active-high); USB power is 74HC595 bit 5 (active-low).
    let poe_out_state = read_gpio_bool(gpio_root, &["enable-poe", "gpio14"], false);
    let usb_power_state = read_gpio_bool(gpio_root, &["usb-power"], true);

    RouterBoardInfo {
        arch: std::env::consts::ARCH.to_string(),
        model,
        board_identifier,
        serial_number,
        mac_base,
        firmware_version,
        flash_total_bytes,
        firmware_partition_bytes,
        mtd_partitions,
        poe_out_state,
        usb_power_state,
    }
}

/// Toggle passive PoE-Out on ETH2 (RBmAP2nD SoC `gpio 14`, active-high, 500 mA max).
pub fn set_poe_out(enabled: bool) -> Result<String, String> {
    set_poe_out_in(Path::new("/sys/class/gpio"), enabled)
}

fn set_poe_out_in(gpio_root: &Path, enabled: bool) -> Result<String, String> {
    let val = if enabled { "1\n" } else { "0\n" };
    for name in ["enable-poe", "gpio14"] {
        let p = gpio_root.join(name).join("value");
        if p.exists() {
            fs::write(&p, val)
                .map_err(|e| format!("failed to write PoE-Out GPIO '{}': {e}", p.display()))?;
            return Ok(format!(
                "ETH2 PoE-Out {} via {}",
                if enabled { "enabled" } else { "disabled" },
                p.display()
            ));
        }
    }
    Err(
        "PoE-Out GPIO (/sys/class/gpio/enable-poe or gpio14) not present on this hardware"
            .to_string(),
    )
}

/// Validate and pulse microUSB power off then on via RBmAP2nD `74HC595` `gpio_ext 5` (active-low).
///
/// Strictly bounds `duration_ms` to `100..=10_000` ms so callers cannot stall the daemon or boot.
pub fn pulse_usb_power_reset(duration_ms: u64) -> Result<String, String> {
    pulse_usb_power_reset_in(Path::new("/sys/class/gpio"), duration_ms)
}

fn pulse_usb_power_reset_in(gpio_root: &Path, duration_ms: u64) -> Result<String, String> {
    if !(MIN_USB_RESET_MS..=MAX_USB_RESET_MS).contains(&duration_ms) {
        return Err(format!(
            "duration-ms {duration_ms} out of safe range ({MIN_USB_RESET_MS}..={MAX_USB_RESET_MS} ms)"
        ));
    }
    let p = gpio_root.join("usb-power").join("value");
    if !p.exists() {
        return Err(
            "USB power GPIO (/sys/class/gpio/usb-power/value) not present on this hardware"
                .to_string(),
        );
    }
    // RBmAP2nD usb-power is active-low (`1` = power off, `0` = power on).
    fs::write(&p, "1\n")
        .map_err(|e| format!("failed to power off USB GPIO '{}': {e}", p.display()))?;
    std::thread::sleep(Duration::from_millis(duration_ms));
    fs::write(&p, "0\n")
        .map_err(|e| format!("failed to restore USB GPIO '{}': {e}", p.display()))?;
    Ok(format!(
        "USB power reset pulsed off for {duration_ms} ms and restored via {}",
        p.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "openros-rb-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp routerboard test dir");
        dir
    }

    #[test]
    fn parses_16mb_mikrotik_spi_proc_mtd_layout() {
        let sample = "\
dev:    size   erasesize  name
mtd0: 00010000 00010000 \"routerboot\"
mtd1: 00001000 00001000 \"hard_config\"
mtd2: 00001000 00001000 \"soft_config\"
mtd3: 0000e000 00001000 \"bios\"
mtd4: 00fe0000 00010000 \"firmware\"
mtd5: 00240000 00010000 \"kernel\"
mtd6: 00da0000 00010000 \"rootfs\"
mtd7: 00500000 00010000 \"rootfs_data\"
";
        let parts = parse_proc_mtd(sample);
        assert_eq!(parts.len(), 8);
        assert_eq!(parts[0].dev, "/dev/mtd0");
        assert_eq!(parts[0].name, "routerboot");
        assert_eq!(parts[0].size_bytes, 65_536);
        assert_eq!(parts[4].name, "firmware");
        assert_eq!(parts[4].size_bytes, RBMAP2ND_FIRMWARE_MAX_BYTES);
        assert_eq!(parts[4].erasesize_bytes, 65_536);
    }

    #[test]
    fn validates_16mb_spi_flash_image_budget_strictly() {
        // 12 MiB image inside 16256 KiB firmware partition -> leaves 4256 KiB for JFFS2
        let rem = validate_spi_flash_image(
            12 * 1024 * 1024,
            RBMAP2ND_FIRMWARE_MAX_BYTES,
            DEFAULT_MIN_JFFS2_RESERVE_BYTES,
        )
        .unwrap();
        assert_eq!(rem, RBMAP2ND_FIRMWARE_MAX_BYTES - 12 * 1024 * 1024);

        // Exact boundary (15232 KiB) passes with 1 MiB JFFS2 remaining
        let exact_max = RBMAP2ND_FIRMWARE_MAX_BYTES - DEFAULT_MIN_JFFS2_RESERVE_BYTES;
        assert_eq!(
            validate_spi_flash_image(
                exact_max,
                RBMAP2ND_FIRMWARE_MAX_BYTES,
                DEFAULT_MIN_JFFS2_RESERVE_BYTES
            )
            .unwrap(),
            DEFAULT_MIN_JFFS2_RESERVE_BYTES
        );

        // Overflow by 1 byte fails
        assert!(
            validate_spi_flash_image(
                exact_max + 1,
                RBMAP2ND_FIRMWARE_MAX_BYTES,
                DEFAULT_MIN_JFFS2_RESERVE_BYTES
            )
            .is_err()
        );

        // Zero size rejected
        assert!(
            validate_spi_flash_image(
                0,
                RBMAP2ND_FIRMWARE_MAX_BYTES,
                DEFAULT_MIN_JFFS2_RESERVE_BYTES
            )
            .is_err()
        );
    }

    #[test]
    fn reads_mock_rbmap2nd_sysfs_mtd_and_gpios_and_validates_bounds() {
        let root = temp_dir("rbmap2nd");
        let rb = root.join("hard_config");
        let gpio = root.join("gpio");
        let mtd_file = root.join("proc_mtd");

        fs::create_dir_all(&rb).unwrap();
        fs::create_dir_all(gpio.join("enable-poe")).unwrap();
        fs::create_dir_all(gpio.join("usb-power")).unwrap();

        fs::write(rb.join("product_name"), "RBmAP2nD\n").unwrap();
        fs::write(rb.join("board_identifier"), "map-2n\n").unwrap();
        fs::write(rb.join("serial_number"), "H8B12345678\n").unwrap();
        fs::write(rb.join("mac_base"), "48:8f:5a:11:22:30\n").unwrap();
        fs::write(rb.join("booter_version"), "7.14.3\n").unwrap();
        fs::write(gpio.join("enable-poe/value"), "1\n").unwrap();
        fs::write(gpio.join("usb-power/value"), "0\n").unwrap(); // active-low => power ON
        fs::write(
            &mtd_file,
            "dev:    size   erasesize  name\n\
             mtd0: 00020000 00010000 \"routerboot\"\n\
             mtd1: 00fe0000 00010000 \"firmware\"\n\
             mtd2: 00240000 00010000 \"kernel\"\n\
             mtd3: 00da0000 00010000 \"rootfs\"\n",
        )
        .unwrap();

        let info = read_routerboard_info_from_roots(&rb, &mtd_file, &gpio);
        assert_eq!(info.model, "RBmAP2nD");
        assert_eq!(info.board_identifier.as_deref(), Some("map-2n"));
        assert_eq!(info.serial_number.as_deref(), Some("H8B12345678"));
        assert_eq!(info.mac_base.as_deref(), Some("48:8f:5a:11:22:30"));
        assert_eq!(info.firmware_version.as_deref(), Some("7.14.3"));
        assert_eq!(info.flash_total_bytes, 16 * 1024 * 1024);
        assert_eq!(
            info.firmware_partition_bytes,
            Some(RBMAP2ND_FIRMWARE_MAX_BYTES)
        );
        assert_eq!(info.poe_out_state, Some(true));
        assert_eq!(info.usb_power_state, Some(true));

        // PoE-Out toggle via mock GPIO
        let poe_msg = set_poe_out_in(&gpio, false).unwrap();
        assert!(poe_msg.contains("disabled"));
        assert_eq!(
            fs::read_to_string(gpio.join("enable-poe/value")).unwrap(),
            "0\n"
        );

        // USB reset duration bounds enforced strictly
        assert!(pulse_usb_power_reset_in(&gpio, 0).is_err());
        assert!(pulse_usb_power_reset_in(&gpio, 50).is_err());
        assert!(pulse_usb_power_reset_in(&gpio, 10_001).is_err());
        let usb_msg = pulse_usb_power_reset_in(&gpio, 100).unwrap();
        assert!(usb_msg.contains("100 ms"));
        assert_eq!(
            fs::read_to_string(gpio.join("usb-power/value")).unwrap(),
            "0\n"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
