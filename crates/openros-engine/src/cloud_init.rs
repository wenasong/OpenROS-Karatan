//! Lightweight native Cloud-Init (NoCloud / ConfigDrive) & Default DHCP Client bootstrapper.
//!
//! Designed for Proxmox VE, IDVE, KVM/QEMU, OpenStack, and CloudStack without Python:
//! - Detects `cidata` / `CIDATA` / `config-2` drives (ISO9660 or VFAT) on boot.
//! - Parses `meta-data`, `user-data`, and `network-config` (both Cloud-Init v1 & v2).
//! - Applies hostname, `admin` password, SSH `authorized_keys`, static IPv4 / gateway / DNS,
//!   or DHCP Client configuration idempotently (re-applies automatically if the drive hash changes).
//! - Ensures **Default DHCP Client ON** on `ether1` on first boot when no static IP or
//!   DHCP client is configured yet.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::Engine;
use openros_sys::{StateSnapshot, SystemBackend};

const CLOUD_INIT_HASH_PATH: &str = "/rw/etc/openros/.cloud-init.sha256";
const CLOUD_INIT_LOG_PATH: &str = "/run/openros-cloud-init.log";
const CLOUD_INIT_SCHEMA: &str = "v5";
const CLOUD_INIT_MOUNT: &str = "/mnt/cidata";
/// `fixed` once cloud-init key rows name their own accounts, `warned` while that still waits
/// for the drive.
const CLOUD_KEYS_STATE_PATH: &str = "/rw/etc/openros/.cloud-init-keys";
const CLOUD_KEYS_NOTICE_PATH: &str = "/rw/etc/openros/.cloud-init-keys.notice";

/// A message left by boot-init for the daemon's `/log`, returned once.
pub fn take_cloud_key_notice() -> Option<String> {
    let text = fs::read_to_string(CLOUD_KEYS_NOTICE_PATH).ok()?;
    let _ = fs::remove_file(CLOUD_KEYS_NOTICE_PATH);
    Some(text.trim().to_string()).filter(|s| !s.is_empty())
}

fn save_cloud_key_state(state: &str, notice: Option<&str>) {
    let _ = fs::create_dir_all("/rw/etc/openros");
    if let Some(text) = notice {
        let _ = fs::write(CLOUD_KEYS_NOTICE_PATH, text);
    }
    let _ = fs::write(CLOUD_KEYS_STATE_PATH, state);
}

fn ci_log(msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(CLOUD_INIT_LOG_PATH)
    {
        let _ = writeln!(f, "{msg}");
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloudInitNic {
    pub name: String,
    pub mac_address: Option<String>,
    pub dhcp4: bool,
    pub addresses: Vec<String>,
    pub gateway4: Option<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloudInitUser {
    pub name: String,
    pub password: Option<String>,
    pub ssh_authorized_keys: Vec<String>,
    /// `sudo:` as written: `None` when absent, `Some(false)` when refused.
    pub sudo: Option<bool>,
    /// `groups:` names an administrator group.
    pub admin_group: bool,
}

impl CloudInitUser {
    /// Read one `sudo:` or `groups:` value or list item.
    fn read_grant(&mut self, key: &str, value: &str) {
        let words = value
            .split([',', '[', ']', ' '])
            .map(unquote)
            .filter(|w| !w.is_empty());
        if key == "groups" {
            self.admin_group |= words
                .into_iter()
                .any(|w| matches!(w.as_str(), "sudo" | "wheel" | "admin" | "root" | "full"));
        } else if !value.is_empty() {
            let refused = matches!(
                value.to_ascii_lowercase().as_str(),
                "false" | "no" | "null" | "~" | "[]"
            );
            self.sudo = Some(!refused);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloudInitConfig {
    pub instance_id: Option<String>,
    pub hostname: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub users: Vec<CloudInitUser>,
    pub ssh_authorized_keys: Vec<String>,
    pub nics: Vec<CloudInitNic>,
    pub dns_servers: Vec<String>,
    pub runcmd: Vec<String>,
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single
                && !in_double
                && (i == 0 || line.as_bytes()[i - 1].is_ascii_whitespace()) =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn indent_of(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}

fn parse_inline_list(raw: &str) -> Vec<String> {
    let t = raw.trim();
    if t.starts_with('[') && t.ends_with(']') {
        t[1..t.len() - 1]
            .split(',')
            .map(unquote)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        let v = unquote(t);
        if v.is_empty() { vec![] } else { vec![v] }
    }
}

pub fn ipv4_mask_to_prefix(mask: &str) -> Option<u8> {
    let ip: Ipv4Addr = mask.trim().parse().ok()?;
    let bits = u32::from(ip);
    let ones = bits.leading_ones();
    if bits.trailing_zeros() + ones == 32 {
        Some(ones as u8)
    } else {
        None
    }
}

fn normalize_cidr(addr: &str, netmask: Option<&str>) -> Option<String> {
    let a = unquote(addr);
    if a.is_empty() {
        return None;
    }
    if a.contains('/') {
        let (ip_s, p_s) = a.split_once('/')?;
        let _: Ipv4Addr = ip_s.trim().parse().ok()?;
        let p: u8 = p_s.trim().parse().ok()?;
        if p <= 32 {
            return Some(format!("{}/{p}", ip_s.trim()));
        }
        return None;
    }
    let _: Ipv4Addr = a.parse().ok()?;
    let prefix = netmask.and_then(ipv4_mask_to_prefix).unwrap_or(24);
    Some(format!("{a}/{prefix}"))
}

fn is_ssh_key_str(raw: &str) -> bool {
    let cleaned = raw.trim().trim_end_matches([',', '}', ']']);
    let k = unquote(cleaned);
    k.starts_with("ssh-") || k.starts_with("ecdsa-") || k.starts_with("sk-")
}

fn is_ssh_key_continuation(s: &str) -> bool {
    let Some(first_tok) = s.split_whitespace().next() else {
        return false;
    };
    first_tok.len() >= 4
        && !first_tok.contains(':')
        && first_tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn push_ssh_key(dst: &mut Vec<String>, raw: &str) {
    let cleaned = raw.trim().trim_end_matches([',', '}', ']']);
    let k = unquote(cleaned).trim().to_string();
    if is_ssh_key_str(&k) && !dst.contains(&k) {
        dst.push(k);
    }
}

/// Push a new SSH public key, or reassemble a line-wrapped base64 continuation item
/// (e.g. when IDVE/Cloud-Init splits a multi-line pasted RSA key across YAML `- ` entries).
fn push_or_append_ssh_key(dst: &mut Vec<String>, raw: &str) {
    let cleaned = raw.trim().trim_end_matches([',', '}', ']']);
    let k = unquote(cleaned).trim().to_string();
    if k.is_empty() {
        return;
    }
    if is_ssh_key_str(&k) {
        if !dst.contains(&k) {
            dst.push(k);
        }
        return;
    }
    if is_ssh_key_continuation(&k)
        && let Some(last) = dst.last_mut()
        && last.split_whitespace().count() <= 2
    {
        last.push_str(&k);
    }
}

/// Prefer a plaintext password over a one-way Linux `crypt(3)` hash (`$6$...`) so
/// `plain_text_passwd` is never clobbered by a sibling `passwd: "$6$..."` field.
fn prefer_password(slot: &mut Option<String>, candidate: String) {
    if candidate.is_empty() {
        return;
    }
    let keep_existing = slot
        .as_deref()
        .is_some_and(|cur| !cur.is_empty() && !openros_auth::is_crypt_hash(cur))
        && openros_auth::is_crypt_hash(&candidate);
    if !keep_existing {
        *slot = Some(candidate);
    }
}

pub fn parse_meta_data(text: &str, out: &mut CloudInitConfig) {
    // [I-01] Support OpenStack ConfigDrive JSON (`openstack/latest/meta_data.json`)
    if text.trim_start().starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
    {
        if let Some(h) = val
            .get("hostname")
            .or_else(|| val.get("local-hostname"))
            .or_else(|| val.get("name"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            out.hostname = Some(h.trim().to_string());
        }
        if let Some(pk_obj) = val.get("public_keys").and_then(|v| v.as_object()) {
            for k in pk_obj.values().filter_map(|v| v.as_str()) {
                push_ssh_key(&mut out.ssh_authorized_keys, k);
            }
        } else if let Some(pk_arr) = val.get("public_keys").and_then(|v| v.as_array()) {
            for k in pk_arr.iter().filter_map(|v| v.as_str()) {
                push_ssh_key(&mut out.ssh_authorized_keys, k);
            }
        }
        if let Some(keys_arr) = val.get("keys").and_then(|v| v.as_array()) {
            for item in keys_arr {
                if let Some(data) = item.get("data").and_then(|v| v.as_str()) {
                    push_ssh_key(&mut out.ssh_authorized_keys, data);
                }
            }
        }
        if let Some(pw) = val
            .get("admin_pass")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            prefer_password(&mut out.password, pw.to_string());
        }
        return;
    }

    let mut in_pubkeys = false;
    for raw in text.lines() {
        let line = strip_inline_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if in_pubkeys {
            if let Some(rest) = line.strip_prefix("- ") {
                push_or_append_ssh_key(&mut out.ssh_authorized_keys, rest);
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key == "openssh-key"
                    || key == "ssh-key"
                    || key.chars().all(|c| c.is_ascii_digit())
                {
                    push_ssh_key(&mut out.ssh_authorized_keys, v);
                    continue;
                }
            }
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = unquote(v);
            if key == "public-keys" || key == "public_keys" {
                in_pubkeys = true;
                if !val.is_empty() {
                    for item in parse_inline_list(&val) {
                        push_ssh_key(&mut out.ssh_authorized_keys, &item);
                    }
                }
                continue;
            }
            in_pubkeys = false;
            if val.is_empty() {
                continue;
            }
            match key {
                "instance-id" | "instance_id" => out.instance_id = Some(val),
                "local-hostname" | "hostname" if out.hostname.is_none() => {
                    out.hostname = Some(val);
                }
                _ => {}
            }
        }
    }
}

pub fn parse_user_data(text: &str, out: &mut CloudInitConfig) {
    let mut section = "";
    let mut section_indent = 0usize;
    let mut in_chpasswd_list = false;
    let mut in_users = false;
    let mut users_indent = 0usize;
    let mut cur_user: Option<CloudInitUser> = None;
    let mut cur_user_sub = "";
    // Indent of the `sudo:` / `groups:` key whose list is being read.
    let mut grant_indent = 0usize;

    let flush_user = |cur: &mut Option<CloudInitUser>, out: &mut CloudInitConfig| {
        if let Some(u) = cur.take() {
            for k in &u.ssh_authorized_keys {
                push_ssh_key(&mut out.ssh_authorized_keys, k);
            }
            if !u.name.is_empty() && u.name != "default" {
                out.users.push(u);
            }
        }
    };

    for raw in text.lines() {
        let cleaned = strip_inline_comment(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let ind = indent_of(cleaned);

        if in_chpasswd_list {
            if ind <= section_indent && !trimmed.starts_with('-') {
                in_chpasswd_list = false;
            } else {
                let entry = unquote(trimmed.trim_start_matches('-').trim());
                if let Some((u, p)) = entry.split_once(':') {
                    let user = u.trim();
                    let pass = p.trim();
                    if !user.is_empty() && !pass.is_empty() {
                        if let Some(existing) = out.users.iter_mut().find(|x| x.name == user) {
                            prefer_password(&mut existing.password, pass.to_string());
                        } else {
                            out.users.push(CloudInitUser {
                                name: user.to_string(),
                                password: Some(pass.to_string()),
                                ..Default::default()
                            });
                        }
                        // Another account's password is not the default one.
                        if matches!(user, "admin" | "root") {
                            prefer_password(&mut out.password, pass.to_string());
                        }
                    }
                }
                continue;
            }
        }

        // Leave `users:` block when we return to top-level key
        if in_users && ind <= users_indent && !trimmed.starts_with('-') {
            flush_user(&mut cur_user, out);
            in_users = false;
            cur_user_sub = "";
        }

        if in_users {
            if trimmed == "- default" || trimmed == "- 'default'" || trimmed == "- \"default\"" {
                flush_user(&mut cur_user, out);
                cur_user_sub = "";
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if matches!(cur_user_sub, "sudo" | "groups") && ind >= grant_indent {
                    if let Some(u) = cur_user.as_mut() {
                        u.read_grant(cur_user_sub, &unquote(rest));
                    }
                    continue;
                }
                if cur_user_sub == "ssh_authorized_keys"
                    && (is_ssh_key_str(rest) || !rest.contains(':'))
                {
                    if let Some(u) = cur_user.as_mut() {
                        push_or_append_ssh_key(&mut u.ssh_authorized_keys, rest);
                    } else {
                        push_or_append_ssh_key(&mut out.ssh_authorized_keys, rest);
                    }
                    continue;
                }
                // New user list item (e.g. `- name: dionipe` or `- dionipe`)
                flush_user(&mut cur_user, out);
                cur_user_sub = "";
                if let Some((k, v)) = rest.split_once(':') {
                    let key = k.trim();
                    let val = unquote(v);
                    let mut u = CloudInitUser::default();
                    if key == "name" {
                        u.name = val;
                    }
                    cur_user = Some(u);
                } else {
                    let name = unquote(rest);
                    if !name.is_empty() && name != "default" {
                        cur_user = Some(CloudInitUser {
                            name,
                            ..Default::default()
                        });
                    }
                }
                continue;
            }
            if let Some(u) = cur_user.as_mut()
                && let Some((k, v)) = trimmed.split_once(':')
            {
                let key = k.trim();
                let val = unquote(v);
                match key {
                    "name" if !val.is_empty() => {
                        u.name = val;
                        cur_user_sub = "";
                    }
                    "passwd" | "password" | "plain_text_passwd" if !val.is_empty() => {
                        prefer_password(&mut u.password, val);
                        cur_user_sub = "";
                    }
                    "sudo" | "groups" => {
                        cur_user_sub = if key == "sudo" { "sudo" } else { "groups" };
                        grant_indent = ind;
                        u.read_grant(cur_user_sub, &val);
                    }
                    "ssh_authorized_keys" | "ssh-authorized-keys" => {
                        cur_user_sub = "ssh_authorized_keys";
                        if !val.is_empty() {
                            for k_item in parse_inline_list(&val) {
                                push_or_append_ssh_key(&mut u.ssh_authorized_keys, &k_item);
                            }
                        }
                    }
                    _ => {
                        cur_user_sub = "";
                    }
                }
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            let item = unquote(rest.trim());
            if section == "ssh_authorized_keys" && ind >= section_indent {
                push_or_append_ssh_key(&mut out.ssh_authorized_keys, &item);
                continue;
            }
            if section == "runcmd" && ind >= section_indent {
                if item.starts_with('/') {
                    out.runcmd.push(item);
                }
                continue;
            }
        }

        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().trim_start_matches('-').trim();
            let val = unquote(v);
            match key {
                "hostname" | "fqdn" if ind == 0 && !val.is_empty() => {
                    out.hostname = Some(val.split('.').next().unwrap_or(&val).to_string());
                    section = "";
                }
                "user" if ind == 0 && !val.is_empty() => {
                    out.username = Some(val);
                    section = "";
                }
                "password" | "passwd" | "plain_text_passwd" if !val.is_empty() => {
                    prefer_password(&mut out.password, val);
                    section = "";
                }
                "users" if ind == 0 => {
                    in_users = true;
                    users_indent = ind;
                    section = "";
                }
                "ssh_authorized_keys" | "ssh-authorized-keys" => {
                    section = "ssh_authorized_keys";
                    section_indent = ind;
                    if !val.is_empty() {
                        for k_item in parse_inline_list(&val) {
                            push_ssh_key(&mut out.ssh_authorized_keys, &k_item);
                        }
                    }
                }
                "runcmd" => {
                    section = "runcmd";
                    section_indent = ind;
                }
                "chpasswd" => {
                    section = "chpasswd";
                    section_indent = ind;
                }
                "list" if section == "chpasswd" => {
                    in_chpasswd_list = true;
                    section_indent = ind;
                }
                _ => {
                    if ind == 0 {
                        section = "";
                    }
                }
            }
        }
    }

    flush_user(&mut cur_user, out);
}

pub fn parse_network_config(text: &str, out: &mut CloudInitConfig) {
    // [I-01] Support OpenStack ConfigDrive JSON (`openstack/latest/network_data.json`)
    if text.trim_start().starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
    {
        let mut link_map: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
        if let Some(links) = val.get("links").and_then(|v| v.as_array()) {
            for (idx, l) in links.iter().enumerate() {
                let id = l
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("link{idx}"));
                let name = l
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| format!("eth{idx}"));
                let mac = l
                    .get("ethernet_mac_address")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty());
                link_map.insert(id, (name, mac));
            }
        }
        if let Some(services) = val.get("services").and_then(|v| v.as_array()) {
            for svc in services {
                if svc.get("type").and_then(|v| v.as_str()) == Some("dns")
                    && let Some(addr) = svc.get("address").and_then(|v| v.as_str())
                    && addr.parse::<Ipv4Addr>().is_ok()
                    && !out.dns_servers.iter().any(|d| d == addr)
                {
                    out.dns_servers.push(addr.to_string());
                }
            }
        }
        if let Some(networks) = val.get("networks").and_then(|v| v.as_array()) {
            for net in networks {
                let link_id = net.get("link").and_then(|v| v.as_str()).unwrap_or("");
                let (nic_name, mac) = link_map.get(link_id).cloned().unwrap_or_else(|| {
                    (
                        if link_id.is_empty() {
                            "eth0".into()
                        } else {
                            link_id.into()
                        },
                        None,
                    )
                });
                let mut nic = CloudInitNic {
                    name: nic_name,
                    mac_address: mac,
                    ..Default::default()
                };
                let ntype = net.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if ntype.contains("dhcp") {
                    nic.dhcp4 = true;
                } else {
                    if let Some(ip) = net.get("ip_address").and_then(|v| v.as_str()) {
                        let mask = net.get("netmask").and_then(|v| v.as_str());
                        if let Some(cidr) = normalize_cidr(ip, mask) {
                            nic.addresses.push(cidr);
                        }
                    }
                    if let Some(routes) = net.get("routes").and_then(|v| v.as_array()) {
                        for rt in routes {
                            let dest = rt.get("network").and_then(|v| v.as_str()).unwrap_or("");
                            let mask = rt.get("netmask").and_then(|v| v.as_str()).unwrap_or("");
                            if (dest == "0.0.0.0" && (mask == "0.0.0.0" || mask.is_empty()))
                                && let Some(gw) = rt.get("gateway").and_then(|v| v.as_str())
                                && gw.parse::<Ipv4Addr>().is_ok()
                            {
                                nic.gateway4 = Some(gw.to_string());
                            }
                        }
                    }
                }
                if nic.dhcp4 || !nic.addresses.is_empty() {
                    out.nics.push(nic);
                }
            }
        }
        return;
    }

    let is_v2 = text.lines().any(|l| {
        let t = strip_inline_comment(l).trim();
        t == "version: 2" || t == "ethernets:"
    });
    if is_v2 {
        parse_network_config_v2(text, out);
    } else {
        parse_network_config_v1(text, out);
    }
}

fn parse_network_config_v1(text: &str, out: &mut CloudInitConfig) {
    let mut cur_nic: Option<CloudInitNic> = None;
    let mut cur_is_nameserver = false;
    let mut in_subnets = false;
    let mut in_dns_list = false;
    let mut pending_addr: Option<String> = None;
    let mut pending_mask: Option<String> = None;
    let mut top_item_indent: Option<usize> = None;

    let flush_pending_addr = |nic: &mut CloudInitNic,
                              pending_addr: &mut Option<String>,
                              pending_mask: &mut Option<String>| {
        if let Some(a) = pending_addr.take() {
            let m = pending_mask.take();
            if let Some(cidr) = normalize_cidr(&a, m.as_deref())
                && !nic.addresses.contains(&cidr)
            {
                nic.addresses.push(cidr);
            }
        }
    };

    for raw in text.lines() {
        let cleaned = strip_inline_comment(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let ind = indent_of(cleaned);

        // [I-11] Distinguish top-level items (`physical`/`vlan`/`bond`/`bridge`/`nameserver`)
        // from subnet items (`static`/`dhcp`/`dhcp4`) even when subnet indentation is <= 4 spaces.
        if trimmed.starts_with("- type:") {
            let ty = unquote(trimmed.trim_start_matches("- type:"));
            let is_top_type = matches!(
                ty.as_str(),
                "physical" | "vlan" | "bond" | "bridge" | "nameserver"
            );
            let at_top_indent = top_item_indent.map(|ti| ind <= ti).unwrap_or(true);
            if is_top_type && (!in_subnets || at_top_indent) {
                top_item_indent.get_or_insert(ind);
                if let Some(mut nic) = cur_nic.take() {
                    flush_pending_addr(&mut nic, &mut pending_addr, &mut pending_mask);
                    out.nics.push(nic);
                }
                cur_is_nameserver = false;
                in_subnets = false;
                in_dns_list = false;
                match ty.as_str() {
                    "physical" | "vlan" | "bond" | "bridge" => {
                        cur_nic = Some(CloudInitNic::default());
                    }
                    "nameserver" => {
                        cur_is_nameserver = true;
                    }
                    _ => {}
                }
                continue;
            }
        }

        if cur_is_nameserver {
            if trimmed.starts_with("- ") {
                let ip = unquote(trimmed.trim_start_matches('-'));
                if ip.parse::<Ipv4Addr>().is_ok() && !out.dns_servers.contains(&ip) {
                    out.dns_servers.push(ip);
                }
                continue;
            }
            if let Some((k, v)) = trimmed.split_once(':')
                && k.trim() == "address"
            {
                for ip in parse_inline_list(v) {
                    if ip.parse::<Ipv4Addr>().is_ok() && !out.dns_servers.contains(&ip) {
                        out.dns_servers.push(ip);
                    }
                }
            }
            continue;
        }

        let Some(nic) = cur_nic.as_mut() else {
            continue;
        };

        if trimmed.starts_with("subnets:") {
            in_subnets = true;
            in_dns_list = false;
            continue;
        }

        if in_subnets && trimmed.starts_with("- type:") {
            flush_pending_addr(nic, &mut pending_addr, &mut pending_mask);
            in_dns_list = false;
            let stype = unquote(trimmed.trim_start_matches("- type:"));
            if stype == "dhcp" || stype == "dhcp4" {
                nic.dhcp4 = true;
            }
            continue;
        }

        if in_dns_list && trimmed.starts_with("- ") {
            let ip = unquote(trimmed.trim_start_matches('-'));
            if ip.parse::<Ipv4Addr>().is_ok() {
                if !nic.dns_servers.contains(&ip) {
                    nic.dns_servers.push(ip.clone());
                }
                if !out.dns_servers.contains(&ip) {
                    out.dns_servers.push(ip);
                }
            }
            continue;
        }

        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().trim_start_matches('-').trim();
            let val = unquote(v);
            in_dns_list = false;
            if !in_subnets {
                match key {
                    "name" if !val.is_empty() => nic.name = val,
                    "mac_address" if !val.is_empty() => nic.mac_address = Some(val.to_lowercase()),
                    _ => {}
                }
            } else {
                match key {
                    "type" => {
                        if val == "dhcp" || val == "dhcp4" {
                            nic.dhcp4 = true;
                        }
                    }
                    "address" if !val.is_empty() => {
                        if val.contains('/') {
                            if let Some(cidr) = normalize_cidr(&val, None)
                                && !nic.addresses.contains(&cidr)
                            {
                                nic.addresses.push(cidr);
                            }
                        } else {
                            pending_addr = Some(val);
                        }
                    }
                    "netmask" if !val.is_empty() => {
                        pending_mask = Some(val);
                        flush_pending_addr(nic, &mut pending_addr, &mut pending_mask);
                    }
                    "gateway" if !val.is_empty() => {
                        if val.parse::<Ipv4Addr>().is_ok() {
                            nic.gateway4 = Some(val);
                        }
                    }
                    "dns_nameservers" => {
                        in_dns_list = true;
                        for ip in parse_inline_list(v) {
                            if ip.parse::<Ipv4Addr>().is_ok() {
                                if !nic.dns_servers.contains(&ip) {
                                    nic.dns_servers.push(ip.clone());
                                }
                                if !out.dns_servers.contains(&ip) {
                                    out.dns_servers.push(ip);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(mut nic) = cur_nic.take() {
        flush_pending_addr(&mut nic, &mut pending_addr, &mut pending_mask);
        out.nics.push(nic);
    }
}

fn parse_network_config_v2(text: &str, out: &mut CloudInitConfig) {
    let mut in_ethernets = false;
    let mut eth_indent = 0usize;
    let mut cur_nic: Option<CloudInitNic> = None;
    let mut nic_indent = 0usize;
    let mut sub_section = "";
    let mut pending_route_default = false;

    for raw in text.lines() {
        let cleaned = strip_inline_comment(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let ind = indent_of(cleaned);

        if trimmed == "ethernets:" {
            in_ethernets = true;
            eth_indent = ind;
            continue;
        }
        if !in_ethernets {
            continue;
        }
        if ind <= eth_indent && trimmed.ends_with(':') {
            break;
        }

        // New NIC key directly under ethernets:
        if trimmed.ends_with(':')
            && !trimmed.starts_with('-')
            && (cur_nic.is_none() || ind <= nic_indent)
            && !matches!(
                trimmed.trim_end_matches(':'),
                "addresses" | "nameservers" | "routes" | "match"
            )
        {
            if let Some(nic) = cur_nic.take() {
                out.nics.push(nic);
            }
            nic_indent = ind;
            sub_section = "";
            pending_route_default = false;
            cur_nic = Some(CloudInitNic {
                name: unquote(trimmed.trim_end_matches(':')),
                ..Default::default()
            });
            continue;
        }

        let Some(nic) = cur_nic.as_mut() else {
            continue;
        };

        if trimmed.starts_with("- ") && !trimmed.contains(':') {
            let item = unquote(trimmed.trim_start_matches('-'));
            match sub_section {
                "addresses" => {
                    if let Some(cidr) = normalize_cidr(&item, None)
                        && !nic.addresses.contains(&cidr)
                    {
                        nic.addresses.push(cidr);
                    }
                }
                "nameservers.addresses" if item.parse::<Ipv4Addr>().is_ok() => {
                    if !nic.dns_servers.contains(&item) {
                        nic.dns_servers.push(item.clone());
                    }
                    if !out.dns_servers.contains(&item) {
                        out.dns_servers.push(item);
                    }
                }
                _ => {}
            }
            continue;
        }

        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().trim_start_matches('-').trim();
            let val = unquote(v);
            match key {
                "dhcp4" => {
                    nic.dhcp4 = matches!(val.to_lowercase().as_str(), "true" | "yes" | "1");
                    sub_section = "";
                }
                "macaddress" if !val.is_empty() => {
                    nic.mac_address = Some(val.to_lowercase());
                }
                "gateway4" if !val.is_empty() => {
                    if val.parse::<Ipv4Addr>().is_ok() {
                        nic.gateway4 = Some(val);
                    }
                    sub_section = "";
                }
                "nameservers" => {
                    sub_section = "nameservers";
                }
                "routes" => {
                    sub_section = "routes";
                    pending_route_default = false;
                }
                "to" if sub_section == "routes" => {
                    pending_route_default = matches!(val.as_str(), "default" | "0.0.0.0/0");
                }
                "via" if sub_section == "routes" && pending_route_default => {
                    if val.parse::<Ipv4Addr>().is_ok() {
                        nic.gateway4 = Some(val);
                    }
                    pending_route_default = false;
                }
                "addresses" => {
                    if sub_section == "nameservers" || sub_section == "nameservers.addresses" {
                        sub_section = "nameservers.addresses";
                        for ip in parse_inline_list(v) {
                            if ip.parse::<Ipv4Addr>().is_ok() {
                                if !nic.dns_servers.contains(&ip) {
                                    nic.dns_servers.push(ip.clone());
                                }
                                if !out.dns_servers.contains(&ip) {
                                    out.dns_servers.push(ip);
                                }
                            }
                        }
                    } else {
                        sub_section = "addresses";
                        for item in parse_inline_list(v) {
                            if let Some(cidr) = normalize_cidr(&item, None)
                                && !nic.addresses.contains(&cidr)
                            {
                                nic.addresses.push(cidr);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(nic) = cur_nic.take() {
        out.nics.push(nic);
    }
}

/// [I-10] Map a Cloud-Init interface name (`eth0`, `ens18`, etc.) or MAC address to a live OpenROS
/// interface (`ether1`, ...), preferring an unused `ether*` interface when no exact name/MAC matches.
pub fn map_cloud_iface_with_used(
    cloud_name: &str,
    mac: Option<&str>,
    live_ifaces: &[(String, String)],
    used_ifaces: &std::collections::BTreeSet<String>,
) -> String {
    if let Some(want_mac) = mac {
        let want = want_mac.trim().to_lowercase();
        if !want.is_empty()
            && let Some((name, _)) = live_ifaces.iter().find(|(_, m)| m.to_lowercase() == want)
        {
            return name.clone();
        }
    }
    if live_ifaces.iter().any(|(n, _)| n == cloud_name) {
        return cloud_name.to_string();
    }
    if let Some(idx_s) = cloud_name.strip_prefix("eth")
        && let Ok(idx) = idx_s.parse::<usize>()
    {
        let target = format!("ether{}", idx + 1);
        if live_ifaces.iter().any(|(n, _)| n == &target) {
            return target;
        }
    }
    // Prefer the first unused `ether*` interface so sequential Netplan NICs (ens18, ens19, ...)
    // map to ether1, ether2, ... instead of all colliding on ether1.
    if let Some(unused_ether) = live_ifaces
        .iter()
        .find(|(n, _)| n.starts_with("ether") && !used_ifaces.contains(n))
        .map(|(n, _)| n.clone())
    {
        return unused_ether;
    }
    if let Some(unused_non_lo) = live_ifaces
        .iter()
        .find(|(n, _)| n != "lo" && !used_ifaces.contains(n))
        .map(|(n, _)| n.clone())
    {
        return unused_non_lo;
    }
    if let Some(first_ether) = live_ifaces
        .iter()
        .find(|(n, _)| n.starts_with("ether"))
        .map(|(n, _)| n.clone())
    {
        return first_ether;
    }
    live_ifaces
        .iter()
        .find(|(n, _)| n != "lo")
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| "ether1".into())
}

/// Map a Cloud-Init interface name (`eth0`, `ens18`, etc.) or MAC address to a live OpenROS interface (`ether1`, ...).
pub fn map_cloud_iface(
    cloud_name: &str,
    mac: Option<&str>,
    live_ifaces: &[(String, String)],
) -> String {
    map_cloud_iface_with_used(
        cloud_name,
        mac,
        live_ifaces,
        &std::collections::BTreeSet::new(),
    )
}

fn find_cloud_init_devices() -> Vec<String> {
    // OR-62: Allow explicit opt-out and only consider devices explicitly labeled `CIDATA` or `CONFIG-2`.
    if Path::new("/rw/etc/openros/.no-cloud-init").exists() {
        return Vec::new();
    }
    let mut devs = Vec::new();
    if let Ok(out) = Command::new("blkid").output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let upper = line.to_uppercase();
            if (upper.contains("LABEL=\"CIDATA\"") || upper.contains("LABEL=\"CONFIG-2\""))
                && let Some((dev, _)) = line.split_once(':')
            {
                let d = dev.trim().to_string();
                if !devs.contains(&d) {
                    devs.push(d);
                }
            }
        }
    }
    devs
}

fn read_cloud_init_from_drive() -> Option<(String, CloudInitConfig)> {
    let _ = fs::create_dir_all(CLOUD_INIT_MOUNT);
    for dev in find_cloud_init_devices() {
        let mounted = Command::new("mount")
            .args(["-o", "ro", &dev, CLOUD_INIT_MOUNT])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || Command::new("mount")
                .args(["-t", "iso9660", "-o", "ro", &dev, CLOUD_INIT_MOUNT])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            || Command::new("mount")
                .args(["-t", "vfat", "-o", "ro", &dev, CLOUD_INIT_MOUNT])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

        if !mounted {
            continue;
        }

        let mnt = Path::new(CLOUD_INIT_MOUNT);
        let meta = fs::read_to_string(mnt.join("meta-data"))
            .or_else(|_| fs::read_to_string(mnt.join("openstack/latest/meta_data.json")))
            .ok();
        let user = fs::read_to_string(mnt.join("user-data"))
            .or_else(|_| fs::read_to_string(mnt.join("openstack/latest/user_data")))
            .ok();
        let net = fs::read_to_string(mnt.join("network-config"))
            .or_else(|_| fs::read_to_string(mnt.join("openstack/latest/network_data.json")))
            .ok();

        let _ = Command::new("umount").arg(CLOUD_INIT_MOUNT).status();

        if meta.is_some() || user.is_some() || net.is_some() {
            ci_log(&format!(
                "detected cloud-init drive {dev} (meta={}, user={}, net={})",
                meta.is_some(),
                user.is_some(),
                net.is_some()
            ));
            let mut hasher = Sha256::new();
            hasher.update(meta.as_deref().unwrap_or("").as_bytes());
            hasher.update(b"\n---USER---\n");
            hasher.update(user.as_deref().unwrap_or("").as_bytes());
            hasher.update(b"\n---NET---\n");
            hasher.update(net.as_deref().unwrap_or("").as_bytes());
            let hash = format!("{CLOUD_INIT_SCHEMA}:{:x}", hasher.finalize());

            let mut cfg = CloudInitConfig::default();
            if let Some(m) = &meta {
                parse_meta_data(m, &mut cfg);
            }
            if let Some(u) = &user {
                parse_user_data(u, &mut cfg);
            }
            if let Some(n) = &net {
                parse_network_config(n, &mut cfg);
            }
            return Some((hash, cfg));
        }
    }
    None
}

fn install_ssh_authorized_keys(keys: &[String]) {
    if keys.is_empty() {
        return;
    }
    let content = format!("{}\n", keys.join("\n"));
    // The per-account files under /run/openros-ssh are written by the daemon's SSH sync.
    for dir in ["/rw/etc/openros", "/root/.ssh"] {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write("/rw/etc/openros/authorized_keys", &content);
    let _ = fs::write("/root/.ssh/authorized_keys", &content);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions("/root/.ssh", fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(
            "/root/.ssh/authorized_keys",
            fs::Permissions::from_mode(0o600),
        );
    }
}

/// OpenROS has no `root` login: an unnamed or `root` account is `admin`.
fn account_name(raw: &str) -> &str {
    match raw.trim() {
        "" | "root" => "admin",
        name => name,
    }
}

/// Keys listed outside any `users:` entry (top level and meta-data).
fn unowned_keys(cfg: &CloudInitConfig) -> impl Iterator<Item = &String> {
    cfg.ssh_authorized_keys
        .iter()
        .filter(|k| !cfg.users.iter().any(|u| u.ssh_authorized_keys.contains(k)))
}

/// Accounts that get the `full` group: `admin`, the primary `user:`, and entries asking
/// through `sudo:` or `groups:`. A single account with no other way in also gets it, so
/// such a machine stays manageable.
fn full_accounts(cfg: &CloudInitConfig) -> BTreeSet<String> {
    let mut full = BTreeSet::from(["admin".to_string()]);
    if let Some(user) = cfg.username.as_deref() {
        full.insert(account_name(user).to_string());
    }
    for u in cfg
        .users
        .iter()
        .filter(|u| u.sudo == Some(true) || u.admin_group)
    {
        full.insert(account_name(&u.name).to_string());
    }
    let names: BTreeSet<&str> = cfg.users.iter().map(|u| account_name(&u.name)).collect();
    if cfg.username.is_none()
        && cfg.password.is_none()
        && unowned_keys(cfg).next().is_none()
        && names.len() == 1
        && cfg.users.iter().all(|u| u.sudo != Some(false))
    {
        full.extend(names.iter().map(|n| n.to_string()));
    }
    full
}

/// Every key of `cfg` with the account it belongs to.
fn owned_keys(cfg: &CloudInitConfig) -> Vec<(&str, &String)> {
    let mut keys: Vec<(&str, &String)> = Vec::new();
    for u in &cfg.users {
        for k in &u.ssh_authorized_keys {
            keys.push((account_name(&u.name), k));
        }
    }
    let primary = account_name(cfg.username.as_deref().unwrap_or("admin"));
    keys.extend(unowned_keys(cfg).map(|k| (primary, k)));
    keys
}

/// Move the key rows an earlier release recorded under one account to the accounts the drive
/// names. Only rows that still exist are moved, so removed keys stay removed; accounts,
/// passwords and groups are not touched. The primary account never loses its last way in.
fn reassign_cloud_keys(
    engine: &mut Engine<Box<dyn SystemBackend>>,
    cfg: &CloudInitConfig,
) -> Option<String> {
    // Where earlier releases recorded every key.
    let old_owner = account_name(
        cfg.username
            .as_deref()
            .or_else(|| cfg.users.first().map(|u| u.name.as_str()))
            .unwrap_or("admin"),
    );
    let primary = account_name(cfg.username.as_deref().unwrap_or("admin"));
    let wanted = owned_keys(cfg);
    let rows = engine.backend().list_generic("user/ssh-keys");
    let has = |user: &str, key: &str| {
        rows.iter().any(|r| {
            r.get("user").map(String::as_str) == Some(user)
                && r.get("key").map(String::as_str) == Some(key)
        })
    };
    let mut moves = Vec::new();
    for row in &rows {
        if row.get("comment").map(String::as_str) != Some("cloud-init")
            || row.get("user").map(String::as_str) != Some(old_owner)
        {
            continue;
        }
        let Some(key) = row.get("key") else {
            continue;
        };
        let owners: Vec<&str> = wanted
            .iter()
            .filter(|(_, k)| *k == key)
            .map(|(owner, _)| *owner)
            .collect();
        if !owners.is_empty() && owners != [old_owner] {
            moves.push((row, key, owners));
        }
    }
    if moves.is_empty() {
        return None;
    }

    let primary_has_password = engine.backend().list_generic("user").iter().any(|r| {
        r.get("name").map(String::as_str) == Some(primary)
            && r.get("password")
                .is_some_and(|p| !p.is_empty() && !openros_auth::is_locked_password(p))
    });
    let primary_keeps_a_key = rows.iter().any(|r| {
        r.get("user").map(String::as_str) == Some(primary)
            && !moves.iter().any(|(moved, _, owners)| {
                moved.get(".id") == r.get(".id") && !owners.contains(&primary)
            })
    }) || moves.iter().any(|(_, _, owners)| owners.contains(&primary));
    let keep_primary = old_owner == primary && !primary_has_password && !primary_keeps_a_key;

    for (row, key, owners) in &moves {
        for owner in owners {
            if !has(owner, key) {
                let mut copy = (*row).clone();
                copy.remove(".id");
                copy.insert("user".to_string(), owner.to_string());
                if engine.add_generic_entry("user/ssh-keys", copy).is_err() {
                    return Some(
                        "cloud-init: could not reassign SSH keys; check /user ssh-keys print"
                            .to_string(),
                    );
                }
            }
        }
        if !owners.contains(&old_owner)
            && !keep_primary
            && let Some(id) = row.get(".id")
        {
            let _ = engine.remove_generic_entry("user/ssh-keys", id);
        }
    }
    Some(if keep_primary {
        format!(
            "cloud-init: '{primary}' has no key or password of its own, so it keeps the keys \
             recorded earlier; set a password, then check /user ssh-keys print"
        )
    } else {
        "cloud-init: SSH keys moved to their own accounts; accounts made by an earlier release \
         keep their group, check /user print"
            .to_string()
    })
}

/// Without the drive the owners are unknown, so nothing changes.
fn cloud_keys_warning(engine: &Engine<Box<dyn SystemBackend>>) -> Option<&'static str> {
    engine
        .backend()
        .list_generic("user/ssh-keys")
        .iter()
        .any(|r| r.get("comment").map(String::as_str) == Some("cloud-init"))
        .then_some(
            "cloud-init: drive not found, SSH keys recorded by an earlier release may name the \
             wrong account; check /user ssh-keys print and /user print",
        )
}

/// Create the accounts of `cfg` and record each SSH key for its own account only.
fn provision_accounts(
    engine: &mut Engine<Box<dyn SystemBackend>>,
    cfg: &CloudInitConfig,
) -> Vec<String> {
    let mut actions = Vec::new();
    let primary = account_name(cfg.username.as_deref().unwrap_or("admin"));
    let keys = owned_keys(cfg);
    if !keys.is_empty() {
        // Purge previous cloud-init SSH key rows so reassembled/updated keys replace stale ones
        let old_ci_ids: Vec<String> = engine
            .backend()
            .list_generic("user/ssh-keys")
            .into_iter()
            .filter(|r| r.get("comment").map(String::as_str) == Some("cloud-init"))
            .filter_map(|r| r.get(".id").cloned())
            .collect();
        for id in old_ci_ids {
            let _ = engine.remove_generic_entry("user/ssh-keys", &id);
        }
        let mut installed = 0;
        for (owner, key) in keys {
            let already = engine
                .backend()
                .list_generic("user/ssh-keys")
                .iter()
                .any(|r| {
                    r.get("key") == Some(key) && r.get("user").map(String::as_str) == Some(owner)
                });
            if !already {
                let row = BTreeMap::from([
                    ("user".to_string(), owner.to_string()),
                    ("key".to_string(), key.clone()),
                    ("comment".to_string(), "cloud-init".to_string()),
                ]);
                installed += usize::from(engine.add_generic_entry("user/ssh-keys", row).is_ok());
            }
        }
        actions.push(format!("cloud-init: installed {installed} SSH key(s)"));
    }

    let full = full_accounts(cfg);
    // Apply primary Proxmox/IDVE `user:` + `password:` (supports plaintext AND `$6$` crypt hashes!)
    if cfg.username.is_some() || cfg.password.is_some() {
        actions.extend(upsert_cloud_user(
            engine,
            primary,
            cfg.password.as_deref(),
            true,
        ));
    }
    // Apply additional `users:` / `chpasswd:` entries. Only administrators share the
    // top-level password.
    for u in &cfg.users {
        let is_full = full.contains(account_name(&u.name));
        let pw = u
            .password
            .as_deref()
            .or(cfg.password.as_deref().filter(|_| is_full));
        actions.extend(upsert_cloud_user(engine, &u.name, pw, is_full));
    }
    actions
}

fn upsert_cloud_user(
    engine: &mut Engine<Box<dyn SystemBackend>>,
    raw_name: &str,
    password: Option<&str>,
    full: bool,
) -> Option<String> {
    let name = account_name(raw_name);
    if openros_auth::validate_username(name).is_err() {
        return None;
    }

    // Ensure built-in `admin` exists in the `user` table and is never left passwordless
    // when Cloud-Init configured a password for a custom user.
    let existing_rows = engine.backend().list_generic("user");
    let prev_custom_pw = existing_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
        .and_then(|r| r.get("password"))
        .map(String::as_str)
        .unwrap_or("");
    if name != "admin" {
        if let Some(admin_row) = existing_rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("admin"))
        {
            let cur_admin_pw = admin_row.get("password").map(String::as_str).unwrap_or("");
            let admin_from_cloud_init = cur_admin_pw.is_empty()
                || (!prev_custom_pw.is_empty() && cur_admin_pw == prev_custom_pw)
                || admin_row.get("comment").map(String::as_str) == Some("cloud-init synced");
            // [I-09] Rotate `admin` password along with custom cloud-init user when `admin`
            // inherited its password from cloud-init.
            // A restricted account's password must never open `admin`; an `admin` that
            // would stay passwordless is locked instead.
            let admin_pw = password.filter(|s| !s.is_empty()).and_then(|pw| {
                if full {
                    admin_from_cloud_init.then_some(pw)
                } else {
                    cur_admin_pw
                        .is_empty()
                        .then_some(openros_auth::LOCKED_PASSWORD_HASH)
                }
            });
            if let Some(pw) = admin_pw
                && let Some(aid) = admin_row.get(".id")
            {
                let mut patch = BTreeMap::new();
                patch.insert("password".into(), pw.to_string());
                patch.insert("comment".into(), "cloud-init synced".into());
                let _ = engine.set_generic_entry("user", aid, patch);
            }
        } else {
            let mut admin_row = BTreeMap::new();
            admin_row.insert("name".into(), "admin".into());
            admin_row.insert("group".into(), "full".into());
            admin_row.insert(
                "password".into(),
                password
                    .filter(|s| full && !s.is_empty())
                    .unwrap_or(openros_auth::LOCKED_PASSWORD_HASH)
                    .to_string(),
            );
            admin_row.insert("disabled".into(), "no".into());
            admin_row.insert("comment".into(), "cloud-init synced".into());
            let _ = engine.add_generic_entry("user", admin_row);
        }
    }

    let existing_row = engine
        .backend()
        .list_generic("user")
        .into_iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name));

    if let Some(row) = existing_row
        && let Some(id) = row.get(".id").cloned()
    {
        let mut patch = BTreeMap::new();
        // A group the administrator gave to their own account is left alone.
        if full {
            patch.insert("group".into(), "full".into());
        } else if row.get("comment").map(String::as_str) == Some("cloud-init") {
            patch.insert("group".into(), "read".into());
        }
        patch.insert("disabled".into(), "no".into());
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            // Preserve an existing PBKDF2 hash / winbox-verifier if Cloud-Init re-runs with
            // the same underlying `$6$` hash (do not erase the unlocked EC-SRP5 verifier).
            let cur_pw = row.get("password").map(String::as_str).unwrap_or("");
            let already_unlocked_same = openros_auth::is_crypt_hash(pw)
                && !cur_pw.is_empty()
                && !openros_auth::is_stored_password_hash(cur_pw)
                && openros_auth::verify_password(cur_pw, pw);
            let same_crypt = cur_pw == pw && row.contains_key("winbox-verifier");
            if !already_unlocked_same && !same_crypt {
                patch.insert("password".into(), pw.to_string());
            }
        }
        if engine.set_generic_entry("user", &id, patch).is_ok() {
            return Some(format!("cloud-init: updated user '{name}'"));
        }
    } else {
        // OR-15: Cloud-init users without a password (e.g. SSH-key-only) must have a locked
        // password (`!`) so they cannot log in with an empty password over REST/WinBox/API.
        let pw_val = password
            .filter(|s| !s.is_empty())
            .unwrap_or(openros_auth::LOCKED_PASSWORD_HASH);
        let mut row = BTreeMap::new();
        row.insert("name".into(), name.to_string());
        let group = if full { "full" } else { "read" };
        row.insert("group".into(), group.into());
        row.insert("password".into(), pw_val.to_string());
        row.insert("disabled".into(), "no".into());
        row.insert("comment".into(), "cloud-init".into());
        if engine.add_generic_entry("user", row).is_ok() {
            return Some(format!("cloud-init: created user '{name}' (group={group})"));
        }
    }
    None
}

/// Execute Cloud-Init provisioning (if a `cidata` drive is attached and changed) and
/// ensure Default DHCP Client is enabled on `ether1` when no static IP or DHCP client exists.
pub fn apply_cloud_init_and_default_dhcp(
    engine: &mut Engine<Box<dyn SystemBackend>>,
) -> Result<Vec<String>, String> {
    let mut actions = Vec::new();
    let live_ifaces: Vec<(String, String)> = engine
        .backend()
        .list_interfaces()
        .into_iter()
        .map(|i| (i.name, i.mac))
        .collect();

    // 0. Always restore persisted SSH authorized_keys to /root/.ssh/authorized_keys on boot
    if let Ok(saved_keys) = fs::read_to_string("/rw/etc/openros/authorized_keys")
        && !saved_keys.trim().is_empty()
    {
        let _ = fs::create_dir_all("/root/.ssh");
        let _ = fs::write("/root/.ssh/authorized_keys", saved_keys);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions("/root/.ssh", fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(
                "/root/.ssh/authorized_keys",
                fs::Permissions::from_mode(0o600),
            );
        }
    }

    // 1. Apply Cloud-Init if a cidata drive is present and its content hash changed
    let keys_state = fs::read_to_string(CLOUD_KEYS_STATE_PATH).unwrap_or_default();
    let drive = read_cloud_init_from_drive();
    if drive.is_none()
        && keys_state.is_empty()
        && let Some(text) = cloud_keys_warning(engine)
    {
        actions.push(text.to_string());
        save_cloud_key_state("warned", Some(text));
    }
    if let Some((hash, cfg)) = drive {
        let prev_hash = fs::read_to_string(CLOUD_INIT_HASH_PATH)
            .unwrap_or_default()
            .trim()
            .to_string();
        if prev_hash != hash {
            if let Some(host) = cfg.hostname.as_deref().filter(|s| !s.is_empty()) {
                let cmd = format!("/system identity set name=\"{}\"", host.replace('"', ""));
                if engine.execute(&cmd, "cloud-init").is_ok() {
                    actions.push(format!("cloud-init: identity={host}"));
                }
            }

            // Collect & install all SSH authorized keys (top-level + per-user + meta-data)
            let mut all_keys = cfg.ssh_authorized_keys.clone();
            for u in &cfg.users {
                for k in &u.ssh_authorized_keys {
                    push_ssh_key(&mut all_keys, k);
                }
            }
            if !all_keys.is_empty() {
                install_ssh_authorized_keys(&all_keys);
            }
            actions.extend(provision_accounts(engine, &cfg));
            if cfg.password.as_deref().is_some_and(|p| !p.is_empty()) {
                let _ = fs::create_dir_all("/rw/etc/openros");
                let _ = fs::write("/rw/etc/openros/.admin-password-set", "1\n");
            }

            let mut used_ifaces = std::collections::BTreeSet::new();
            for nic in &cfg.nics {
                let target_iface = map_cloud_iface_with_used(
                    &nic.name,
                    nic.mac_address.as_deref(),
                    &live_ifaces,
                    &used_ifaces,
                );
                used_ifaces.insert(target_iface.clone());
                if !nic.addresses.is_empty() {
                    // Static IP requested: disable/remove any DHCP client on this interface
                    let existing_dhcp: Vec<String> = engine
                        .backend()
                        .list_dhcp_clients()
                        .into_iter()
                        .filter(|c| c.interface == target_iface)
                        .map(|c| c.id)
                        .collect();
                    for id in existing_dhcp {
                        let _ = engine.backend_mut().remove_dhcp_client(&id);
                    }
                    // Replace previous cloud-init addresses on this interface
                    let old_ci_addrs: Vec<String> = engine
                        .backend()
                        .list_addresses()
                        .into_iter()
                        .filter(|a| a.interface == target_iface && a.comment == "cloud-init")
                        .map(|a| a.id)
                        .collect();
                    for id in old_ci_addrs {
                        let _ = engine.backend_mut().remove_address(&id);
                    }
                    for cidr in &nic.addresses {
                        let cmd = format!(
                            "/ip address add address={cidr} interface={target_iface} comment=cloud-init"
                        );
                        if engine.execute(&cmd, "cloud-init").is_ok() {
                            actions.push(format!("cloud-init: {target_iface} static {cidr}"));
                        }
                    }
                    if let Some(gw) = &nic.gateway4 {
                        let old_ci_routes: Vec<String> = engine
                            .backend()
                            .list_routes()
                            .into_iter()
                            .filter(|r| r.dst_address == "0.0.0.0/0" && r.comment == "cloud-init")
                            .map(|r| r.id)
                            .collect();
                        for id in old_ci_routes {
                            let _ = engine.backend_mut().remove_route(&id);
                        }
                        let cmd = format!(
                            "/ip route add dst-address=0.0.0.0/0 gateway={gw} comment=cloud-init"
                        );
                        if engine.execute(&cmd, "cloud-init").is_ok() {
                            actions.push(format!("cloud-init: default gw {gw}"));
                        }
                    }
                } else if nic.dhcp4 {
                    // [I-08] Remove stale cloud-init static addresses and default routes when switching to DHCP
                    let old_ci_addrs: Vec<String> = engine
                        .backend()
                        .list_addresses()
                        .into_iter()
                        .filter(|a| a.interface == target_iface && a.comment == "cloud-init")
                        .map(|a| a.id)
                        .collect();
                    for id in old_ci_addrs {
                        let _ = engine.backend_mut().remove_address(&id);
                    }
                    let old_ci_routes: Vec<String> = engine
                        .backend()
                        .list_routes()
                        .into_iter()
                        .filter(|r| r.dst_address == "0.0.0.0/0" && r.comment == "cloud-init")
                        .map(|r| r.id)
                        .collect();
                    for id in old_ci_routes {
                        let _ = engine.backend_mut().remove_route(&id);
                    }
                    let already = engine
                        .backend()
                        .list_dhcp_clients()
                        .into_iter()
                        .any(|c| c.interface == target_iface);
                    if !already {
                        let cmd = format!(
                            "/ip dhcp-client add interface={target_iface} add-default-route=yes use-peer-dns=yes comment=cloud-init"
                        );
                        if engine.execute(&cmd, "cloud-init").is_ok() {
                            actions.push(format!("cloud-init: {target_iface} dhcp-client enabled"));
                        }
                    }
                }
            }

            if !cfg.dns_servers.is_empty() {
                let servers = cfg.dns_servers.join(",");
                let cmd = format!("/ip dns set servers={servers} allow-remote-requests=yes");
                if engine.execute(&cmd, "cloud-init").is_ok() {
                    actions.push(format!("cloud-init: dns={servers}"));
                }
            }

            for line in &cfg.runcmd {
                let _ = engine.execute(line, "cloud-init");
            }

            if let Some(parent) = Path::new(CLOUD_INIT_HASH_PATH).parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(CLOUD_INIT_HASH_PATH, format!("{hash}\n"));
            save_cloud_key_state("fixed", None);
        } else if keys_state != "fixed" {
            // Same drive, first boot after an upgrade.
            let notice = reassign_cloud_keys(engine, &cfg);
            actions.extend(notice.clone());
            save_cloud_key_state("fixed", notice.as_deref());
        }
    }

    // 2. Default IP DHCP Client ON on first boot (when no static IPv4 address & no DHCP client exist)
    let wan_iface = live_ifaces
        .iter()
        .find(|(n, _)| n == "ether1")
        .or_else(|| live_ifaces.iter().find(|(n, _)| n.starts_with("ether")))
        .or_else(|| live_ifaces.iter().find(|(n, _)| n != "lo"))
        .map(|(n, _)| n.clone());

    let has_non_lo_addr = engine
        .backend()
        .list_addresses()
        .into_iter()
        .any(|a| a.interface != "lo" && !a.disabled);
    let has_dhcp_client = !engine.backend().list_dhcp_clients().is_empty();
    if !has_non_lo_addr
        && !has_dhcp_client
        && let Some(iface) = wan_iface.as_ref()
    {
        let cmd = format!(
            "/ip dhcp-client add interface={iface} add-default-route=yes use-peer-dns=yes comment=default-dhcp"
        );
        if engine.execute(&cmd, "boot").is_ok() {
            actions.push(format!("boot-init: default DHCP client enabled on {iface}"));
        }
    }

    install_default_firewall(engine, &live_ifaces, wan_iface.as_ref(), &mut actions)?;

    for a in &actions {
        ci_log(a);
    }
    Ok(actions)
}

/// Install the default input firewall on a new or reset router that is still waiting for it.
fn install_default_firewall<B: SystemBackend>(
    engine: &mut Engine<B>,
    live_ifaces: &[(String, String)],
    wan_iface: Option<&String>,
    actions: &mut Vec<String>,
) -> Result<(), String> {
    // 3. OR-01: Default WAN-blocking input firewall on fresh installations (when no filter rules exist yet)
    // Only a new or reset router gets it, so an upgrade keeps the saved ruleset as it is and rules
    // removed by the administrator stay removed.
    if engine.default_firewall_pending() {
        let existing = engine.backend().list_firewall_rules("filter");
        // Only default rules present means an earlier boot did not finish: start over.
        let install = existing.iter().all(|r| r.comment.starts_with("defconf:"));
        if install {
            for _ in &existing {
                engine.execute("/ip firewall filter remove 0", "boot")?;
            }
        }
        let mut installed = 0usize;
        let mut failure = None;
        let base_rules = [
            "/ip firewall filter add chain=input connection-state=established,related,untracked action=accept comment=\"defconf: accept established,related,untracked\"",
            "/ip firewall filter add chain=input connection-state=invalid action=drop comment=\"defconf: drop invalid\"",
            "/ip firewall filter add chain=input protocol=icmp action=accept comment=\"defconf: accept ICMP\"",
            "/ip firewall filter add chain=input in-interface=lo action=accept comment=\"defconf: accept loopback\"",
        ];
        for rule in base_rules.into_iter().filter(|_| install) {
            match engine.execute(rule, "boot") {
                Ok(_) => installed += 1,
                Err(e) => failure = Some(e),
            }
        }
        // With a single wired port that port is also the management path: never close it.
        let wired_ports = live_ifaces
            .iter()
            .filter(|(n, _)| (n.starts_with("eth") || n.starts_with("en")) && !n.contains('.'))
            .count();
        if let Some(iface) = wan_iface.as_ref().filter(|_| install && wired_ports > 1) {
            let drop_wan = format!(
                "/ip firewall filter add chain=input in-interface={iface} action=drop comment=\"defconf: drop all not coming from LAN\""
            );
            match engine.execute(&drop_wan, "boot") {
                Ok(_) => installed += 1,
                Err(e) => failure = Some(e),
            }
        }
        // The same protection for IPv6, whose link-local addresses answer on the WAN with no
        // configuration at all. ICMPv6 carries neighbor discovery, router advertisements and
        // path MTU discovery. LAN devices with a routed IPv6 prefix have no NAT in front of them,
        // so the forward chain refuses new connections from the WAN as well.
        if let Some(iface) = wan_iface.as_ref().filter(|_| wired_ports > 1) {
            let existing = engine.backend().list_generic("ipv6/firewall/filter");
            if existing
                .iter()
                .all(|r| r.get("comment").is_some_and(|c| c.starts_with("defconf:")))
            {
                for _ in &existing {
                    engine.execute("/ipv6 firewall filter remove 0", "boot")?;
                }
                let drop_wan = format!(
                    "in-interface={iface} action=drop comment=\"defconf: drop all not coming from LAN\""
                );
                for rule in [
                    "chain=input connection-state=established,related,untracked action=accept comment=\"defconf: accept established,related,untracked\"",
                    "chain=input connection-state=invalid action=drop comment=\"defconf: drop invalid\"",
                    "chain=input protocol=icmpv6 action=accept comment=\"defconf: accept ICMPv6\"",
                    "chain=input in-interface=lo action=accept comment=\"defconf: accept loopback\"",
                    "chain=input protocol=udp dst-port=546 src-address=fe80::/10 action=accept comment=\"defconf: accept DHCPv6 client\"",
                    &format!("chain=input {drop_wan}"),
                    "chain=forward connection-state=established,related,untracked action=accept comment=\"defconf: accept established,related,untracked\"",
                    "chain=forward connection-state=invalid action=drop comment=\"defconf: drop invalid\"",
                    "chain=forward protocol=icmpv6 action=accept comment=\"defconf: accept ICMPv6\"",
                    &format!("chain=forward {drop_wan}"),
                ] {
                    match engine.execute(&format!("/ipv6 firewall filter add {rule}"), "boot") {
                        Ok(_) => installed += 1,
                        Err(e) => failure = Some(e),
                    }
                }
            }
        }
        if installed > 0 {
            actions.push(format!(
                "default-firewall: installed {installed} defconf protection rule(s)"
            ));
        }
        // Keep the marker until every rule is in place, so the next boot tries again.
        match failure {
            Some(e) => actions.push(format!(
                "default-firewall: a rule could not be installed, retrying on the next boot: {e}"
            )),
            None => engine.finish_default_firewall()?,
        }
    }
    Ok(())
}

/// The factory configuration of a reset router with its default firewall already in it, so that
/// one restore loads both and the router is never without filtering. Without an `ether1` the
/// port names are not the factory ones yet: the next boot installs the rules instead.
pub(crate) fn with_default_firewall(fresh: StateSnapshot) -> Result<StateSnapshot, String> {
    let ifaces: Vec<(String, String)> = fresh
        .interfaces
        .iter()
        .map(|i| (i.name.clone(), i.mac.clone()))
        .collect();
    let Some((wan, _)) = ifaces.iter().find(|(n, _)| n == "ether1") else {
        return Ok(fresh);
    };
    let mut staged = Engine::new(openros_sys::MockBackend::new());
    staged.backend_mut().restore(fresh)?;
    install_default_firewall(&mut staged, &ifaces, Some(wan), &mut Vec::new())?;
    Ok(staged.backend().snapshot())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxmox_v1_static_and_user_data() {
        let meta = "instance-id: i-proxmox-101\nlocal-hostname: edge-router-01\n";
        let user = "\
#cloud-config
hostname: edge-router-01
password: SuperSecret123
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host
runcmd:
  - /ip service disable telnet
";
        let net = "\
version: 1
config:
  - type: physical
    name: eth0
    mac_address: 'BC:24:11:AA:BB:CC'
    subnets:
      - type: static
        address: 192.168.50.10
        netmask: 255.255.255.0
        gateway: 192.168.50.1
        dns_nameservers:
          - 1.1.1.1
          - 8.8.8.8
  - type: nameserver
    address:
      - 9.9.9.9
";
        let mut cfg = CloudInitConfig::default();
        parse_meta_data(meta, &mut cfg);
        parse_user_data(user, &mut cfg);
        parse_network_config(net, &mut cfg);

        assert_eq!(cfg.instance_id.as_deref(), Some("i-proxmox-101"));
        assert_eq!(cfg.hostname.as_deref(), Some("edge-router-01"));
        assert_eq!(cfg.password.as_deref(), Some("SuperSecret123"));
        assert_eq!(cfg.ssh_authorized_keys.len(), 1);
        assert_eq!(cfg.runcmd, vec!["/ip service disable telnet"]);
        assert_eq!(cfg.nics.len(), 1);
        assert_eq!(cfg.nics[0].addresses, vec!["192.168.50.10/24"]);
        assert_eq!(cfg.nics[0].gateway4.as_deref(), Some("192.168.50.1"));
        assert_eq!(cfg.dns_servers, vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]);

        let mapped = map_cloud_iface(
            &cfg.nics[0].name,
            cfg.nics[0].mac_address.as_deref(),
            &[("ether1".into(), "bc:24:11:aa:bb:cc".into())],
        );
        assert_eq!(mapped, "ether1");
    }

    #[test]
    fn parses_v2_netplan_dhcp_and_static() {
        let net = "\
version: 2
ethernets:
  eth0:
    dhcp4: true
  eth1:
    addresses:
      - 10.20.30.1/24
    routes:
      - to: default
        via: 10.20.30.254
    nameservers:
      addresses: [1.1.1.1, 8.8.4.4]
";
        let mut cfg = CloudInitConfig::default();
        parse_network_config(net, &mut cfg);
        assert_eq!(cfg.nics.len(), 2);
        assert!(cfg.nics[0].dhcp4);
        assert_eq!(cfg.nics[1].addresses, vec!["10.20.30.1/24"]);
        assert_eq!(cfg.nics[1].gateway4.as_deref(), Some("10.20.30.254"));
        assert_eq!(cfg.dns_servers, vec!["1.1.1.1", "8.8.4.4"]);
    }

    #[test]
    fn parses_proxmox_user_sha512_and_ssh_keys_after_users_default() {
        let user = "\
#cloud-config
hostname: openros-vm
manage_etc_hosts: true
user: dionipe
password: $6$rounds=4096$testsalt$7T7zDYN/7i9k9DrQ5ozs5WYJ4KP0TH/jHwOYU4Yl5idWOMGsBCuHn/IYroZ0YrbiEpzDQ54Z8oPe/sdM0Hs7x0
chpasswd:
  expire: False
users:
  - default
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey dionipe@macbook
package_upgrade: true
";
        let mut cfg = CloudInitConfig::default();
        parse_user_data(user, &mut cfg);
        assert_eq!(cfg.hostname.as_deref(), Some("openros-vm"));
        assert_eq!(cfg.username.as_deref(), Some("dionipe"));
        assert!(
            cfg.password
                .as_deref()
                .unwrap()
                .starts_with("$6$rounds=4096$")
        );
        assert_eq!(
            cfg.ssh_authorized_keys,
            vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey dionipe@macbook"]
        );
    }

    #[test]
    fn reassembles_idve_wrapped_multiline_ssh_rsa_key_and_prefers_plaintext_password() {
        let user = "\
#cloud-config
hostname: openROS-Rust
manage_etc_hosts: true

users:
  - name: dionipe
    plain_text_passwd: \"MyPlainSecret!\"
    passwd: \"$6$47PEPiXyeeAtfUfq$gOGjvNss2fK0kUIRpzAeVr83zSFcJmZoa4IIqAu63VFv6wRNQSt.JXVUrKKnaUArA6p5nOf47NBNoJIX9b9tc1\"
    groups: sudo
    shell: /bin/bash
    lock_passwd: false
    ssh_authorized_keys:
      - ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDVHHRPtGskZ4Ipid4qH3JaXIko6CCSE7l3ntx7ddXT1ujNEKrGSN
      - aLhRS9qlMRc9JVVB8PkW398Vu5xNv2nJFB1q9/fmZFADR3g2vd0774oDhfwZ6Y6/QrfvTP1WTB4xaoL+U13TpItcRq
      - Pr8b+OKtmkgkEVA6PY3OpFnk04JhpYSrbaIh3wvIe5TxPghB2C0VClMaNbGFglowP5tnl1R38d68ZcS6UKsp0oH8s7
      - ghmRUoq7eIzFGr6eL4wpUueopoFLkj1I74jv+PxPJVVty1men4Q0SMStMosFSmZVu1TaAa9rmFVdLiDo+PlO0vBsr5
      - odZiQh8BJZJtMG5aeUZl dionipe@dionipe-me
";
        let mut cfg = CloudInitConfig::default();
        parse_user_data(user, &mut cfg);
        assert_eq!(cfg.users.len(), 1);
        assert_eq!(cfg.users[0].name, "dionipe");
        assert_eq!(cfg.users[0].password.as_deref(), Some("MyPlainSecret!"));
        let expected_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDVHHRPtGskZ4Ipid4qH3JaXIko6CCSE7l3ntx7ddXT1ujNEKrGSNaLhRS9qlMRc9JVVB8PkW398Vu5xNv2nJFB1q9/fmZFADR3g2vd0774oDhfwZ6Y6/QrfvTP1WTB4xaoL+U13TpItcRqPr8b+OKtmkgkEVA6PY3OpFnk04JhpYSrbaIh3wvIe5TxPghB2C0VClMaNbGFglowP5tnl1R38d68ZcS6UKsp0oH8s7ghmRUoq7eIzFGr6eL4wpUueopoFLkj1I74jv+PxPJVVty1men4Q0SMStMosFSmZVu1TaAa9rmFVdLiDo+PlO0vBsr5odZiQh8BJZJtMG5aeUZl dionipe@dionipe-me";
        assert_eq!(cfg.users[0].ssh_authorized_keys, vec![expected_key]);
        assert_eq!(cfg.ssh_authorized_keys, vec![expected_key]);
    }

    #[test]
    fn or15_cloud_init_ssh_key_only_user_has_locked_password() {
        let mut engine: Engine<Box<dyn SystemBackend>> =
            Engine::new(Box::new(openros_sys::MockBackend::new()));
        let msg = upsert_cloud_user(&mut engine, "ops", None, true);
        assert!(msg.is_some());

        let ops_row = engine
            .backend()
            .list_generic("user")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("ops"))
            .expect("ops user created");
        assert_eq!(
            ops_row.get("password").map(String::as_str),
            Some("!"),
            "cloud-init user without password must have locked password '!'"
        );

        let mut auth = openros_auth::AuthStore::with_admin_password("adminpw");
        auth.sync_from_tables(
            &engine.backend().list_generic("user/group"),
            &engine.backend().list_generic("user"),
        );
        assert!(
            auth.authenticate("ops", "", openros_auth::Policy::RestApi)
                .is_err()
        );
        assert!(
            auth.authenticate("ops", "", openros_auth::Policy::Local)
                .is_err()
        );
    }

    fn provision(user_data: &str) -> Engine<Box<dyn SystemBackend>> {
        let mut engine: Engine<Box<dyn SystemBackend>> =
            Engine::new(Box::new(openros_sys::MockBackend::new()));
        // A fresh install: `admin` exists without a password.
        let admin = BTreeMap::from([
            ("name".to_string(), "admin".to_string()),
            ("group".to_string(), "full".to_string()),
            ("password".to_string(), String::new()),
        ]);
        engine.add_generic_entry("user", admin).unwrap();
        let mut cfg = CloudInitConfig::default();
        parse_user_data(user_data, &mut cfg);
        provision_accounts(&mut engine, &cfg);
        engine
    }

    fn field(engine: &Engine<Box<dyn SystemBackend>>, name: &str, key: &str) -> String {
        engine
            .backend()
            .list_generic("user")
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some(name))
            .and_then(|r| r.get(key).cloned())
            .unwrap_or_default()
    }

    fn opens(engine: &Engine<Box<dyn SystemBackend>>, name: &str, password: &str) -> bool {
        openros_auth::verify_password(password, &field(engine, name, "password"))
    }

    fn key_owners(engine: &Engine<Box<dyn SystemBackend>>) -> Vec<String> {
        let mut owners: Vec<String> = engine
            .backend()
            .list_generic("user/ssh-keys")
            .iter()
            .map(|r| format!("{}:{}", r["user"], r["key"]))
            .collect();
        owners.sort();
        owners
    }

    #[test]
    fn cloud_init_gives_full_only_to_accounts_that_ask_for_it() {
        let engine = provision(
            "#cloud-config\nuser: boss\nssh_authorized_keys:\n  - ssh-ed25519 TOP\nusers:\n  - default\n  - name: ops\n    sudo: false\n    ssh_authorized_keys:\n      - ssh-ed25519 OPS\n  - name: lead\n    sudo:\n      - ALL=(ALL) NOPASSWD:ALL\n    ssh_authorized_keys:\n      - ssh-ed25519 LEAD\n  - name: wheel1\n    groups: [users, wheel]\n  - name: guest\n    groups: users, adm\n",
        );
        for (name, group) in [
            ("boss", "full"),
            ("lead", "full"),
            ("wheel1", "full"),
            ("ops", "read"),
            ("guest", "read"),
        ] {
            assert_eq!(field(&engine, name, "group"), group, "{name}");
        }
        assert_eq!(
            key_owners(&engine),
            [
                "boss:ssh-ed25519 TOP",
                "lead:ssh-ed25519 LEAD",
                "ops:ssh-ed25519 OPS"
            ]
        );
    }

    #[test]
    fn cloud_init_restricted_password_never_opens_admin() {
        for user_data in [
            "users:\n  - name: ops\n    passwd: OpsPass-1\n  - name: dev\n",
            "chpasswd:\n  list: |\n    ops:OpsPass-1\nusers:\n  - name: ops\n  - name: dev\n",
        ] {
            let engine = provision(user_data);
            assert_eq!(field(&engine, "ops", "group"), "read");
            assert!(opens(&engine, "ops", "OpsPass-1"), "{user_data}");
            assert_eq!(field(&engine, "admin", "password"), "!", "{user_data}");
            assert_eq!(field(&engine, "dev", "password"), "!", "{user_data}");
        }
        // A restricted account does not get the default password either.
        let engine = provision("password: Boss-1\nusers:\n  - name: ops\n");
        assert!(opens(&engine, "admin", "Boss-1"));
        assert_eq!(field(&engine, "ops", "password"), "!");
    }

    #[test]
    fn cloud_init_single_account_stays_manageable() {
        let engine = provision("users:\n  - name: solo\n    passwd: Solo-1\n");
        assert_eq!(field(&engine, "solo", "group"), "full");
        assert!(opens(&engine, "admin", "Solo-1"));
        // Refusing `sudo` is honoured.
        let engine = provision("users:\n  - name: solo\n    sudo: false\n");
        assert_eq!(field(&engine, "solo", "group"), "read");
    }

    /// Key rows as earlier releases wrote them: all under one account.
    fn upgraded(user_data: &str, owner: &str) -> (Engine<Box<dyn SystemBackend>>, CloudInitConfig) {
        let mut engine: Engine<Box<dyn SystemBackend>> =
            Engine::new(Box::new(openros_sys::MockBackend::new()));
        let mut cfg = CloudInitConfig::default();
        parse_user_data(user_data, &mut cfg);
        for key in &cfg.ssh_authorized_keys {
            let row = BTreeMap::from([
                ("user".to_string(), owner.to_string()),
                ("key".to_string(), key.clone()),
                ("comment".to_string(), "cloud-init".to_string()),
            ]);
            engine.add_generic_entry("user/ssh-keys", row).unwrap();
        }
        (engine, cfg)
    }

    #[test]
    fn upgrade_moves_cloud_keys_to_their_accounts() {
        let data = "user: boss\nssh_authorized_keys:\n  - ssh-ed25519 TOP\nusers:\n  - default\n  - name: ops\n    ssh_authorized_keys:\n      - ssh-ed25519 OPS\n  - name: dev\n    ssh_authorized_keys:\n      - ssh-ed25519 GONE\n";
        let (mut engine, cfg) = upgraded(data, "boss");
        let gone = engine
            .backend()
            .list_generic("user/ssh-keys")
            .into_iter()
            .find(|r| r["key"] == "ssh-ed25519 GONE")
            .unwrap();
        engine
            .remove_generic_entry("user/ssh-keys", &gone[".id"])
            .unwrap();
        assert!(reassign_cloud_keys(&mut engine, &cfg).is_some());
        assert_eq!(
            key_owners(&engine),
            ["boss:ssh-ed25519 TOP", "ops:ssh-ed25519 OPS"]
        );
        assert!(reassign_cloud_keys(&mut engine, &cfg).is_none());
    }

    #[test]
    fn upgrade_never_takes_the_primary_account_last_way_in() {
        let data = "user: boss\nusers:\n  - default\n  - name: ops\n    ssh_authorized_keys:\n      - ssh-ed25519 OPS\n";
        let (mut engine, cfg) = upgraded(data, "boss");
        assert!(reassign_cloud_keys(&mut engine, &cfg).is_some());
        assert_eq!(
            key_owners(&engine),
            ["boss:ssh-ed25519 OPS", "ops:ssh-ed25519 OPS"]
        );
    }

    #[test]
    fn or01_default_wan_firewall_installed_on_first_boot() {
        let mut engine: Engine<Box<dyn SystemBackend>> =
            Engine::new(Box::new(openros_sys::MockBackend::new()));
        let actions = apply_cloud_init_and_default_dhcp(&mut engine).unwrap();
        assert!(
            actions.iter().any(|a| a.contains("default-firewall")),
            "first boot must install default WAN-blocking input firewall: {actions:?}"
        );
        let rules = engine.backend().list_firewall_rules("filter");
        assert!(
            rules
                .iter()
                .any(|r| r.chain == "input" && r.action == "drop" && r.comment.contains("defconf")),
            "default input drop rule for WAN must exist: {rules:?}"
        );
    }

    fn boot(store: &std::path::Path, ports: usize) -> Engine<Box<dyn SystemBackend>> {
        let mut mock = openros_sys::MockBackend::new();
        let mut state = mock.snapshot();
        state.interfaces.truncate(ports);
        mock.restore(state).unwrap();
        let backend: Box<dyn SystemBackend> = Box::new(mock);
        let mut engine =
            Engine::with_store(backend, openros_store::ConfigStore::new(store)).unwrap();
        apply_cloud_init_and_default_dhcp(&mut engine).unwrap();
        engine
    }

    fn temp_store(tag: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("openros-defconf-{tag}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn filter_rules(engine: &Engine<Box<dyn SystemBackend>>) -> usize {
        engine.backend().list_firewall_rules("filter").len()
    }

    #[test]
    fn default_firewall_is_installed_once_on_a_new_install() {
        let store = temp_store("once");
        let first = filter_rules(&boot(&store, 2));
        assert_eq!(first, 5);
        assert_eq!(filter_rules(&boot(&store, 2)), first);
        let _ = std::fs::remove_file(&store);
    }

    fn filter6(engine: &Engine<Box<dyn SystemBackend>>) -> Vec<BTreeMap<String, String>> {
        engine.backend().list_generic("ipv6/firewall/filter")
    }

    #[test]
    fn default_ipv6_firewall_closes_the_wan_on_a_new_install_only() {
        let store = temp_store("ipv6");
        let mut engine = boot(&store, 2);
        let rules = filter6(&engine);
        assert_eq!(rules.len(), 10, "{rules:?}");
        assert_eq!(filter6(&boot(&store, 2)).len(), 10);

        let (nft, warnings) =
            openros_firewall::render_nftables_resilient(&engine.backend().snapshot()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let v6 = nft
            .split("table ip6 openros_v6 {")
            .nth(1)
            .expect("ip6 table");
        for part in [
            "meta l4proto icmpv6 counter accept",
            "ip6 saddr fe80::/10 udp dport 546 counter accept",
            "iifname \"ether1\" counter drop",
        ] {
            assert!(v6.contains(part), "{part}: {v6}");
        }
        let forward = v6.split("chain forward {").nth(1).expect("forward chain");
        let forward = forward.split("\n  }").next().unwrap_or("");
        let accept = forward.find("ct state { established, related, untracked }");
        let drop = forward.find("iifname \"ether1\" counter drop");
        assert!(accept.is_some() && drop > accept, "{forward}");

        // Rules the administrator removed stay removed.
        while !filter6(&engine).is_empty() {
            engine
                .execute("/ipv6 firewall filter remove 0", "admin")
                .unwrap();
        }
        assert!(filter6(&boot(&store, 2)).is_empty());
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_ipv6_firewall_leaves_one_port_and_upgraded_routers_alone() {
        let store = temp_store("ipv6-one-port");
        assert!(filter6(&boot(&store, 1)).is_empty());
        let _ = std::fs::remove_file(&store);

        let store = temp_store("ipv6-upgrade");
        let backend: Box<dyn SystemBackend> = Box::new(openros_sys::MockBackend::new());
        openros_store::ConfigStore::new(&store)
            .save(&backend.snapshot())
            .unwrap();
        assert!(filter6(&boot(&store, 2)).is_empty());
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_is_not_added_to_an_existing_configuration() {
        let store = temp_store("upgrade");
        let backend: Box<dyn SystemBackend> = Box::new(openros_sys::MockBackend::new());
        // A configuration written by an earlier release has no pending flag.
        openros_store::ConfigStore::new(&store)
            .save(&backend.snapshot())
            .unwrap();
        assert_eq!(filter_rules(&boot(&store, 2)), 0);
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_rules_removed_by_the_admin_stay_removed() {
        let store = temp_store("removed");
        let mut engine = boot(&store, 2);
        while filter_rules(&engine) > 0 {
            engine
                .execute("/ip firewall filter remove 0", "admin")
                .unwrap();
        }
        assert_eq!(filter_rules(&boot(&store, 2)), 0);
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_never_closes_the_only_wired_port() {
        let store = temp_store("one-port");
        let engine = boot(&store, 1);
        let rules = engine.backend().list_firewall_rules("filter");
        assert!(
            rules
                .iter()
                .all(|r| r.action != "drop" || !r.comment.contains("LAN")),
            "{rules:?}"
        );
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_returns_after_a_configuration_reset() {
        let store = temp_store("reset");
        let mut engine = boot(&store, 2);
        engine
            .execute("/system reset-configuration", "admin")
            .unwrap();
        assert_eq!(filter_rules(&engine), 5);
        assert_eq!(filter6(&engine).len(), 10);
        assert!(!engine.default_firewall_pending());
        let rebooted = boot(&store, 2);
        assert_eq!((filter_rules(&rebooted), filter6(&rebooted).len()), (5, 10));
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn a_reset_never_closes_the_only_wired_port() {
        let store = temp_store("reset-one-port");
        let mut engine = boot(&store, 1);
        engine
            .execute("/system reset-configuration", "admin")
            .unwrap();
        let rules = engine.backend().list_firewall_rules("filter");
        assert_eq!(rules.len(), 4, "{rules:?}");
        assert!(
            rules.iter().all(|r| !r.comment.contains("LAN")),
            "{rules:?}"
        );
        assert!(filter6(&engine).is_empty());
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_is_completed_after_an_interrupted_first_boot() {
        let store = temp_store("interrupted");
        let backend: Box<dyn SystemBackend> = Box::new(openros_sys::MockBackend::new());
        let mut cut = Engine::with_store(backend, openros_store::ConfigStore::new(&store)).unwrap();
        cut.execute(
            "/ip firewall filter add chain=input protocol=icmp action=accept comment=\"defconf: accept ICMP\"",
            "admin",
        )
        .unwrap();
        let engine = boot(&store, 2);
        assert_eq!(filter_rules(&engine), 5);
        assert!(!engine.default_firewall_pending());
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_leaves_rules_written_before_the_first_boot() {
        let store = temp_store("own-rules");
        let backend: Box<dyn SystemBackend> = Box::new(openros_sys::MockBackend::new());
        let mut first =
            Engine::with_store(backend, openros_store::ConfigStore::new(&store)).unwrap();
        first
            .execute(
                "/ip firewall filter add chain=input action=accept comment=mine",
                "admin",
            )
            .unwrap();
        assert_eq!(filter_rules(&boot(&store, 2)), 1);
        assert_eq!(filter_rules(&boot(&store, 2)), 1);
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn default_firewall_is_retried_after_a_failed_installation() {
        let store = temp_store("retry");
        let config = openros_store::ConfigStore::new(&store);
        let rename_wan = |name: &str| {
            let mut state = config.load().unwrap().unwrap();
            state.interfaces[0].name = name.into();
            config.save(&state).unwrap();
        };
        let mut state = openros_sys::MockBackend::new().snapshot();
        state.default_firewall_pending = true;
        config.save(&state).unwrap();

        // A quote in the port name makes the WAN drop rule fail.
        rename_wan("ether\"1");
        let engine = boot(&store, 2);
        assert_eq!(filter_rules(&engine), 4);
        assert!(engine.default_firewall_pending());

        rename_wan("ether1");
        let engine = boot(&store, 2);
        assert_eq!(filter_rules(&engine), 5);
        assert!(!engine.default_firewall_pending());
        let _ = std::fs::remove_file(&store);
    }
}
