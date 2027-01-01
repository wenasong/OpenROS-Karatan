#!/usr/bin/env python3
"""OpenROS-Rust SBOM Generator & CVE / CISA KEV Correlator.

Zero external dependencies (Python 3 stdlib only).
Maps all 3 dependency layers of OpenROS-Rust:
  1. Rust crates (Cargo.lock -> crates.io / RustSec / OSV)
  2. Bundled Linux userland binaries & shared libraries (dpkg-query -> Debian/Ubuntu OSV)
  3. Linux next-20261229 (linux-next) kernel (image/build.sh -> Linux OSV)

Cross-references every discovered CVE against the official CISA KEV catalog
(Known Exploited Vulnerabilities) and computes the fastest targeted rebuild
action (--rust-only, --libs-only, or --kernel).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Host binaries bundled into OpenROS-Rust SquashFS rootfs by image/build.sh
BUNDLED_HOST_BINARIES = [
    "/bin/busybox",
    "/usr/bin/busybox",
    "/usr/sbin/nft",
    "/sbin/nft",
    "/usr/sbin/dropbear",
    "/usr/bin/dropbearkey",
    "/usr/lib/openssh/sftp-server",
    "/usr/bin/scp",
    "/usr/bin/traceroute",
    "/sbin/ip",
    "/usr/sbin/ip",
    "/sbin/tc",
    "/usr/sbin/tc",
    "/usr/bin/wg",
    "/usr/lib/frr/zebra",
    "/usr/lib/frr/ospfd",
    "/usr/lib/frr/ldpd",
    "/usr/lib/frr/bfdd",
    "/usr/lib/frr/mgmtd",
    "/usr/bin/vtysh",
    "/usr/sbin/bird",
    "/usr/sbin/birdc",
    "/usr/lib/ipsec/charon",
    "/usr/sbin/swanctl",
    "/usr/sbin/pppd",
    "/usr/sbin/xl2tpd",
    "/usr/sbin/pptpd",
    "/usr/sbin/openvpn",
    "/usr/bin/openssl",
    "/usr/bin/curl",
    "/usr/bin/script",
    "/usr/bin/tcpdump",
    "/usr/sbin/haproxy",
    "/usr/sbin/freeradius",
    "/usr/bin/crun",
    "/usr/sbin/mosquitto",
    "/usr/sbin/radvd",
    "/usr/bin/qmicli",
    "/usr/bin/mbimcli",
    "/usr/sbin/usb_modeswitch",
    "/usr/libexec/qmi-proxy",
    "/usr/libexec/mbim-proxy",
    "/usr/lib/libqmi/qmi-proxy",
    "/usr/lib/libmbim/mbim-proxy",
]


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_workspace_version(repo_root: Path) -> str:
    cargo_toml = repo_root / "Cargo.toml"
    if cargo_toml.exists():
        m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_toml.read_text(errors="replace"), re.M)
        if m:
            return m.group(1)
    return "0.0.0"


def read_kernel_version(repo_root: Path) -> str:
    build_sh = repo_root / "image" / "build.sh"
    if build_sh.exists():
        m = re.search(r'KERNEL_VERSION="\$\{KERNEL_VERSION:-([^}]+)\}"', build_sh.read_text(errors="replace"))
        if m:
            return m.group(1)
    return "next-20261229"


def parse_cargo_lock(repo_root: Path) -> list[dict[str, Any]]:
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.exists():
        return []
    text = lock_path.read_text(errors="replace")
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]
    comps: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for blk in blocks:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', blk)
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', blk)
        src_m = re.search(r'(?m)^source\s*=\s*"([^"]+)"', blk)
        if not name_m or not ver_m:
            continue
        name, ver = name_m.group(1), ver_m.group(1)
        if not src_m:
            # Workspace local crate (not published on crates.io)
            continue
        key = (name, ver)
        if key in seen:
            continue
        seen.add(key)
        comps.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:cargo/{name}@{ver}",
                "ecosystem": "crates.io",
                "layer": "rust",
                "rebuild_mode": "--rust-only",
            }
        )
    comps.sort(key=lambda c: (c["name"], c["version"]))
    return comps


def detect_os_ecosystem() -> tuple[str, str]:
    """Return (osv_ecosystem, purl_distro) for the build host."""
    os_release = Path("/etc/os-release")
    if os_release.exists():
        txt = os_release.read_text(errors="replace")
        id_m = re.search(r'(?m)^ID="?([^"\n]+)"?', txt)
        ver_m = re.search(r'(?m)^VERSION_ID="?([^"\n]+)"?', txt)
        distro = (id_m.group(1) if id_m else "debian").lower()
        ver = ver_m.group(1) if ver_m else ""
        if distro == "ubuntu":
            return (f"Ubuntu:{ver}" if ver else "Ubuntu", "ubuntu")
        if distro == "debian":
            return (f"Debian:{ver}" if ver else "Debian", "debian")
    return ("Debian", "debian")


def collect_bundled_system_packages() -> list[dict[str, Any]]:
    """Map bundled host binaries + their ldd shared libraries to dpkg packages."""
    if not Path("/usr/bin/dpkg-query").exists():
        return []

    osv_eco, purl_distro = detect_os_ecosystem()
    file_paths: set[str] = set()
    for b in BUNDLED_HOST_BINARIES:
        p = Path(b)
        if p.exists():
            file_paths.add(str(p))
            try:
                out = subprocess.check_output(["ldd", str(p)], stderr=subprocess.DEVNULL, text=True)
                for line in out.splitlines():
                    m = re.search(r"(/\S+)", line)
                    if m and Path(m.group(1)).exists():
                        file_paths.add(m.group(1))
            except Exception:
                pass

    if not file_paths:
        return []

    # Resolve owning dpkg packages in batches
    pkg_names: set[str] = set()
    path_list = sorted(file_paths)
    for i in range(0, len(path_list), 60):
        chunk = path_list[i : i + 60]
        try:
            proc = subprocess.run(
                ["dpkg-query", "-S", *chunk],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if ":" in line:
                    pkg = line.split(":", 1)[0].split(",")[0].strip()
                    if pkg:
                        pkg_names.add(pkg)
        except Exception:
            pass

    if not pkg_names:
        return []

    comps: list[dict[str, Any]] = []
    seen_src: set[tuple[str, str]] = set()
    try:
        proc = subprocess.run(
            [
                "dpkg-query",
                "-W",
                "-f=${Package}\t${source:Package}\t${Version}\n",
                *sorted(pkg_names),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            bin_pkg, src_pkg, ver = parts[0].strip(), parts[1].strip() or parts[0].strip(), parts[2].strip()
            key = (src_pkg, ver)
            if key in seen_src:
                continue
            seen_src.add(key)
            comps.append(
                {
                    "type": "library" if bin_pkg.startswith("lib") else "application",
                    "name": src_pkg,
                    "binary_package": bin_pkg,
                    "version": ver,
                    "purl": f"pkg:deb/{purl_distro}/{src_pkg}@{ver}",
                    "ecosystem": osv_eco,
                    "layer": "system",
                    "rebuild_mode": "--libs-only",
                }
            )
    except Exception:
        pass

    # Add Accel-PPP (compiled from source if cached)
    accel_cache = (
        Path(os.environ.get("OPENROS_RUST_CACHE", str(Path.home() / ".cache" / "openros-rust")))
        / "accel-ppp-stage"
    )
    try:
        has_accel = accel_cache.exists()
    except OSError:
        has_accel = False
    if has_accel:
        comps.append(
            {
                "type": "application",
                "name": "accel-ppp",
                "version": "1.13.0",
                "purl": "pkg:github/accel-ppp/accel-ppp@1.13.0",
                "ecosystem": "GIT",
                "layer": "system",
                "rebuild_mode": "--libs-only",
            }
        )

    comps.sort(key=lambda c: (c["name"], c["version"]))
    return comps


def generate_sbom(repo_root: Path) -> dict[str, Any]:
    app_ver = read_workspace_version(repo_root)
    kver = read_kernel_version(repo_root)
    rust_comps = parse_cargo_lock(repo_root)
    sys_comps = collect_bundled_system_packages()
    kernel_comp = {
        "type": "operating-system",
        "name": "linux-kernel",
        "version": kver,
        "purl": f"pkg:generic/linux-kernel@{kver}",
        "ecosystem": "Linux",
        "layer": "kernel",
        "rebuild_mode": "--kernel",
    }
    all_comps = [kernel_comp, *sys_comps, *rust_comps]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {
                "type": "operating-system",
                "name": "OpenROS-Rust",
                "version": app_ver,
            },
            "summary": {
                "total": len(all_comps),
                "kernel": 1,
                "system": len(sys_comps),
                "rust": len(rust_comps),
            },
        },
        "components": all_comps,
    }


def http_json(url: str, payload: dict[str, Any] | None = None, timeout: int = 25) -> Any:
    headers = {"User-Agent": "OpenROS-Rust-Security-Audit/1.0", "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_cisa_kev() -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    try:
        data = http_json(CISA_KEV_URL, timeout=25)
        catalog = {}
        for item in data.get("vulnerabilities", []):
            cve = item.get("cveID")
            if cve:
                catalog[cve] = item
        meta = {
            "loaded": True,
            "catalog_version": data.get("catalogVersion", ""),
            "date_released": data.get("dateReleased", ""),
            "count": len(catalog),
        }
        return catalog, meta
    except Exception as exc:
        return {}, {"loaded": False, "error": str(exc), "count": 0}


def _version_sort_key(ver: str) -> tuple[tuple[int, int, str], ...]:
    parts: list[tuple[int, int, str]] = []
    for tok in re.split(r"([0-9]+)", ver):
        if not tok:
            continue
        if tok.isdigit():
            parts.append((1, int(tok), ""))
        else:
            parts.append((0, 0, tok))
    return tuple(parts)


def extract_fixed_version(vuln: dict[str, Any], comp_name: str) -> str:
    fixes: list[str] = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("name") and pkg.get("name").lower() != comp_name.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev and ev["fixed"]:
                    fixes.append(str(ev["fixed"]))
    if fixes:
        return sorted(set(fixes), key=_version_sort_key)[-1]
    return ""


def _bucket_cvss_score(val: float) -> str:
    if val >= 9.0:
        return "CRITICAL"
    if val >= 7.0:
        return "HIGH"
    if val >= 4.0:
        return "MEDIUM"
    return "LOW"


def extract_severity(vuln: dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific", {})
    sev = db_spec.get("severity")
    if isinstance(sev, str) and sev.strip():
        return sev.strip().upper()
    best_num: float | None = None
    has_cvss_vector = False
    for s in vuln.get("severity", []):
        raw = str(s.get("score", "")).strip()
        if not raw:
            continue
        try:
            num = float(raw)
            if 0.0 <= num <= 10.0:
                best_num = num if best_num is None else max(best_num, num)
                continue
        except ValueError:
            pass
        if raw.startswith("CVSS:"):
            has_cvss_vector = True
            # Derive conservative bucket from impact metrics when only a vector string is present
            if "/C:H/I:H/A:H" in raw and "/AV:N" in raw:
                best_num = max(best_num or 0.0, 9.0)
            elif any(m in raw for m in ("/C:H", "/I:H", "/A:H")):
                best_num = max(best_num or 0.0, 7.0)
            elif any(m in raw for m in ("/C:L", "/I:L", "/A:L")):
                best_num = max(best_num or 0.0, 4.0)
    if best_num is not None:
        return _bucket_cvss_score(best_num)
    if has_cvss_vector:
        return "MEDIUM"
    return "MEDIUM"


def scan_sbom(sbom: dict[str, Any]) -> dict[str, Any]:
    comps: list[dict[str, Any]] = sbom.get("components", [])
    kev_map, kev_meta = fetch_cisa_kev()

    # Build OSV batch queries for components with known ecosystems
    query_items: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for c in comps:
        eco = c.get("ecosystem", "")
        name = c.get("name", "")
        ver = c.get("version", "")
        if not ver or eco in ("", "GIT"):
            continue
        if eco == "Linux":
            query_items.append((c, {"version": ver, "package": {"name": "Kernel", "ecosystem": "Linux"}}))
        else:
            query_items.append((c, {"version": ver, "package": {"name": name, "ecosystem": eco}}))

    raw_hits: list[tuple[dict[str, Any], str]] = []
    osv_errors: list[str] = []
    batch_size = 150
    for i in range(0, len(query_items), batch_size):
        chunk = query_items[i : i + batch_size]
        try:
            resp = http_json(OSV_QUERYBATCH_URL, {"queries": [q for _, q in chunk]}, timeout=30)
            results = resp.get("results", [])
            for (comp, _), res in zip(chunk, results):
                for v in res.get("vulns", []):
                    vid = v.get("id")
                    if vid:
                        raw_hits.append((comp, vid))
        except Exception as exc:
            osv_errors.append(str(exc))

    # Fetch full advisory metadata in parallel (deduplicated by OSV ID; never truncate KEV correlation)
    vuln_cache: dict[str, dict[str, Any]] = {}
    unique_ids = sorted({vid for _, vid in raw_hits})

    def _fetch_one(vid: str) -> tuple[str, dict[str, Any]]:
        encoded = urllib.parse.quote(vid, safe="")
        try:
            return vid, http_json(OSV_VULN_URL.format(encoded), timeout=12)
        except Exception:
            return vid, {"id": vid, "summary": "Advisory metadata unavailable"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for vid, vdata in pool.map(_fetch_one, unique_ids):
            vuln_cache[vid] = vdata

    findings: list[dict[str, Any]] = []
    seen_finding: set[tuple[str, str, str]] = set()
    for comp, vid in raw_hits:
        vdata = vuln_cache.get(vid, {"id": vid})
        aliases = vdata.get("aliases", []) or []
        cves = [a for a in aliases if isinstance(a, str) and a.startswith("CVE-")]
        if vid.startswith("CVE-") and vid not in cves:
            cves.insert(0, vid)
        primary_cve = cves[0] if cves else vid
        fkey = (comp["name"], comp["version"], primary_cve)
        if fkey in seen_finding:
            continue
        seen_finding.add(fkey)

        kev_entry = None
        for cve in cves:
            if cve in kev_map:
                kev_entry = kev_map[cve]
                break

        refs = [r.get("url") for r in vdata.get("references", []) if r.get("url")]
        sev = "CRITICAL" if kev_entry else extract_severity(vdata)
        findings.append(
            {
                "id": vid,
                "cve": primary_cve,
                "aliases": cves,
                "is_kev": kev_entry is not None,
                "kev_due_date": kev_entry.get("dueDate", "") if kev_entry else "",
                "kev_date_added": kev_entry.get("dateAdded", "") if kev_entry else "",
                "kev_ransomware": kev_entry.get("knownRansomwareCampaignUse", "") if kev_entry else "",
                "kev_action": kev_entry.get("requiredAction", "") if kev_entry else "",
                "severity": sev,
                "component": comp["name"],
                "version": comp["version"],
                "layer": comp.get("layer", "unknown"),
                "ecosystem": comp.get("ecosystem", ""),
                "fixed_version": extract_fixed_version(vdata, comp["name"]),
                "rebuild_mode": comp.get("rebuild_mode", "--rust-only"),
                "summary": (vdata.get("summary") or vdata.get("details", "")[:180]).strip(),
                "url": refs[0] if refs else f"https://osv.dev/vulnerability/{urllib.parse.quote(vid, safe='')}",
            }
        )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 3, "LOW": 4}
    findings.sort(key=lambda f: (0 if f["is_kev"] else 1, sev_rank.get(f["severity"], 5), f["component"], f["cve"]))

    kev_count = sum(1 for f in findings if f["is_kev"])
    crit_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    rebuild_modes = sorted({f["rebuild_mode"] for f in findings})
    scan_failed = bool(osv_errors) or not bool(kev_meta.get("loaded", False))
    if kev_count > 0:
        status = "ACTION_REQUIRED_KEV"
    elif scan_failed:
        status = "SCAN_FAILED"
    elif findings:
        status = "REVIEW_CVE"
    else:
        status = "CLEAN"

    return {
        "scanned_at": utc_now_iso(),
        "openros_version": sbom.get("metadata", {}).get("component", {}).get("version", ""),
        "sbom_summary": sbom.get("metadata", {}).get("summary", {}),
        "kev_catalog": kev_meta,
        "osv_errors": osv_errors,
        "summary": {
            "total_findings": len(findings),
            "kev_count": kev_count,
            "critical_count": crit_count,
            "high_count": high_count,
            "recommended_rebuild_modes": rebuild_modes,
            "status": status,
        },
        "findings": findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sb = report["sbom_summary"]
    lines = [
        f"# OpenROS-Rust CVE & CISA KEV Security Report ({report['openros_version']})",
        "",
        f"- **Scanned At (UTC)**: `{report['scanned_at']}`",
        f"- **Status**: `{s['status']}`",
        f"- **SBOM Components**: `{sb.get('total', 0)}` total (`{sb.get('rust', 0)}` Rust crates, `{sb.get('system', 0)}` system packages/libs, `{sb.get('kernel', 1)}` Linux kernel)",
        f"- **CISA KEV Catalog**: `{report['kev_catalog'].get('count', 0)}` known exploited CVEs (release `{report['kev_catalog'].get('catalog_version', 'n/a')}`)",
        f"- **Findings**: `{s['total_findings']}` total | **{s['kev_count']} CISA KEV** | `{s['critical_count']}` Critical | `{s['high_count']}` High",
        "",
    ]
    if report["findings"]:
        lines += [
            "## Findings",
            "",
            "| KEV | Severity | CVE / OSV | Component | Installed | Fixed | Fast Rebuild | Summary |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for f in report["findings"]:
            kev_badge = "**YES**" if f["is_kev"] else "no"
            summary = f["summary"].replace("|", "/").replace("\n", " ")[:90]
            lines.append(
                f"| {kev_badge} | {f['severity']} | [{f['cve']}]({f['url']}) | `{f['component']}` ({f['layer']}) | `{f['version']}` | `{f['fixed_version'] or '-'}` | `{f['rebuild_mode']}` | {summary} |"
            )
        lines += [
            "",
            "## Recommended Fast-Rebuild Commands",
            "",
            "```bash",
        ]
        for mode in s["recommended_rebuild_modes"]:
            lines.append(f"sudo bash scripts/fast-security-rebuild.sh {mode}")
        lines.append("```")
    else:
        lines.append("No known CVEs or CISA KEV vulnerabilities matched the current SBOM.")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="OpenROS-Rust SBOM & CVE/CISA KEV Correlator")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--generate-sbom", action="store_true", help="Generate CycloneDX SBOM JSON")
    ap.add_argument("--sbom-in", help="Existing SBOM JSON to scan instead of generating")
    ap.add_argument("--sbom-out", help="Write CycloneDX SBOM JSON to this path")
    ap.add_argument("--scan", action="store_true", help="Query OSV.dev + CISA KEV catalog")
    ap.add_argument("--json-out", help="Write CVE/KEV JSON report to this path")
    ap.add_argument("--md-out", help="Write CVE/KEV Markdown report to this path")
    ap.add_argument("--fail-on-kev", action="store_true", help="Exit 2 if any CISA KEV is matched")
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    if args.sbom_in:
        sbom = json.loads(Path(args.sbom_in).read_text(errors="replace"))
    else:
        sbom = generate_sbom(repo_root)

    if args.sbom_out or args.generate_sbom:
        out_path = Path(args.sbom_out or (repo_root / "build" / "sbom.cdx.json"))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sbom, indent=2) + "\n")
        print(f"SBOM written to {out_path} ({sbom['metadata']['summary']['total']} components)")

    if args.scan:
        report = scan_sbom(sbom)
        if args.json_out:
            p = Path(args.json_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(report, indent=2) + "\n")
            print(f"CVE/KEV JSON report written to {p}")
        if args.md_out:
            p = Path(args.md_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(render_markdown(report))
            print(f"CVE/KEV Markdown report written to {p}")
        s = report["summary"]
        print(
            f"Audit summary: status={s['status']} findings={s['total_findings']} "
            f"kev={s['kev_count']} critical={s['critical_count']} high={s['high_count']}"
        )
        if args.fail_on_kev and s["kev_count"] > 0:
            return 2
        if s["status"] == "SCAN_FAILED":
            return 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
