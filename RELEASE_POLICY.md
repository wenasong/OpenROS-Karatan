# OpenROS-Rust Release, Channel & LTS Policy

This document defines the official **release channels**, **Git branching model**, **backport rules**, and **Long-Term Support (LTS) lifecycle** for **OpenROS-Rust**. Every contributor, maintainer, and release build must follow these rules so development stays separated by track and production routers remain predictable and safe to upgrade.

---

## 1. Release Channels

OpenROS-Rust exposes four official update channels in `/system package update set channel=<channel>` (CLI, WinBox 4, WebFig, and REST API):

| Channel | Git Branch | Tag Format | GitHub Release Type | Target Audience |
| :--- | :--- | :--- | :--- | :--- |
| **`development`** | `main` | `vX.Y.Z-dev.N` / `vX.Y.Z-alpha.N` | Pre-release | Core developers & bleeding-edge lab testing |
| **`testing`** | `release/X.Y` | `vX.Y.Z-rc.N` / `vX.Y.Z-beta.N` | Pre-release | Staging labs, early adopters & soak-test nodes |
| **`stable`** | `release/X.Y` | `vX.Y.Z` | Full Release | General production deployments wanting recent features |
| **`long-term`** *(LTS)* | `lts/X.Y` *(starting at `lts/1.0`)* | `vX.Y.Z` *(on `lts/X.Y` line)* | Full Release (LTS) | Carrier / ISP core & mission-critical production routers |

> **Default channel:** Newly installed routers default to **`stable`**. Production operators who prioritize zero feature churn over new capabilities should switch to **`long-term`** once `v1.0.0 LTS` is published.

---

## 2. Git Branching & Track Separation

Development is strictly separated into three branch tiers so unstable work never leaks into production tracks:

```text
main (development) ──► cut release/X.Y (testing: -rc.N) ──► tag vX.Y.Z (stable)
        │                                                           │
        │                                          (LTS milestones: v1.0.0, v2.0.0, ...)
        │                                                           ▼
        └────────────── cherry-pick -x (fixes only) ──────► lts/X.Y (long-term)
```

### Branch Rules
1. **`main` (`development` track)**
   - The single integration branch for all active development.
   - **All new feature PRs, refactors, and planned breaking changes MUST target `main`.**
   - `main` must always compile cleanly (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`).
2. **`release/X.Y` (`testing` → `stable` track)**
   - Cut from `main` when a minor release enters feature freeze (e.g., `release/0.9`, `release/1.1`).
   - Starts in the **`testing`** channel with release candidate tags (`vX.Y.0-rc.1`, `vX.Y.0-rc.2`, ...).
   - Once RC validation passes, the branch is tagged `vX.Y.0` and promoted to **`stable`**.
   - Only bug fixes, documentation updates, and security patches may land on `release/X.Y`. No new features.
3. **`lts/X.Y` (`long-term` track)**
   - Cut from a designated LTS release (starting with **`lts/1.0`** at `v1.0.0`) only after all **LTS Exit Criteria** pass.
   - **Strict freeze:** Strictly limited to security fixes (CVE / CISA KEV / GHSA), crash/memory-leak fixes, critical routing/NAT/auth regressions, and verified kernel LTS point updates (`7.3.x` → `7.3.y`).
   - **Never** accepts new features, schema/CLI breaking changes, or major kernel series jumps.

---

## 3. Allowed Changes Matrix

| Change Type | `main` (`development`) | `release/X.Y` (`testing`) | `release/X.Y` (`stable`) | `lts/X.Y` (`long-term`) |
| :--- | :---: | :---: | :---: | :---: |
| New features / CLI menus / REST endpoints | Yes | No | No | No |
| Breaking config, API, or package-tree changes | Yes *(next minor/major)* | No | No | **Never** |
| Non-critical bug fixes & polish | Yes | Yes | Case-by-case | No |
| High-impact bug, crash & regression fixes | Yes | Yes | Yes | Yes |
| Security patches (CVE / CISA KEV / GHSA) | Yes | Yes | Yes | **Yes (priority)** |
| Kernel LTS point update (same series, e.g. `7.3.x` → `7.3.y`) | Yes | Yes | Yes *(verified)* | Yes *(verified)* |
| Kernel major series upgrade (e.g. `7.3.x` → `7.x`) | Yes | No | No | **Never** |
| Dependency / crate security bumps (`Cargo.lock`) | Yes | Yes | Yes | Yes *(minimal diff)* |

---

## 4. Fix-First-on-`main` & Backport Workflow

To prevent fixes from disappearing in newer releases:

1. **Fix on `main` first:** Every bug fix or security patch MUST be merged into `main` first (unless the bug only exists on an older release branch).
2. **Backport via `cherry-pick -x`:** Maintainers backport the commit to affected `release/X.Y` and `lts/X.Y` branches using:
   ```bash
   git checkout lts/1.0
   git cherry-pick -x <commit-sha>
   ```
   The `-x` flag preserves the source commit reference for audit traceability.
3. **Never merge release branches backward into `main`:** Do not run `git merge lts/1.0` or `git merge release/X.Y` into `main`. Keep history linear and cherry-pick explicitly.
4. **Embargoed security fixes:** For private advisories (GHSA), patches are prepared in a private security fork/advisory branch, verified against `main` and all active `stable` / `lts/*` branches, and pushed simultaneously upon disclosure.

---

## 5. LTS Support Lifecycle & Pre-LTS Transition

### LTS Support Windows (Starting at `v1.0.0 LTS`)
Each LTS minor line (e.g., `lts/1.0`) is supported for **24 months** total:

- **Phase 1 — Active LTS Support (Months 0–18):**
  - Security fixes (Critical, High, Medium CVE & CISA KEV).
  - Crash, memory-leak, data-corruption, and critical routing/firewall/PPPoE/CGNAT regression fixes.
  - Verified Linux LTS kernel point releases within the same kernel series.
- **Phase 2 — Security-Only Maintenance (Months 19–24):**
  - Critical & High security vulnerabilities (CVE / CISA KEV) only.
  - No behavioral or non-security changes.
- **Phase 3 — End of Life (After Month 24):**
  - Branch is archived; no further `.orospkg` updates are published.
- **LTS Overlap Guarantee:** A new LTS line is released with at least **6 months of overlap** before the previous LTS line reaches EOL so operators have time to stage upgrades.

### Current `v0.9.x` Series (Pre-LTS Baseline)
- `v0.9.x` is the active pre-LTS stabilization & security baseline series on `main` / `release/0.9`.
- `v0.9.x` will continue receiving security and stabilization patches until **`v1.0.0 LTS` is released + 3 months transition overlap**, ensuring a clean in-place upgrade path (including the `routeros` → `openros` package alias).

---

## 6. Promotion & `v1.0.0 LTS` Exit Criteria

### Standard Promotion (`development` → `testing` → `stable`)
- All CI checks pass (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, QEMU smoke tests).
- At least one `-rc.1` build is published to `testing` and verified before cutting `vX.Y.0` on `stable` (hotfix patches `vX.Y.Z` for Critical/High security issues may fast-track after verification).

### Mandatory Exit Criteria for `v1.0.0 LTS` (and future `lts/*` cuts)
1. **Zero open P0/P1** security or stability issues.
2. **72-hour bare-metal soak test** passing under sustained BGP full-table, PPPoE concentrator, and CGNAT workloads with zero memory leaks or daemon crashes.
3. **Verified in-place upgrade & rollback** from the previous supported line (`v0.9.x` → `v1.0.0`, including `routeros` → `openros` package alias and kernel rollback safety).
4. **Published reproducible bare-metal benchmarks** (Gbps, Mpps, CPS, concurrent NAT sessions).
5. **Release artifact verification:**
   - All `.orospkg` packages signed with the official Ed25519 key and verified with `openros-verify`.
   - Clean release-only `SHA256SUMS` matching every uploaded asset.
   - Embedded CycloneDX 1.5 SBOM (`/etc/openros/sbom.json`) scanned against OSV.dev & CISA KEV with zero unaddressed Critical/High KEV findings.

---

## 7. Channel Resolution Roadmap (`/system package update`)

Currently, `/system package update` validates all four channel names (`long-term`, `stable`, `testing`, `development`) and distinguishes prereleases (`testing`/`development`) from full releases (`stable`/`long-term`). As `release/X.Y` and `lts/X.Y` branches become active toward `v1.0.0`, release metadata will publish a signed channel manifest (`channels.json`) so each channel resolves independently to its exact designated tag:

- `development` → latest `-dev` / `-alpha` tag from `main`
- `testing` → latest `-rc` / `-beta` tag from active `release/X.Y`
- `stable` → latest `vX.Y.Z` tag from active `release/X.Y`
- `long-term` → latest `vX.Y.Z` tag from active `lts/X.Y`
