# Security Policy

Thank you for helping keep **OpenROS-Rust** secure! We deeply appreciate the responsible disclosures and fixes contributed by the community (including `@AASHS25`, `@bembenk18`, `@jasafix`, and `@zedreez`).

## Supported Versions

Security fixes follow the official [Release, Channel & LTS Policy](RELEASE_POLICY.md):

| Version / Channel | Status | Security Support |
| :--- | :--- | :--- |
| `0.9.x` (`stable`, current baseline) | Active | Yes — security & stabilization patches until `v1.0.0 LTS` + 3 months overlap |
| `1.0.x` (`long-term` LTS, planned) | Upcoming | Yes — 18 months Active LTS + 6 months Security-Only (24 months total) |
| `< 0.9.0` (`0.8.x` and earlier) | EOL | No — please upgrade to `0.9.x` |

## Reporting a Vulnerability

For **Critical** or **High** vulnerabilities (privilege escalation, authentication bypass, sandbox escape, RCE, credential exposure, etc.), please **do not post a working exploit publicly** before a fix is available.

Instead, please report privately via:
- **GitHub Private Vulnerability Reporting**: https://github.com/dionipe/OpenROS-Rust/security/advisories/new

Please include:
1. Affected version/commit and component (`openros-engine`, `openros-proto-rest`, `openros-proto-winbox`, `openros-proto-rosapi`, `openros-auth`, `image/`, etc.).
2. Clear reproduction steps or minimal PoC (e.g., unit test or CLI command against `MockBackend` / lab VM).
3. Impact assessment (required RBAC policy such as unauthenticated, `read`, `write`, or `policy`).

## Disclosure & Credit

- We aim to acknowledge reports promptly, ship a fix (typically as a fast `.orospkg` package-only patch release), and credit reporters in the release notes and `README.md` Contributors section.
- Every release also embeds a **CycloneDX 1.5 SBOM** at `/etc/openros/sbom.json` audited against **OSV.dev** and the **CISA KEV** catalog.
