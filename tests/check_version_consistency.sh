#!/usr/bin/env bash
# Guard that the workspace version series matches the supported baseline
# declared in SECURITY.md and RELEASE_POLICY.md. A stale workspace version
# (e.g. 0.8.15 while SECURITY.md already supports only 0.9.x) makes release
# artifacts and support guidance disagree about what is actually supported.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# [workspace.package] version = "X.Y.Z" in the root Cargo.toml.
workspace_version="$(
    awk '
        /^\[workspace\.package\]/ { in_pkg = 1; next }
        /^\[/ { in_pkg = 0 }
        in_pkg && /^version[[:space:]]*=/ {
            gsub(/["[:space:]]/, "", $3)
            print $3
            exit
        }
    ' "$ROOT/Cargo.toml"
)"
[ -n "$workspace_version" ] || fail "workspace.package version not found in Cargo.toml"
workspace_series="${workspace_version%.*}"

# SECURITY.md supported-versions table: the row marked Active, e.g.
# | `0.9.x` (`stable`, current baseline) | Active | ... |
security_series="$(
    grep -E '^\| `[0-9]+\.[0-9]+\.x`.*\| Active \|' "$ROOT/SECURITY.md" |
        head -n 1 |
        sed -E 's/^\| `([0-9]+\.[0-9]+)\.x`.*/\1/'
)"
[ -n "$security_series" ] || fail "active baseline series not found in SECURITY.md"

# RELEASE_POLICY.md heading: ### Current `v0.9.x` Series ...
policy_series="$(
    grep -E '^### Current `v[0-9]+\.[0-9]+\.x` Series' "$ROOT/RELEASE_POLICY.md" |
        head -n 1 |
        sed -E 's/^### Current `v([0-9]+\.[0-9]+)\.x` Series.*/\1/'
)"
[ -n "$policy_series" ] || fail "current series heading not found in RELEASE_POLICY.md"

[ "$workspace_series" = "$security_series" ] ||
    fail "Cargo.toml workspace version $workspace_version (series $workspace_series.x) does not match SECURITY.md active baseline $security_series.x"
[ "$workspace_series" = "$policy_series" ] ||
    fail "Cargo.toml workspace version $workspace_version (series $workspace_series.x) does not match RELEASE_POLICY.md current series v$policy_series.x"

echo "PASS: workspace version $workspace_version matches SECURITY.md and RELEASE_POLICY.md baseline $workspace_series.x."
