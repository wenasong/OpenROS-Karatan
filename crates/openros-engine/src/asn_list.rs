//! Atomic address-list integration for ASN prefix fetches.
//!
//! Stage 3 of the ASN address-list feature: stage 1 (`asn_prefix`) plans
//! the diff and stage 2 (`asn_fetch`) retrieves the prefixes. This module
//! is the only place that turns a fetched prefix set into address-list
//! entries, and it does so atomically: the complete replacement entry
//! set is built and validated in memory first, then handed to the store
//! in a single all-or-nothing `replace` call. A validation failure, a
//! conflicting fetch, or a store error therefore leaves the existing
//! list exactly as it was; there is no add/remove sequence that can
//! stop halfway and leave a partial list behind.
//!
//! Ownership is the `asn-fetch AS<n> <source> <time>` comment tag from
//! stage 1. Refresh and remove only ever drop entries tagged for the
//! requested ASN in the requested list: manual entries, other ASNs'
//! entries, entries in other lists, and entries whose address is not a
//! plain IP/CIDR (ranges, hostnames) are carried over untouched.
//! Fetched prefixes overlapping a manual or another ASN's entry are
//! skipped and reported by default; only an explicit
//! `ConflictPolicy::Force` adds them anyway (the existing entry still
//! stays). Kept entries keep their original tag and disabled flag, so
//! a refresh that changes nothing performs no store write at all.
//!
//! This integrates the IPv4 address-list (`ip/firewall/address-list`)
//! only: a fetched set containing IPv6 prefixes is rejected whole
//! rather than partially installed or silently filtered, so callers
//! select the address family before refreshing. The IPv6 table is a
//! separate store and lands with the CLI stage.

use openros_sys::{AddressListRecord, SystemBackend};

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::asn_prefix::{
    ConflictPolicy, ExistingEntry, FetchTag, MAX_FETCHED_PREFIXES, Prefix, PrefixSource,
    apply_conflict_policy, plan_refresh,
};

/// Longest address-list name accepted here, matching the nftables set
/// name limit in `openros-firewall`.
pub const MAX_LIST_NAME_BYTES: usize = 64;

/// Largest total entry set scanned or written in one operation (the
/// backend's atomic-replace cap). Bounds the in-memory replacement
/// set on small routers; one fetch alone is already capped at
/// `MAX_FETCHED_PREFIXES`.
pub use openros_sys::MAX_ADDRESS_LIST_ENTRIES;

/// Storage the integration needs: read every entry, then swap the whole
/// set in one call. `replace_address_list_entries` must be
/// all-or-nothing: on `Err` the previous entries are still in place.
/// Every `SystemBackend` implements this via its atomic
/// `replace_address_lists`; tests use a local mock that can fail the
/// swap on demand.
pub trait AddressListStore {
    fn address_list_entries(&self) -> Vec<AddressListRecord>;
    fn replace_address_list_entries(
        &mut self,
        entries: Vec<AddressListRecord>,
    ) -> Result<(), String>;
}

impl<B: SystemBackend> AddressListStore for B {
    fn address_list_entries(&self) -> Vec<AddressListRecord> {
        self.list_address_lists()
    }

    fn replace_address_list_entries(
        &mut self,
        entries: Vec<AddressListRecord>,
    ) -> Result<(), String> {
        self.replace_address_lists(entries)
    }
}

/// What one refresh/remove did, for operator reporting. `conflicts`
/// lists `(fetched, existing)` overlaps that were skipped (default
/// policy) or applied anyway (`Force`); the existing entry is kept in
/// both cases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AsnListReport {
    pub added: usize,
    pub removed: usize,
    /// This ASN's tagged entries retained by a refresh.
    pub kept: usize,
    pub conflicts: Vec<(Prefix, Prefix)>,
    /// Entries in the target list whose address is not a plain IP/CIDR
    /// and were therefore carried over without conflict checking.
    pub opaque_kept: usize,
}

/// Refresh `list` from a fetched prefix set for `asn`, tagging new
/// entries `asn-fetch AS<asn> <source> <fetched_at>`.
///
/// Fail-closed before any store write: an empty fetch, a default
/// route, an oversized fetch, or an invalid list/ASN/timestamp is an
/// error and changes nothing (use `remove_asn_address_list` to clear a
/// list on purpose). The replacement set is then built in full and
/// swapped in with one store call.
pub fn refresh_asn_address_list<S: AddressListStore>(
    store: &mut S,
    list: &str,
    asn: u32,
    source: PrefixSource,
    fetched_at: &str,
    fetched: &[Prefix],
    policy: ConflictPolicy,
) -> Result<AsnListReport, String> {
    validate_list_and_asn(list, asn)?;
    validate_fetched_at(fetched_at)?;
    if fetched.is_empty() {
        return Err(
            "fetched prefix set is empty; keeping the existing list (use remove to clear it)"
                .to_string(),
        );
    }
    if fetched.len() > MAX_FETCHED_PREFIXES {
        return Err(format!(
            "{} fetched prefixes exceeds the {MAX_FETCHED_PREFIXES} entry limit",
            fetched.len()
        ));
    }
    if fetched.iter().any(Prefix::is_default_route) {
        return Err("fetched set contains a default route; refusing the whole refresh".to_string());
    }
    if fetched.iter().any(|prefix| !prefix.is_ipv4()) {
        return Err(
            "fetched set contains IPv6 prefixes; this is the IPv4 address-list, select the address family before refreshing"
                .to_string(),
        );
    }
    let fetched_set: BTreeSet<Prefix> = fetched.iter().copied().collect();

    let entries = store.address_list_entries();
    if entries.len() > MAX_ADDRESS_LIST_ENTRIES {
        return Err(format!(
            "{} existing address-list entries exceeds the {MAX_ADDRESS_LIST_ENTRIES} entry limit",
            entries.len()
        ));
    }

    // Plan against the target list's parseable entries only; other
    // lists and opaque addresses never enter the diff.
    let mut existing: Vec<ExistingEntry> = Vec::new();
    for entry in &entries {
        if entry.list != list {
            continue;
        }
        if let Some(prefix) = parse_entry_prefix(&entry.address) {
            existing.push(ExistingEntry {
                prefix,
                tag: FetchTag::parse(&entry.comment),
            });
        }
    }
    let fetched_sorted: Vec<Prefix> = fetched_set.iter().copied().collect();
    let plan = apply_conflict_policy(plan_refresh(&existing, asn, &fetched_sorted), policy);

    // Build the complete replacement set in memory. Original order is
    // preserved; new entries are appended. Only this ASN's tagged
    // entries in this list can drop out (stale, duplicate, or with a
    // hand-edited opaque address); everything else is carried over
    // byte-for-byte, including disabled flags and comments.
    // Bounded by the existing-entry cap plus the fetched cap; the
    // installed set itself is checked against the cap below, after
    // stale owned entries have dropped out.
    let capacity = entries
        .len()
        .checked_add(plan.add.len())
        .ok_or_else(|| "address-list entry count overflow".to_string())?;
    let mut next: Vec<AddressListRecord> = Vec::with_capacity(capacity);
    let mut report = AsnListReport {
        conflicts: plan.conflicts,
        ..Default::default()
    };
    let mut kept_prefixes: BTreeSet<Prefix> = BTreeSet::new();
    for entry in entries {
        if entry.list != list {
            next.push(entry);
            continue;
        }
        let owned = FetchTag::parse(&entry.comment).is_some_and(|tag| tag.asn == asn);
        if !owned {
            if parse_entry_prefix(&entry.address).is_none() {
                report.opaque_kept += 1;
            }
            next.push(entry);
            continue;
        }
        match parse_entry_prefix(&entry.address) {
            Some(prefix) if fetched_set.contains(&prefix) && kept_prefixes.insert(prefix) => {
                report.kept += 1;
                next.push(entry);
            }
            _ => report.removed += 1,
        }
    }
    let comment = FetchTag {
        asn,
        source,
        fetched_at: fetched_at.to_string(),
    }
    .comment();
    for prefix in &plan.add {
        next.push(AddressListRecord {
            // Empty id: the backend assigns a fresh one during the
            // atomic replace.
            id: String::new(),
            list: list.to_string(),
            address: prefix.to_string(),
            disabled: false,
            comment: comment.clone(),
            created_at: 0,
        });
        report.added += 1;
    }

    if next.len() > MAX_ADDRESS_LIST_ENTRIES {
        return Err(format!(
            "refresh would install {} entries, over the {MAX_ADDRESS_LIST_ENTRIES} entry limit",
            next.len()
        ));
    }
    if report.added == 0 && report.removed == 0 {
        return Ok(report);
    }
    store.replace_address_list_entries(next)?;
    Ok(report)
}

/// Remove only the entries in `list` tagged for `asn`. Manual entries,
/// other ASNs' entries and other lists are untouched, and removing
/// when nothing is owned performs no store write.
pub fn remove_asn_address_list<S: AddressListStore>(
    store: &mut S,
    list: &str,
    asn: u32,
) -> Result<AsnListReport, String> {
    validate_list_and_asn(list, asn)?;
    let entries = store.address_list_entries();
    if entries.len() > MAX_ADDRESS_LIST_ENTRIES {
        return Err(format!(
            "{} existing address-list entries exceeds the {MAX_ADDRESS_LIST_ENTRIES} entry limit",
            entries.len()
        ));
    }
    let mut next: Vec<AddressListRecord> = Vec::with_capacity(entries.len());
    let mut report = AsnListReport::default();
    for entry in entries {
        let owned =
            entry.list == list && FetchTag::parse(&entry.comment).is_some_and(|tag| tag.asn == asn);
        if owned {
            report.removed += 1;
            continue;
        }
        if entry.list == list && parse_entry_prefix(&entry.address).is_none() {
            report.opaque_kept += 1;
        }
        next.push(entry);
    }
    if report.removed == 0 {
        return Ok(report);
    }
    store.replace_address_list_entries(next)?;
    Ok(report)
}

fn validate_list_and_asn(list: &str, asn: u32) -> Result<(), String> {
    if asn == 0 {
        return Err("AS0 is not a routable origin".to_string());
    }
    if list.is_empty() || list.len() > MAX_LIST_NAME_BYTES {
        return Err(format!(
            "address-list name must be 1..={MAX_LIST_NAME_BYTES} bytes"
        ));
    }
    if list.chars().any(char::is_control) {
        return Err("address-list name must not contain control characters".to_string());
    }
    Ok(())
}

/// The tag is whitespace-separated, so the timestamp must round-trip
/// as one token; anything else would make ownership unparseable.
fn validate_fetched_at(fetched_at: &str) -> Result<(), String> {
    if fetched_at.is_empty()
        || fetched_at.len() > 64
        || fetched_at
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("fetched-at timestamp must be one token of at most 64 bytes".to_string());
    }
    Ok(())
}

/// An entry address as a prefix: CIDR as-is, a bare IP as a host
/// route. Ranges, hostnames and anything else are opaque (`None`) and
/// are preserved without conflict checking.
fn parse_entry_prefix(address: &str) -> Option<Prefix> {
    let address = address.trim();
    if address.contains('/') {
        return Prefix::parse(address).ok();
    }
    let addr: IpAddr = address.parse().ok()?;
    Some(Prefix {
        addr,
        len: if addr.is_ipv4() { 32 } else { 128 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn_prefix::FetchTag;

    fn p(text: &str) -> Prefix {
        Prefix::parse(text).unwrap()
    }

    fn tag(asn: u32) -> String {
        FetchTag {
            asn,
            source: PrefixSource::Ripestat,
            fetched_at: "2027-01-02T00:00:00Z".to_string(),
        }
        .comment()
    }

    fn rec(id: &str, list: &str, address: &str, comment: &str) -> AddressListRecord {
        AddressListRecord {
            id: id.to_string(),
            list: list.to_string(),
            address: address.to_string(),
            disabled: false,
            comment: comment.to_string(),
            created_at: 0,
        }
    }

    /// In-memory store honouring the all-or-nothing contract, with a
    /// switch to make the swap fail the way a backend error would.
    #[derive(Default)]
    struct MockStore {
        entries: Vec<AddressListRecord>,
        replace_calls: usize,
        fail_replace: bool,
    }

    impl AddressListStore for MockStore {
        fn address_list_entries(&self) -> Vec<AddressListRecord> {
            self.entries.clone()
        }

        fn replace_address_list_entries(
            &mut self,
            mut entries: Vec<AddressListRecord>,
        ) -> Result<(), String> {
            self.replace_calls += 1;
            if self.fail_replace {
                return Err("simulated store failure".to_string());
            }
            for (i, entry) in entries.iter_mut().enumerate() {
                if entry.id.is_empty() {
                    entry.id = format!("*new{i}");
                }
            }
            self.entries = entries;
            Ok(())
        }
    }

    fn addresses(store: &MockStore, list: &str) -> Vec<String> {
        let mut out: Vec<String> = store
            .entries
            .iter()
            .filter(|e| e.list == list)
            .map(|e| e.address.clone())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn refresh_adds_tagged_and_removes_only_own_stale() {
        let mut store = MockStore {
            entries: vec![
                rec("*1", "AS13335", "192.0.2.0/24", "manual keep"),
                rec("*2", "AS13335", "198.51.100.0/24", &tag(15169)),
                rec("*3", "AS13335", "203.0.113.0/24", &tag(13335)),
                rec("*4", "AS13335", "1.1.1.0/24", &tag(13335)),
                rec("*5", "other", "203.0.113.0/24", &tag(13335)),
            ],
            ..Default::default()
        };
        let report = refresh_asn_address_list(
            &mut store,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &[p("1.1.1.0/24"), p("1.0.0.0/24"), p("1.0.0.0/24")],
            ConflictPolicy::SkipConflicting,
        )
        .unwrap();
        assert_eq!(report.added, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.kept, 1);
        assert!(report.conflicts.is_empty());
        assert_eq!(
            addresses(&store, "AS13335"),
            vec![
                "1.0.0.0/24",
                "1.1.1.0/24",
                "192.0.2.0/24",
                "198.51.100.0/24"
            ]
        );
        // The other list's entry for the same ASN is not this refresh's
        // business.
        assert_eq!(addresses(&store, "other"), vec!["203.0.113.0/24"]);
        let added = store
            .entries
            .iter()
            .find(|e| e.address == "1.0.0.0/24")
            .unwrap();
        let parsed = FetchTag::parse(&added.comment).unwrap();
        assert_eq!(parsed.asn, 13335);
        assert_eq!(parsed.source, PrefixSource::Ripestat);
        assert_eq!(parsed.fetched_at, "2027-01-02T01:00:00Z");
        assert_eq!(store.replace_calls, 1, "one atomic swap");
    }

    #[test]
    fn conflict_default_skips_and_force_is_explicit() {
        let seed = || MockStore {
            entries: vec![
                rec("*1", "AS13335", "1.1.1.0/24", "manual"),
                rec("*2", "AS13335", "8.8.8.0/24", &tag(15169)),
            ],
            ..Default::default()
        };
        let fetched = [p("1.1.1.0/25"), p("8.8.8.0/25"), p("1.0.0.0/24")];

        let mut store = seed();
        let report = refresh_asn_address_list(
            &mut store,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &fetched,
            ConflictPolicy::SkipConflicting,
        )
        .unwrap();
        assert_eq!(report.added, 1, "only the non-conflicting prefix");
        assert_eq!(report.conflicts.len(), 2);
        assert_eq!(
            addresses(&store, "AS13335"),
            vec!["1.0.0.0/24", "1.1.1.0/24", "8.8.8.0/24"]
        );

        let mut store = seed();
        let report = refresh_asn_address_list(
            &mut store,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &fetched,
            ConflictPolicy::Force,
        )
        .unwrap();
        assert_eq!(report.added, 3);
        assert_eq!(report.conflicts.len(), 2, "force still reports");
        // Forcing adds alongside; it never deletes the existing entry.
        assert_eq!(
            addresses(&store, "AS13335"),
            vec![
                "1.0.0.0/24",
                "1.1.1.0/24",
                "1.1.1.0/25",
                "8.8.8.0/24",
                "8.8.8.0/25"
            ]
        );
    }

    #[test]
    fn failure_midway_or_invalid_input_changes_nothing() {
        let seed = || MockStore {
            entries: vec![
                rec("*1", "AS13335", "203.0.113.0/24", &tag(13335)),
                rec("*2", "AS13335", "192.0.2.0/24", "manual"),
            ],
            ..Default::default()
        };

        // Store swap fails: error surfaces, entries byte-identical.
        let mut store = seed();
        store.fail_replace = true;
        let before = store.entries.clone();
        assert!(
            refresh_asn_address_list(
                &mut store,
                "AS13335",
                13335,
                PrefixSource::Ripestat,
                "2027-01-02T01:00:00Z",
                &[p("1.1.1.0/24")],
                ConflictPolicy::SkipConflicting,
            )
            .is_err()
        );
        assert_eq!(store.entries, before);

        // Every invalid input is rejected before any store write.
        let oversized = vec![p("1.1.1.0/24"); MAX_FETCHED_PREFIXES + 1];
        let cases: Vec<(u32, &str, &str, Vec<Prefix>)> = vec![
            (13335, "AS13335", "2027-01-02T01:00:00Z", Vec::new()),
            (
                13335,
                "AS13335",
                "2027-01-02T01:00:00Z",
                vec![p("0.0.0.0/0")],
            ),
            (13335, "AS13335", "2027-01-02T01:00:00Z", vec![p("::/0")]),
            (
                13335,
                "AS13335",
                "2027-01-02T01:00:00Z",
                vec![p("1.1.1.0/24"), p("2606:4700::/32")],
            ),
            (0, "AS13335", "2027-01-02T01:00:00Z", vec![p("1.1.1.0/24")]),
            (13335, "", "2027-01-02T01:00:00Z", vec![p("1.1.1.0/24")]),
            (
                13335,
                "bad\nlist",
                "2027-01-02T01:00:00Z",
                vec![p("1.1.1.0/24")],
            ),
            (13335, "AS13335", "has space", vec![p("1.1.1.0/24")]),
            (13335, "AS13335", "2027-01-02T01:00:00Z", oversized),
        ];
        for (asn, list, at, fetched) in cases {
            let mut store = seed();
            let before = store.entries.clone();
            assert!(
                refresh_asn_address_list(
                    &mut store,
                    list,
                    asn,
                    PrefixSource::Ripestat,
                    at,
                    &fetched,
                    ConflictPolicy::SkipConflicting,
                )
                .is_err(),
                "asn={asn} list={list:?} at={at:?} fetched={}",
                fetched.len()
            );
            assert_eq!(store.entries, before);
            assert_eq!(store.replace_calls, 0, "no write on invalid input");
        }
    }

    #[test]
    fn remove_only_own_tagged_entries() {
        let mut store = MockStore {
            entries: vec![
                rec("*1", "AS13335", "1.1.1.0/24", &tag(13335)),
                // Owned by tag even though the address was hand-edited
                // into a range afterwards.
                rec("*2", "AS13335", "1.0.0.0-1.0.0.255", &tag(13335)),
                rec("*3", "AS13335", "192.0.2.0/24", "manual"),
                rec("*4", "AS13335", "8.8.8.0/24", &tag(15169)),
                rec("*5", "other", "1.1.1.0/24", &tag(13335)),
            ],
            ..Default::default()
        };
        let report = remove_asn_address_list(&mut store, "AS13335", 13335).unwrap();
        assert_eq!(report.removed, 2);
        assert_eq!(
            addresses(&store, "AS13335"),
            vec!["192.0.2.0/24", "8.8.8.0/24"]
        );
        assert_eq!(addresses(&store, "other"), vec!["1.1.1.0/24"]);

        // Second remove owns nothing: no store write.
        let calls = store.replace_calls;
        let report = remove_asn_address_list(&mut store, "AS13335", 13335).unwrap();
        assert_eq!(report.removed, 0);
        assert_eq!(store.replace_calls, calls);
        assert!(remove_asn_address_list(&mut store, "AS13335", 0).is_err());
    }

    #[test]
    fn duplicates_bare_ip_disabled_and_opaque_entries() {
        let mut disabled = rec("*3", "AS13335", "1.0.0.0/24", &tag(13335));
        disabled.disabled = true;
        let mut store = MockStore {
            entries: vec![
                rec("*1", "AS13335", "1.1.1.0/24", &tag(13335)),
                rec("*2", "AS13335", "1.1.1.0/24", &tag(13335)),
                disabled,
                // Bare manual IP counts as a /32 for conflicts.
                rec("*4", "AS13335", "9.9.9.9", "manual host"),
                // Opaque range: preserved, not conflict-checked.
                rec("*5", "AS13335", "10.0.0.0-10.0.0.255", "manual range"),
            ],
            ..Default::default()
        };
        let report = refresh_asn_address_list(
            &mut store,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &[p("1.1.1.0/24"), p("1.0.0.0/24"), p("9.9.9.0/24")],
            ConflictPolicy::SkipConflicting,
        )
        .unwrap();
        assert_eq!(report.added, 0, "9.9.9.0/24 conflicts with bare IP");
        assert_eq!(report.removed, 1, "duplicate owned copy dropped");
        assert_eq!(report.kept, 2);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.opaque_kept, 1);
        let kept_disabled = store
            .entries
            .iter()
            .find(|e| e.address == "1.0.0.0/24")
            .unwrap();
        assert!(kept_disabled.disabled, "disabled flag preserved");
        assert_eq!(
            addresses(&store, "AS13335"),
            vec!["1.0.0.0/24", "1.1.1.0/24", "10.0.0.0-10.0.0.255", "9.9.9.9"]
        );
    }

    #[test]
    fn refresh_and_remove_through_real_backend() {
        // The blanket AddressListStore impl over SystemBackend: the
        // same code path a CLI/scheduler stage will call.
        let mut backend = openros_sys::MockBackend::new();
        backend
            .add_address_list("AS13335".into(), "192.0.2.0/24".into(), "manual".into())
            .unwrap();
        let report = refresh_asn_address_list(
            &mut backend,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &[p("1.1.1.0/24"), p("1.0.0.0/24")],
            ConflictPolicy::SkipConflicting,
        )
        .unwrap();
        assert_eq!(report.added, 2);
        let entries = backend.list_address_lists();
        assert_eq!(entries.len(), 3);
        assert!(
            entries
                .iter()
                .filter(|e| e.comment.starts_with("asn-fetch AS13335 ripestat "))
                .count()
                == 2
        );
        assert!(entries.iter().all(|e| !e.id.is_empty()));

        let report = remove_asn_address_list(&mut backend, "AS13335", 13335).unwrap();
        assert_eq!(report.removed, 2);
        let entries = backend.list_address_lists();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].comment, "manual");
    }

    #[test]
    fn no_change_refresh_skips_store_write() {
        let mut store = MockStore {
            entries: vec![rec("*1", "AS13335", "1.1.1.0/24", &tag(13335))],
            ..Default::default()
        };
        let report = refresh_asn_address_list(
            &mut store,
            "AS13335",
            13335,
            PrefixSource::Ripestat,
            "2027-01-02T01:00:00Z",
            &[p("1.1.1.0/24")],
            ConflictPolicy::SkipConflicting,
        )
        .unwrap();
        assert_eq!(report.added, 0);
        assert_eq!(report.removed, 0);
        assert_eq!(report.kept, 1);
        assert_eq!(store.replace_calls, 0);
    }
}
