//! RouterOS 7.24.8 schema & refusal loader adapted from PawanOsman/OpenROS (MIT License):
//! `openros_model.json` (519 menus) and `openros_refusals.json` (379 refusal tables).
//! See `LICENSE` and `THIRD_PARTY_NOTICES.md` for full copyright and attribution notices.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Deserialize;

const EMBEDDED_MODEL_JSON: &str = include_str!("data/routeros_7248_model.json");
const EMBEDDED_REFUSALS_JSON: &str = include_str!("data/routeros_7248_refusals.json");

#[derive(Debug, Deserialize)]
struct AboveEntry {
    #[serde(default)]
    menus: Vec<String>,
    #[serde(default)]
    verbs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CompactMenuEntry {
    #[serde(default)]
    verbs: Vec<String>,
    #[serde(default)]
    props: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawModelFile {
    #[serde(default)]
    above: BTreeMap<String, AboveEntry>,
    #[serde(default)]
    exported: Vec<String>,
    #[serde(default)]
    menus: BTreeMap<String, CompactMenuEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RefusalMenuProps {
    List(Vec<String>),
    Map(BTreeMap<String, serde_json::Value>),
}

#[derive(Debug, Deserialize)]
struct RawRefusalsFile {
    #[serde(default)]
    menus: BTreeMap<String, RefusalMenuProps>,
}

/// Loaded RouterOS 7.24.8 menu hierarchy, verbs, properties, and refusal tables.
#[derive(Debug, Clone, Default)]
pub struct RouterOsSchema {
    pub menus: BTreeSet<String>,
    pub export_order: Vec<String>,
    pub menu_verbs: BTreeMap<String, Vec<String>>,
    pub menu_properties: BTreeMap<String, BTreeSet<String>>,
    pub refused_properties: BTreeMap<String, BTreeSet<String>>,
}

impl RouterOsSchema {
    /// Return the embedded 519-menu RouterOS 7.24.8 schema & refusal registry (parsed once).
    pub fn embedded_7248() -> &'static Self {
        static SCHEMA: OnceLock<RouterOsSchema> = OnceLock::new();
        SCHEMA.get_or_init(|| {
            Self::from_json(EMBEDDED_MODEL_JSON, Some(EMBEDDED_REFUSALS_JSON))
                .expect("embedded RouterOS 7.24.8 schema must be valid")
        })
    }

    /// Parse `openros_model.json` (or compact model JSON) and optional `openros_refusals.json`.
    pub fn from_json(model_json: &str, refusals_json: Option<&str>) -> Result<Self, String> {
        let raw: RawModelFile = serde_json::from_str(model_json)
            .map_err(|e| format!("invalid openros_model.json: {e}"))?;

        let mut schema = Self {
            menus: BTreeSet::new(),
            export_order: raw.exported,
            menu_verbs: BTreeMap::new(),
            menu_properties: BTreeMap::new(),
            refused_properties: BTreeMap::new(),
        };

        for m in &schema.export_order {
            schema.menus.insert(m.clone());
        }
        for (parent, entry) in raw.above {
            if !entry.verbs.is_empty() {
                schema.menu_verbs.insert(parent.clone(), entry.verbs);
            }
            for child in entry.menus {
                let full = if parent.is_empty() {
                    child
                } else {
                    format!("{parent}/{child}")
                };
                schema.menus.insert(full);
            }
        }
        for (menu_path, entry) in raw.menus {
            schema.menus.insert(menu_path.clone());
            if !entry.verbs.is_empty() {
                schema.menu_verbs.insert(menu_path.clone(), entry.verbs);
            }
            if !entry.props.is_empty() {
                schema
                    .menu_properties
                    .insert(menu_path, entry.props.into_iter().collect());
            }
        }

        if let Some(ref_json) = refusals_json {
            let raw_ref: RawRefusalsFile = serde_json::from_str(ref_json)
                .map_err(|e| format!("invalid openros_refusals.json: {e}"))?;
            for (menu, props) in raw_ref.menus {
                schema.menus.insert(menu.clone());
                let keys: BTreeSet<String> = match props {
                    RefusalMenuProps::List(v) => v.into_iter().collect(),
                    RefusalMenuProps::Map(m) => m.into_keys().collect(),
                };
                schema
                    .menu_properties
                    .entry(menu.clone())
                    .or_default()
                    .extend(keys.iter().cloned());
                schema.refused_properties.insert(menu, keys);
            }
        }
        Ok(schema)
    }

    /// Child menu segments directly below `path_parts` across all 519 RouterOS 7.24.8 menus.
    pub fn child_segments(&self, path_parts: &[String]) -> Vec<String> {
        let mut out = BTreeSet::new();
        for m in &self.menus {
            let segs: Vec<&str> = m.split('/').collect();
            if segs.len() > path_parts.len()
                && segs[..path_parts.len()]
                    .iter()
                    .zip(path_parts.iter())
                    .all(|(a, b)| *a == b.as_str())
            {
                out.insert(segs[path_parts.len()].to_string());
            }
        }
        out.into_iter().collect()
    }

    /// Verbs known for `menu` in the 7.24.8 schema (defaults to standard CRUD + print/export).
    pub fn verbs_for(&self, menu: &str) -> Vec<&str> {
        if let Some(v) = schema_menu_verbs(menu) {
            return v.to_vec();
        }
        if let Some(v) = self.menu_verbs.get(menu)
            && !v.is_empty()
        {
            return v.iter().map(String::as_str).collect();
        }
        vec![
            "print", "add", "set", "remove", "enable", "disable", "comment", "find", "export",
        ]
    }

    /// Return `true` if `menu` exists in the embedded RouterOS 7.24.8 schema.
    pub fn has_menu(&self, menu: &str) -> bool {
        self.menus.contains(menu)
    }

    /// Supported property names for `menu` in the 7.24.8 schema (excluding refused properties).
    pub fn properties_for(&self, menu: &str) -> Vec<&str> {
        let Some(props) = self.menu_properties.get(menu) else {
            return Vec::new();
        };
        props
            .iter()
            .map(String::as_str)
            .filter(|p| !self.is_refused(menu, p))
            .collect()
    }

    /// Check if `property` on `menu` is explicitly refused in RouterOS 7.24.8 (`openros_refusals.json`).
    pub fn is_refused(&self, menu: &str, property: &str) -> bool {
        self.refused_properties
            .get(menu)
            .is_some_and(|props| props.contains(property))
    }

    /// Validate a property on `menu` against `supported_props` without silent ignore:
    /// - Returns `Ok(())` if supported.
    /// - Returns an explicit refusal if the property exists in RouterOS 7.24.8 but is not yet implemented.
    /// - Returns an unknown-property error otherwise.
    pub fn validate_property(
        &self,
        menu: &str,
        property: &str,
        supported_props: &[&str],
    ) -> Result<(), String> {
        if supported_props.contains(&property) {
            return Ok(());
        }
        if self.is_refused(menu, property)
            || self
                .menu_properties
                .get(menu)
                .is_some_and(|props| props.contains(property))
        {
            return Err(format!(
                "refused: property '{property}' on '/{menu}' is recognized in RouterOS 7.24.8 but not supported by this backend"
            ));
        }
        Err(format!("unknown property '{property}' on '/{menu}'"))
    }
}

/// Verbs OpenROS implements on a schema-only menu, when that is fewer than RouterOS lists.
///
/// Completion, `?` help and command resolution all read this, so a verb is offered exactly when
/// it works. `/routing/bgp/session` lists `dump-saved-advertisements`, `get`, `stop` and
/// `unset` in RouterOS; BIRD 3 has no equivalent for those.
pub fn schema_menu_verbs(path: &str) -> Option<&'static [&'static str]> {
    match path {
        "routing/bgp/session" => Some(&["print", "find", "clear", "refresh", "resend"]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgp_session_offers_only_the_verbs_that_work() {
        let schema = RouterOsSchema::embedded_7248();
        assert_eq!(
            schema.verbs_for("routing/bgp/session"),
            ["print", "find", "clear", "refresh", "resend"]
        );
        assert_eq!(
            schema_menu_verbs("routing/bgp/session"),
            Some(&["print", "find", "clear", "refresh", "resend"][..])
        );
        // Other menus keep what the schema says.
        assert_eq!(schema_menu_verbs("ip/address"), None);
    }

    #[test]
    fn embedded_routeros_7248_schema_has_all_519_menus_and_refusals() {
        let schema = RouterOsSchema::embedded_7248();
        assert!(schema.menus.len() >= 519, "menus={}", schema.menus.len());
        assert_eq!(schema.export_order.len(), 519);
        assert!(schema.menus.contains("routing/bgp/connection"));
        assert!(schema.menus.contains("ip/ipsec/peer"));
        assert!(schema.menus.contains("interface/pppoe-client"));
        assert!(schema.is_refused("caps-man/aaa", "mac-caching"));

        let err = schema
            .validate_property("interface/eoip", "clamp-tcp-mss", &["name", "tunnel-id"])
            .unwrap_err();
        assert!(err.contains("refused"), "got: {err}");
    }

    #[test]
    fn loads_model_and_refuses_unsupported_7248_properties_explicitly() {
        let model = r#"{
            "above": {
                "": {"menus": ["ip", "interface"], "verbs": ["export"]},
                "ip": {"menus": ["address", "route"], "verbs": ["export"]}
            },
            "exported": ["interface/eoip", "ip/address"]
        }"#;
        let refusals = r#"{
            "menus": {
                "interface/eoip": {
                    "loop-protect": [0, 1],
                    "tunnel-id": [6, 7]
                }
            }
        }"#;

        let schema = RouterOsSchema::from_json(model, Some(refusals)).unwrap();
        assert!(schema.menus.contains("ip/address"));
        assert!(schema.menus.contains("interface/eoip"));

        // Supported property passes
        assert!(
            schema
                .validate_property("interface/eoip", "tunnel-id", &["name", "tunnel-id"])
                .is_ok()
        );
        // Known 7.24.8 property not supported -> explicit refusal (no silent ignore)
        let err = schema
            .validate_property("interface/eoip", "loop-protect", &["name", "tunnel-id"])
            .unwrap_err();
        assert!(err.contains("refused"));
        // Completely bogus property -> unknown error
        let err2 = schema
            .validate_property("interface/eoip", "bogus-prop", &["name", "tunnel-id"])
            .unwrap_err();
        assert!(err2.contains("unknown property"));
    }
}
