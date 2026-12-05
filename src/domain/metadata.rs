//! Lightweight local asset metadata (ADR 0008).
//!
//! Replaces the retired `Brand → Company → Project → Person` governance
//! hierarchy with flat, optional local metadata per asset: an owner reference
//! (plain string), a short operator note, and an importance level (`1..=5`).
//! Records are append-only; current values are projected by merging updates
//! in timestamp order.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::normalize::normalize_fqdn;
use crate::inventory::ItemType;

/// Append-only metadata update for a single asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetMetadataRecord {
    pub item_type: ItemType,
    pub asset_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importance: Option<u8>,
    pub updated_at: DateTime<Utc>,
}

/// Merged current metadata view for one asset.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetMetadataView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importance: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl AssetMetadataRecord {
    pub fn set_owner(asset_name: &str, owner: &str) -> Self {
        Self {
            item_type: ItemType::AssetMetadata,
            asset_name: normalize_fqdn(asset_name),
            owner: Some(owner.trim().to_string()),
            note: None,
            importance: None,
            updated_at: Utc::now(),
        }
    }

    pub fn set_note(asset_name: &str, note: &str) -> Self {
        Self {
            item_type: ItemType::AssetMetadata,
            asset_name: normalize_fqdn(asset_name),
            owner: None,
            note: Some(note.trim().to_string()),
            importance: None,
            updated_at: Utc::now(),
        }
    }

    pub fn set_importance(asset_name: &str, importance: u8) -> Option<Self> {
        if !(1..=5).contains(&importance) {
            return None;
        }
        Some(Self {
            item_type: ItemType::AssetMetadata,
            asset_name: normalize_fqdn(asset_name),
            owner: None,
            note: None,
            importance: Some(importance),
            updated_at: Utc::now(),
        })
    }
}

/// Project the latest merged metadata per normalized FQDN from append-only
/// `AssetMetadataRecord` entries.
pub fn project_asset_metadata(
    records: &[AssetMetadataRecord],
) -> BTreeMap<String, AssetMetadataView> {
    let mut sorted: Vec<&AssetMetadataRecord> = records.iter().collect();
    sorted.sort_by_key(|r| r.updated_at);

    let mut out: BTreeMap<String, AssetMetadataView> = BTreeMap::new();
    for rec in sorted {
        let key = normalize_fqdn(&rec.asset_name);
        if key.is_empty() {
            continue;
        }
        let view = out.entry(key).or_default();
        if let Some(owner) = &rec.owner {
            view.owner = if owner.is_empty() {
                None
            } else {
                Some(owner.clone())
            };
        }
        if let Some(note) = &rec.note {
            view.note = if note.is_empty() {
                None
            } else {
                Some(note.clone())
            };
        }
        if let Some(imp) = rec.importance {
            view.importance = Some(imp);
        }
        view.updated_at = Some(rec.updated_at);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn metadata_projection_merges_owner_note_and_importance_in_order() {
        let t0 = Utc::now();
        let mut r1 = AssetMetadataRecord::set_owner("API.Example.com.", "team-core");
        r1.updated_at = t0;
        let mut r2 = AssetMetadataRecord::set_note("api.example.com", "Primary checkout API");
        r2.updated_at = t0 + Duration::seconds(1);
        let mut r3 = AssetMetadataRecord::set_importance("api.example.com", 5).unwrap();
        r3.updated_at = t0 + Duration::seconds(2);

        let projected = project_asset_metadata(&[r3, r1, r2]);
        let view = projected.get("api.example.com").unwrap();
        assert_eq!(view.owner.as_deref(), Some("team-core"));
        assert_eq!(view.note.as_deref(), Some("Primary checkout API"));
        assert_eq!(view.importance, Some(5));
    }

    #[test]
    fn importance_outside_range_is_rejected() {
        assert!(AssetMetadataRecord::set_importance("example.com", 0).is_none());
        assert!(AssetMetadataRecord::set_importance("example.com", 6).is_none());
        assert!(AssetMetadataRecord::set_importance("example.com", 3).is_some());
    }
}
