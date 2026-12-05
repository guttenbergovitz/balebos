//! Versioned machine-readable target export contract (ADR 0010).
//!
//! Emits a stable, self-describing JSONL stream (`schema_version = "1.0"`) so
//! sibling tools (such as NetzZwergenWacht for web quality/reliability auditing
//! or Angry Turnip for software security auditing) and external CI scripts can
//! consume Balebos's discovered targets without coupling to internal storage
//! layouts.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::app::finding::{FindingEventType, FindingSeverity};
use crate::app::snapshot;
use crate::domain::normalize::normalize_fqdn;
use crate::error::Result;
use crate::inventory::ItemType;
use crate::storage::reader::Records;

/// Current schema version for `balebos export targets --format jsonl`.
pub const TARGET_EXPORT_SCHEMA_VERSION: &str = "1.0";

/// Supported output formats for `balebos export targets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetExportFormat {
    Jsonl,
    Urls,
}

impl TargetExportFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "jsonl" | "ndjson" => Some(Self::Jsonl),
            "urls" | "url" | "txt" => Some(Self::Urls),
            _ => None,
        }
    }
}

/// First line of a versioned JSONL export describing provenance and scan coverage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportHeader {
    pub record_kind: String,
    pub schema_version: String,
    pub producer: String,
    pub producer_version: String,
    pub exported_at: DateTime<Utc>,
    pub scan_complete: Option<bool>,
    pub quarantined_records: usize,
    pub target_count: usize,
}

/// One exported target record in the versioned JSONL stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetExportRecord {
    pub record_kind: String,
    pub schema_version: String,
    pub target: String,
    pub kind: String,
    pub live_url: Option<String>,
    pub http_status: Option<u16>,
    pub http_error: Option<String>,
    pub webserver: Option<String>,
    pub tech: Vec<String>,
    pub tls_not_after: Option<DateTime<Utc>>,
    pub dns_a: Vec<String>,
    pub dns_aaaa: Vec<String>,
    pub dns_cname: Vec<String>,
    pub hosting: Option<String>,
    pub owner: Option<String>,
    pub note: Option<String>,
    pub importance: Option<u8>,
    pub tags: Vec<String>,
    pub open_findings_count: usize,
    pub highest_severity: Option<FindingSeverity>,
    pub last_observed_at: Option<DateTime<Utc>>,
}

/// Build deterministic `TargetExportRecord` rows from persisted `Records`.
pub fn build_target_exports(
    records: &Records,
    ignore_patterns: &[String],
    live_only: bool,
) -> (Option<bool>, Vec<TargetExportRecord>) {
    let junk_assets = crate::app::tags::get_junk_assets(&records.asset_tags);
    let is_excluded = |name: &str| {
        crate::ignore::is_ignored(name, ignore_patterns)
            || crate::ignore::is_junk(name, &junk_assets)
    };

    let scan_complete = if records.scan_reports.is_empty() {
        None
    } else {
        Some(snapshot::latest_scan_is_complete(records))
    };

    let mut asset_kinds: BTreeMap<String, &str> = BTreeMap::new();
    for item in &records.items {
        let norm = normalize_fqdn(&item.name);
        if norm.is_empty() || is_excluded(&norm) {
            continue;
        }
        let kind = match item.item_type {
            ItemType::Domain => "domain",
            ItemType::Subdomain => "subdomain",
            _ => continue,
        };
        asset_kinds.entry(norm).or_insert(kind);
    }

    let mut latest_dns = BTreeMap::new();
    for dns in &records.dns_observations {
        let norm = normalize_fqdn(&dns.target);
        if norm.is_empty() {
            continue;
        }
        latest_dns
            .entry(norm)
            .and_modify(|e: &mut &crate::app::probe::DnsObservation| {
                if dns.checked_at > e.checked_at {
                    *e = dns;
                }
            })
            .or_insert(dns);
    }

    let mut latest_http = BTreeMap::new();
    for http in &records.http_observations {
        let norm = normalize_fqdn(&http.target);
        if norm.is_empty() {
            continue;
        }
        latest_http
            .entry(norm)
            .and_modify(|e: &mut &crate::app::probe::HttpObservation| {
                if http.checked_at > e.checked_at {
                    *e = http;
                }
            })
            .or_insert(http);
    }

    let mut latest_hosting = BTreeMap::new();
    for host in &records.hosting_observations {
        let norm = normalize_fqdn(&host.target);
        if norm.is_empty() {
            continue;
        }
        latest_hosting
            .entry(norm)
            .and_modify(|e: &mut &crate::app::probe::HostingObservation| {
                if host.checked_at > e.checked_at {
                    *e = host;
                }
            })
            .or_insert(host);
    }

    let mut tags_by_asset: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for t in &records.asset_tags {
        let norm = normalize_fqdn(&t.asset_name);
        if !norm.is_empty() {
            tags_by_asset.entry(norm).or_default().insert(t.tag.clone());
        }
    }
    let metadata_by_asset = crate::domain::project_asset_metadata(&records.asset_metadata);

    let resolved_ids: HashSet<&String> = records
        .finding_events
        .iter()
        .filter(|e| e.event_type == FindingEventType::Resolved)
        .map(|e| &e.finding_id)
        .collect();
    let mut findings_by_asset: BTreeMap<String, (usize, Option<FindingSeverity>)> = BTreeMap::new();
    for f in &records.findings {
        if resolved_ids.contains(&f.id) {
            continue;
        }
        let norm = normalize_fqdn(&f.target);
        let entry = findings_by_asset.entry(norm).or_insert((0, None));
        entry.0 += 1;
        entry.1 = Some(entry.1.map_or(f.severity, |prev| prev.max(f.severity)));
    }

    let mut targets = Vec::new();
    for (target, kind) in asset_kinds {
        let dns = latest_dns.get(&target).copied();
        let http = latest_http.get(&target).copied();
        let host = latest_hosting.get(&target).copied();

        let http_status = http.and_then(|h| h.status);
        let live_url = http.and_then(|h| {
            if let Some(final_url) = &h.final_url {
                if !final_url.trim().is_empty() {
                    return Some(final_url.clone());
                }
            }
            h.status.map(|_| format!("https://{target}"))
        });

        if live_only && live_url.is_none() {
            continue;
        }

        let last_observed_at = [dns.map(|d| d.checked_at), http.map(|h| h.checked_at)]
            .into_iter()
            .flatten()
            .max();

        let hosting = host.and_then(|h| match (&h.cdn_name, &h.provider_name) {
            (Some(cdn), Some(prov)) if cdn != prov => Some(format!("{cdn} / {prov}")),
            (Some(cdn), _) => Some(cdn.clone()),
            (_, Some(prov)) => Some(prov.clone()),
            _ => None,
        });

        let (open_findings_count, highest_severity) =
            findings_by_asset.get(&target).copied().unwrap_or((0, None));

        targets.push(TargetExportRecord {
            record_kind: "target".to_string(),
            schema_version: TARGET_EXPORT_SCHEMA_VERSION.to_string(),
            target: target.clone(),
            kind: kind.to_string(),
            live_url,
            http_status,
            http_error: http.and_then(|h| h.error_kind.map(|k| format!("{k:?}"))),
            webserver: http.and_then(|h| h.webserver.clone()),
            tech: http.map(|h| h.tech.clone()).unwrap_or_default(),
            tls_not_after: http.and_then(|h| h.tls.as_ref()).map(|t| t.not_after),
            dns_a: dns.map(|d| d.a.clone()).unwrap_or_default(),
            dns_aaaa: dns.map(|d| d.aaaa.clone()).unwrap_or_default(),
            dns_cname: dns.map(|d| d.cname.clone()).unwrap_or_default(),
            hosting,
            owner: metadata_by_asset.get(&target).and_then(|m| m.owner.clone()),
            note: metadata_by_asset.get(&target).and_then(|m| m.note.clone()),
            importance: metadata_by_asset.get(&target).and_then(|m| m.importance),
            tags: tags_by_asset
                .get(&target)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            open_findings_count,
            highest_severity,
            last_observed_at,
        });
    }

    (scan_complete, targets)
}

/// Render targets as a versioned JSONL stream (header line + one JSON object per target).
pub fn render_targets_jsonl(
    records: &Records,
    ignore_patterns: &[String],
    live_only: bool,
    exported_at: DateTime<Utc>,
) -> Result<String> {
    let (scan_complete, targets) = build_target_exports(records, ignore_patterns, live_only);
    let header = ExportHeader {
        record_kind: "header".to_string(),
        schema_version: TARGET_EXPORT_SCHEMA_VERSION.to_string(),
        producer: "balebos".to_string(),
        producer_version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at,
        scan_complete,
        quarantined_records: records.skipped.len(),
        target_count: targets.len(),
    };

    let mut out = String::new();
    let header_line = serde_json::to_string(&header).map_err(crate::error::StorageError::from)?;
    let _ = writeln!(out, "{header_line}");
    for target in &targets {
        let line = serde_json::to_string(target).map_err(crate::error::StorageError::from)?;
        let _ = writeln!(out, "{line}");
    }
    Ok(out)
}

/// Render live target URLs one per line for direct piping into downstream tools
/// (e.g. `nzw check`).
pub fn render_targets_urls(records: &Records, ignore_patterns: &[String]) -> String {
    let (_, targets) = build_target_exports(records, ignore_patterns, true);
    let mut out = String::new();
    for t in targets {
        if let Some(url) = t.live_url {
            let _ = writeln!(out, "{url}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::probe::HttpObservation;
    use crate::domain::Domain;
    use crate::inventory::InventoryItem;

    #[test]
    fn jsonl_export_emits_versioned_header_and_respects_live_only() {
        let mut records = Records::default();
        let d1 = Domain::new("live.example.com");
        let d2 = Domain::new("dead.example.com");
        records
            .items
            .push(InventoryItem::from_domain(&d1, "cli", None));
        records
            .items
            .push(InventoryItem::from_domain(&d2, "cli", None));
        records.http_observations.push(HttpObservation {
            item_type: ItemType::HttpCheck,
            id: "h1".to_string(),
            asset_type: "domain".to_string(),
            target: "live.example.com".to_string(),
            status: Some(200),
            response_time_ms: 42,
            final_url: Some("https://live.example.com/".to_string()),
            redirect_chain: vec![],
            tls: None,
            tech: vec!["nginx".to_string()],
            webserver: Some("nginx".to_string()),
            title: Some("Live".to_string()),
            cdn_name: None,
            favicon_hash: None,
            checked_at: Utc::now(),
            source: "httpx".to_string(),
            error_kind: None,
            error_message: None,
        });

        let jsonl = render_targets_jsonl(&records, &[], true, Utc::now()).unwrap();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 2);

        let header: ExportHeader = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(header.schema_version, TARGET_EXPORT_SCHEMA_VERSION);
        assert_eq!(header.target_count, 1);

        let row: TargetExportRecord = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(row.target, "live.example.com");
        assert_eq!(row.live_url.as_deref(), Some("https://live.example.com/"));
        assert_eq!(row.tech, vec!["nginx"]);

        let urls = render_targets_urls(&records, &[]);
        assert_eq!(urls.trim(), "https://live.example.com/");
    }
}
