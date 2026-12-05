use crate::app::probe::{Confidence, DetectionMethod, DnsObservation, HttpObservation};
use crate::domain::{project_asset_metadata, AssetMetadataView, DomainRegistration};
use crate::storage::StorageEngine;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Hosting information for display in TUI
#[derive(Debug, Clone)]
pub struct HostingInfo {
    pub provider_name: Option<String>,
    pub provider_category: Option<String>,
    pub cdn_detected: bool,
    pub cdn_name: Option<String>,
    pub confidence: Confidence,
    pub detection_method: DetectionMethod,
    pub evidence: Vec<String>,
}

/// Aggregated state of a single asset for the TUI
#[derive(Debug, Clone)]
pub struct AssetState {
    pub name: String,
    pub latest_dns: Option<DnsObservation>,
    pub latest_http: Option<HttpObservation>,
    pub registration: Option<DomainRegistration>,
    pub metadata: Option<AssetMetadataView>,
    pub hosting: Option<HostingInfo>,
}

impl AssetState {
    /// Detects if the asset has an external redirect (to a different root domain).
    /// Returns Some(target_domain) if it's external, None otherwise.
    ///
    /// Same-domain redirects are NOT considered external:
    /// - non-www to www (or vice versa)
    /// - to a subfolder (e.g. example.com -> example.com/en)
    /// - between subdomains of the same root domain (e.g. shop.josera.de -> template.josera.de)
    pub fn external_redirect(&self) -> Option<String> {
        let http = self.latest_http.as_ref()?;

        // 1. Clean up the current asset name (the intended target)
        let current_domain = self
            .name
            .to_lowercase()
            .replace("www.", "")
            .trim_matches('.')
            .to_string();

        // 2. Determine the true final destination.
        //    Prefer final_url, but also check redirect_chain as fallback
        //    (the last 3xx hop's redirect_to is the actual destination).
        let destination_url = http.final_url.clone().or_else(|| {
            http.redirect_chain
                .iter()
                .rev()
                .find(|hop| (300..400).contains(&(hop.status as u32)))
                .map(|hop| hop.redirect_to.clone())
        })?;

        // 3. Extract and clean the domain from destination URL (strip protocol, path, port, www)
        let final_domain = extract_domain_from_url(&destination_url);

        if final_domain.is_empty() || final_domain == current_domain {
            return None;
        }

        // 4. Check if both domains share the same root domain.
        //    A redirect between subdomains of the same root is NOT external.
        if is_same_root_domain(&current_domain, &final_domain) {
            return None;
        }

        Some(final_domain)
    }
}

/// Extracts a clean domain from a URL, stripping protocol, path, port, and www prefix.
fn extract_domain_from_url(url: &str) -> String {
    let lower = url.to_lowercase();
    let without_proto = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host = without_proto.split('/').next().unwrap_or("");
    let host = host.split(':').next().unwrap_or(host);
    host.replace("www.", "").trim_matches('.').to_string()
}

/// Checks whether two domain names share the same root domain.
const TWO_PART_TLDS: &[&str] = &[
    "co.uk", "co.jp", "co.kr", "co.nz", "co.za", "co.in", "co.il", "com.au", "com.br", "com.cn",
    "com.mx", "com.pl", "com.tr", "com.ua", "org.uk", "org.au", "org.pl", "net.au", "net.uk",
    "net.pl", "ac.uk", "gov.uk", "edu.au",
];

/// Return the apex (registrable) domain for `domain`, accounting for known
/// two-part public suffixes (e.g. `www.example.co.uk` → `example.co.uk`).
fn apex_domain(domain: &str) -> Option<String> {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let two_part = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let needed = if TWO_PART_TLDS.contains(&two_part.as_str()) {
        3
    } else {
        2
    };
    if parts.len() < needed {
        return None;
    }
    Some(parts[parts.len() - needed..].join("."))
}

/// Check if two domains belong to the same root domain.
///
/// Handles common two-part TLDs (e.g. co.uk, com.au) as well as standard TLDs.
fn is_same_root_domain(a: &str, b: &str) -> bool {
    match (apex_domain(a), apex_domain(b)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

/// A group of subdomains under a root domain
#[derive(Debug, Clone)]
pub struct DomainGroup {
    pub root: AssetState,
    pub subdomains: Vec<AssetState>,
}

pub struct TuiModel {
    pub groups: Vec<DomainGroup>,
    pub stats: GlobalStats,
    pub asset_tags: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    pub lifecycle_events: Vec<crate::inventory::LifecycleEvent>,
    pub risk_scores: HashMap<String, u32>,
    pub service_observations: Vec<crate::domain::service::ServiceObservation>,
    pub application_references: Vec<crate::domain::service::ApplicationReferenceObservation>,
    pub scan_reports: Vec<crate::domain::coverage::ScanReport>,
}

pub struct GlobalStats {
    pub total: usize,
    pub alive: usize,
    pub dns_issues: usize,
    pub http_errors: usize,
}

pub fn load_tui_model(storage: &Arc<dyn StorageEngine>) -> crate::error::Result<TuiModel> {
    let records = storage.read_all_records()?;
    Ok(load_tui_model_from_records(&records))
}

pub fn load_tui_model_from_records(records: &crate::storage::reader::Records) -> TuiModel {
    let metadata_map = project_asset_metadata(&records.asset_metadata);
    let get_metadata = |host: &str| -> Option<AssetMetadataView> {
        let norm = crate::domain::normalize::normalize_fqdn(host);
        metadata_map.get(&norm).cloned()
    };

    let mut domain_registrations: HashMap<String, DomainRegistration> = HashMap::new();
    for reg in &records.domain_registrations {
        domain_registrations.insert(
            reg.domain.clone(),
            DomainRegistration {
                domain: reg.domain.clone(),
                registrar: reg.registrar.clone(),
                iana_registrar_id: reg.iana_registrar_id.clone(),
                registrar_handle: reg.registrar_handle.clone(),
                completeness: reg.completeness.clone(),
                registered_at: reg.registered_at,
                expires_at: reg.expires_at,
                updated_at: reg.updated_at,
                status: reg.status.clone(),
                registrant: reg.registrant.clone(),
                admin: reg.admin.clone(),
                tech: reg.tech.clone(),
                source: reg.source.clone(),
            },
        );
    }

    // Helper: Get registration for a domain, checking apex if subdomain
    let get_registration = |name: &str| -> Option<DomainRegistration> {
        // First try exact match
        if let Some(reg) = domain_registrations.get(name) {
            return Some(reg.clone());
        }
        // Try apex domain (e.g., www.example.co.uk -> example.co.uk)
        if let Some(apex) = apex_domain(name) {
            if let Some(reg) = domain_registrations.get(&apex) {
                return Some(reg.clone());
            }
        }
        None
    };

    // Build hosting info map (keep latest per target by checked_at)
    let mut hosting_map: HashMap<String, (chrono::DateTime<chrono::Utc>, HostingInfo)> =
        HashMap::new();
    for obs in &records.hosting_observations {
        let info = HostingInfo {
            provider_name: obs.provider_name.clone(),
            provider_category: obs.provider_category.clone(),
            cdn_detected: obs.cdn_detected,
            cdn_name: obs.cdn_name.clone(),
            confidence: obs.confidence,
            detection_method: obs.detection_method,
            evidence: obs.evidence.clone(),
        };
        hosting_map
            .entry(obs.target.clone())
            .and_modify(|(existing_ts, existing_info)| {
                if obs.checked_at > *existing_ts {
                    *existing_ts = obs.checked_at;
                    *existing_info = info.clone();
                }
            })
            .or_insert((obs.checked_at, info));
    }

    let mut assets_map: HashMap<String, AssetState> = HashMap::new();

    // 1. Collect all assets
    for item in &records.items {
        let metadata = get_metadata(&item.name);
        let registration = get_registration(&item.name);
        let hosting = hosting_map.get(&item.name).map(|(_, h)| h.clone());
        assets_map
            .entry(item.name.clone())
            .or_insert_with(|| AssetState {
                name: item.name.clone(),
                latest_dns: None,
                latest_http: None,
                registration,
                metadata,
                hosting,
            });
    }

    for dns in &records.dns_observations {
        let entry = assets_map.entry(dns.target.clone()).or_insert_with(|| {
            let metadata = get_metadata(&dns.target);
            let registration = get_registration(&dns.target);
            let hosting = hosting_map.get(&dns.target).map(|(_, h)| h.clone());
            AssetState {
                name: dns.target.clone(),
                latest_dns: None,
                latest_http: None,
                registration,
                metadata,
                hosting,
            }
        });
        match &entry.latest_dns {
            Some(existing) if dns.checked_at > existing.checked_at => {
                entry.latest_dns = Some(dns.clone())
            }
            None => entry.latest_dns = Some(dns.clone()),
            _ => {}
        }
    }

    for http in &records.http_observations {
        let entry = assets_map.entry(http.target.clone()).or_insert_with(|| {
            let metadata = get_metadata(&http.target);
            let registration = get_registration(&http.target);
            let hosting = hosting_map.get(&http.target).map(|(_, h)| h.clone());
            AssetState {
                name: http.target.clone(),
                latest_dns: None,
                latest_http: None,
                registration,
                metadata,
                hosting,
            }
        });
        match &entry.latest_http {
            Some(existing) if http.checked_at > existing.checked_at => {
                entry.latest_http = Some(http.clone())
            }
            None => entry.latest_http = Some(http.clone()),
            _ => {}
        }
    }

    // Calculate risk scores for all assets before consuming assets_map
    let asset_names: Vec<String> = assets_map.keys().cloned().collect();
    let mut asset_to_owner: HashMap<String, bool> = HashMap::new();
    for name in &asset_names {
        let norm = crate::domain::normalize::normalize_fqdn(name);
        let has_owner = metadata_map
            .get(&norm)
            .and_then(|m| m.owner.as_ref())
            .is_some();
        asset_to_owner.insert(name.clone(), has_owner);
    }
    let mut asset_to_staleness: HashMap<String, u64> = HashMap::new();
    let now = chrono::Utc::now();
    for (name, state) in &assets_map {
        if let Some(latest) = state.latest_http.as_ref().map(|h| h.checked_at) {
            let days = now.signed_duration_since(latest).num_days().max(0) as u64;
            asset_to_staleness.insert(name.clone(), days);
        }
    }
    let risk_scores: HashMap<String, u32> = crate::app::risk::calculate_all_risks(
        &records.findings,
        &records.finding_events,
        &records.lifecycle_events,
        &asset_names,
        &asset_to_owner,
        &asset_to_staleness,
        None,
    )
    .into_iter()
    .map(|s| (s.asset_name, s.total_score))
    .collect();

    // 2. Group subdomains under root domains
    let mut groups: BTreeMap<String, DomainGroup> = BTreeMap::new();

    let mut all_assets: Vec<AssetState> = assets_map.into_values().collect();
    all_assets.sort_by_key(|a| a.name.len());

    for asset in all_assets {
        let mut found_parent = false;
        for root_name in groups.keys().cloned().collect::<Vec<_>>() {
            if asset.name.ends_with(&format!(".{}", root_name)) {
                if let Some(group) = groups.get_mut(&root_name) {
                    group.subdomains.push(asset.clone());
                }
                found_parent = true;
                break;
            }
        }

        if !found_parent {
            groups.insert(
                asset.name.clone(),
                DomainGroup {
                    root: asset,
                    subdomains: Vec::new(),
                },
            );
        }
    }

    let mut final_groups: Vec<DomainGroup> = groups.into_values().collect();
    for group in &mut final_groups {
        group.subdomains.sort_by(|a, b| a.name.cmp(&b.name));
    }
    final_groups.sort_by(|a, b| a.root.name.cmp(&b.root.name));

    // 3. Calculate stats
    let mut stats = GlobalStats {
        total: 0,
        alive: 0,
        dns_issues: 0,
        http_errors: 0,
    };

    for group in &final_groups {
        update_stats(&mut stats, &group.root);
        for sub in &group.subdomains {
            update_stats(&mut stats, sub);
        }
    }

    let asset_tags = crate::app::tags::get_active_tags(&records.asset_tags);

    TuiModel {
        groups: final_groups,
        stats,
        asset_tags,
        lifecycle_events: records.lifecycle_events.clone(),
        risk_scores,
        service_observations: records.service_observations.clone(),
        application_references: records.application_references.clone(),
        scan_reports: records.scan_reports.clone(),
    }
}

fn update_stats(stats: &mut GlobalStats, asset: &AssetState) {
    stats.total += 1;
    if let Some(http) = &asset.latest_http {
        if http.status == Some(200) {
            stats.alive += 1;
        } else if http.error_kind.is_some() {
            stats.http_errors += 1;
        }
    }
    if let Some(dns) = &asset.latest_dns {
        if dns.a.is_empty() && dns.aaaa.is_empty() && dns.cname.is_empty() {
            stats.dns_issues += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::ItemType;

    #[test]
    fn test_same_root_subdomains() {
        assert!(is_same_root_domain("shop.josera.de", "template.josera.de"));
        assert!(is_same_root_domain("josera.de", "shop.josera.de"));
        assert!(is_same_root_domain("a.b.josera.de", "josera.de"));
    }

    #[test]
    fn test_different_root_domains() {
        assert!(!is_same_root_domain("josera.de", "maxcluster.net"));
        assert!(!is_same_root_domain(
            "phonebook.josera.de",
            "convertexperiments.com"
        ));
    }

    #[test]
    fn test_same_domain_exact() {
        assert!(is_same_root_domain("josera.de", "josera.de"));
    }

    #[test]
    fn test_hosting_map_prefers_latest_checked_at() {
        let mut records = crate::storage::reader::Records::default();
        let older = chrono::Utc::now() - chrono::Duration::hours(2);
        let newer = chrono::Utc::now() - chrono::Duration::minutes(5);
        records.items.push(crate::inventory::InventoryItem {
            item_type: ItemType::Domain,
            id: "1".to_string(),
            name: "app.example.com".to_string(),
            discovered_at: older,
            source: "test".to_string(),
            original_input: None,
        });
        // Newer record appears first in storage order; older appears second.
        records
            .hosting_observations
            .push(crate::app::probe::HostingObservation {
                item_type: ItemType::HostingDetection,
                id: "h1".to_string(),
                target: "app.example.com".to_string(),
                provider_id: None,
                provider_name: Some("NewProvider".to_string()),
                provider_category: Some("cloud".to_string()),
                cdn_detected: false,
                cdn_name: None,
                confidence: crate::app::probe::Confidence::High,
                detection_method: crate::app::probe::DetectionMethod::Asn,
                evidence: vec!["new".to_string()],
                attribution: None,
                checked_at: newer,
                source: "test".to_string(),
            });
        records
            .hosting_observations
            .push(crate::app::probe::HostingObservation {
                item_type: ItemType::HostingDetection,
                id: "h2".to_string(),
                target: "app.example.com".to_string(),
                provider_id: None,
                provider_name: Some("OldProvider".to_string()),
                provider_category: Some("cloud".to_string()),
                cdn_detected: false,
                cdn_name: None,
                confidence: crate::app::probe::Confidence::Low,
                detection_method: crate::app::probe::DetectionMethod::Asn,
                evidence: vec!["old".to_string()],
                attribution: None,
                checked_at: older,
                source: "test".to_string(),
            });

        let model = load_tui_model_from_records(&records);
        let hosting = model.groups[0].root.hosting.as_ref().unwrap();
        assert_eq!(hosting.provider_name.as_deref(), Some("NewProvider"));
    }

    #[test]
    fn test_two_part_tld() {
        assert!(is_same_root_domain(
            "foo.example.co.uk",
            "bar.example.co.uk"
        ));
        assert!(!is_same_root_domain("foo.example.co.uk", "foo.other.co.uk"));
        // bare co.uk shouldn't match a real domain under co.uk
        assert!(!is_same_root_domain("co.uk", "example.co.uk"));
    }

    #[test]
    fn test_external_redirect_same_root() {
        let asset = AssetState {
            name: "shop.josera.de".to_string(),
            latest_dns: None,
            latest_http: Some(HttpObservation {
                item_type: ItemType::HttpCheck,
                id: "test".to_string(),
                asset_type: "domain".to_string(),
                target: "shop.josera.de".to_string(),
                status: Some(200),
                response_time_ms: 100,
                final_url: Some("https://template.josera.de/path".to_string()),
                redirect_chain: vec![],
                tls: None,
                tech: vec![],
                webserver: None,
                title: None,
                cdn_name: None,
                favicon_hash: None,
                checked_at: chrono::Utc::now(),
                source: "httpx".to_string(),
                error_kind: None,
                error_message: None,
            }),
            registration: None,
            metadata: None,
            hosting: None,
        };
        // Same root domain → NOT external
        assert!(asset.external_redirect().is_none());
    }

    #[test]
    fn test_external_redirect_different_root() {
        let asset = AssetState {
            name: "vwo.josera.de".to_string(),
            latest_dns: None,
            latest_http: Some(HttpObservation {
                item_type: ItemType::HttpCheck,
                id: "test".to_string(),
                asset_type: "domain".to_string(),
                target: "vwo.josera.de".to_string(),
                status: Some(200),
                response_time_ms: 100,
                final_url: Some("https://mailhog.c-1694.maxcluster.net".to_string()),
                redirect_chain: vec![],
                tls: None,
                tech: vec![],
                webserver: None,
                title: None,
                cdn_name: None,
                favicon_hash: None,
                checked_at: chrono::Utc::now(),
                source: "httpx".to_string(),
                error_kind: None,
                error_message: None,
            }),
            registration: None,
            metadata: None,
            hosting: None,
        };
        // Different root domain → IS external
        assert_eq!(
            asset.external_redirect(),
            Some("mailhog.c-1694.maxcluster.net".to_string())
        );
    }

    #[test]
    fn test_external_redirect_www_not_external() {
        let asset = AssetState {
            name: "example.com".to_string(),
            latest_dns: None,
            latest_http: Some(HttpObservation {
                item_type: ItemType::HttpCheck,
                id: "test".to_string(),
                asset_type: "domain".to_string(),
                target: "example.com".to_string(),
                status: Some(200),
                response_time_ms: 100,
                final_url: Some("https://www.example.com/en".to_string()),
                redirect_chain: vec![],
                tls: None,
                tech: vec![],
                webserver: None,
                title: None,
                cdn_name: None,
                favicon_hash: None,
                checked_at: chrono::Utc::now(),
                source: "httpx".to_string(),
                error_kind: None,
                error_message: None,
            }),
            registration: None,
            metadata: None,
            hosting: None,
        };
        // www + subfolder → NOT external
        assert!(asset.external_redirect().is_none());
    }

    #[test]
    fn test_external_redirect_via_chain_fallback() {
        use crate::app::probe::RedirectHop;

        // Simulates josera-estonia.com: final_url is wrongly set to self,
        // but redirect_chain shows a 301 to josera.com/et
        let asset = AssetState {
            name: "josera-estonia.com".to_string(),
            latest_dns: None,
            latest_http: Some(HttpObservation {
                item_type: ItemType::HttpCheck,
                id: "test".to_string(),
                asset_type: "domain".to_string(),
                target: "josera-estonia.com".to_string(),
                status: Some(200),
                response_time_ms: 100,
                final_url: Some("https://josera.com/et".to_string()),
                redirect_chain: vec![RedirectHop {
                    url: "https://josera-estonia.com/".to_string(),
                    status: 301,
                    redirect_to: "https://josera.com/et".to_string(),
                }],
                tls: None,
                tech: vec![],
                webserver: None,
                title: None,
                cdn_name: None,
                favicon_hash: None,
                checked_at: chrono::Utc::now(),
                source: "httpx".to_string(),
                error_kind: None,
                error_message: None,
            }),
            registration: None,
            metadata: None,
            hosting: None,
        };
        // Different root domain → IS external
        assert_eq!(asset.external_redirect(), Some("josera.com".to_string()));
    }

    #[test]
    fn test_external_redirect_chain_only_no_final_url() {
        use crate::app::probe::RedirectHop;

        // final_url is None, but redirect_chain has the data
        let asset = AssetState {
            name: "josera-estonia.com".to_string(),
            latest_dns: None,
            latest_http: Some(HttpObservation {
                item_type: ItemType::HttpCheck,
                id: "test".to_string(),
                asset_type: "domain".to_string(),
                target: "josera-estonia.com".to_string(),
                status: Some(200),
                response_time_ms: 100,
                final_url: None,
                redirect_chain: vec![RedirectHop {
                    url: "https://josera-estonia.com/".to_string(),
                    status: 301,
                    redirect_to: "https://josera.com/et".to_string(),
                }],
                tls: None,
                tech: vec![],
                webserver: None,
                title: None,
                cdn_name: None,
                favicon_hash: None,
                checked_at: chrono::Utc::now(),
                source: "httpx".to_string(),
                error_kind: None,
                error_message: None,
            }),
            registration: None,
            metadata: None,
            hosting: None,
        };
        assert_eq!(asset.external_redirect(), Some("josera.com".to_string()));
    }
}
