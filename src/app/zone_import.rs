//! First-party DNS zone import and declared-vs-observed reconciliation
//! (`balebos import zone --format bind|cloudflare|route53 --input <file>`).
//!
//! Compares authoritative declared DNS records against persisted Balebos
//! observations within the imported zone's apex(es), distinguishing:
//! - Shadow IT: observed in Balebos under the zone apex, absent from the zone.
//! - Value mismatch: declared A/AAAA/CNAME differs from latest observed DNS.
//! - Declared dead: actively observed by Balebos with no A/AAAA or DNS error.
//! - Declared not yet probed: declared in the zone, not yet inspected by Balebos
//!   (never conflated with dead; ADR 0005).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::app::probe::HttpErrorKind;
use crate::domain::normalize::normalize_fqdn;
use crate::error::{BalebosError, Result, StorageError};
use crate::storage::reader::Records;

/// Supported first-party DNS zone export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneFormat {
    Bind,
    Cloudflare,
    Route53,
    Terraform,
}

impl ZoneFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "bind" | "zone" => Some(Self::Bind),
            "cloudflare" | "cf" => Some(Self::Cloudflare),
            "route53" | "r53" | "aws" => Some(Self::Route53),
            "terraform" | "tfstate" | "tf" => Some(Self::Terraform),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::Cloudflare => "cloudflare",
            Self::Route53 => "route53",
            Self::Terraform => "terraform",
        }
    }
}

/// A single normalized DNS record parsed from a first-party zone export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredRecord {
    pub name: String,
    pub record_type: String,
    pub value: String,
}

/// Result of parsing a zone export file.
#[derive(Debug, Clone, Serialize)]
pub struct ParsedZone {
    pub format: ZoneFormat,
    pub records: Vec<DeclaredRecord>,
    pub skipped_lines: usize,
}

/// Discrepancy between declared DNS values and the latest observed DNS records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZoneValueMismatch {
    pub host: String,
    pub declared: Vec<String>,
    pub observed: Vec<String>,
}

/// Reconciliation result comparing a parsed zone against persisted Balebos records.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneReconciliationReport {
    pub format: ZoneFormat,
    pub zone_apexes: Vec<String>,
    pub declared_records_total: usize,
    pub declared_hosts_total: usize,
    pub skipped_lines: usize,
    pub matched_hosts: Vec<String>,
    pub shadow_it_hosts: Vec<String>,
    pub declared_dead_hosts: Vec<String>,
    pub declared_not_yet_probed: Vec<String>,
    pub value_mismatches: Vec<ZoneValueMismatch>,
}

fn parse_err(msg: impl Into<String>) -> BalebosError {
    BalebosError::Storage(StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        msg.into(),
    )))
}

fn is_host_record_type(ty: &str) -> bool {
    matches!(ty, "A" | "AAAA" | "CNAME" | "ALIAS")
}

/// Parse a BIND-format zone file.
pub fn parse_bind_zone(content: &str, default_origin: Option<&str>) -> ParsedZone {
    let mut origin = default_origin.map(normalize_fqdn).unwrap_or_default();
    let mut last_owner = String::new();
    let mut records = Vec::new();
    let mut skipped_lines = 0usize;

    for raw_line in content.lines() {
        // Strip `;` comments outside quotes (simple split suffices for standard zone files).
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("$TTL") || line.starts_with("$INCLUDE") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("$ORIGIN") {
            origin = normalize_fqdn(rest.trim());
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            skipped_lines += 1;
            continue;
        }

        let starts_with_ws = raw_line.starts_with([' ', '\t']);
        let (owner_raw, mut idx) = if starts_with_ws {
            (last_owner.as_str(), 0usize)
        } else {
            (tokens[0], 1usize)
        };

        let owner = resolve_bind_name(owner_raw, &origin);
        if owner.is_empty() {
            skipped_lines += 1;
            continue;
        }
        last_owner = owner.clone();

        // Skip optional TTL (numeric) and class (`IN`, `CH`, `HS`).
        while idx < tokens.len() {
            let tok = tokens[idx];
            if tok.chars().all(|c| c.is_ascii_digit())
                || tok.eq_ignore_ascii_case("IN")
                || tok.eq_ignore_ascii_case("CH")
                || tok.eq_ignore_ascii_case("HS")
            {
                idx += 1;
            } else {
                break;
            }
        }

        if idx + 1 >= tokens.len() {
            skipped_lines += 1;
            continue;
        }

        let record_type = tokens[idx].to_ascii_uppercase();
        if record_type == "SOA" {
            continue;
        }
        let raw_value = tokens[idx + 1..].join(" ");
        let value = if record_type == "CNAME" || record_type == "NS" {
            resolve_bind_name(&raw_value, &origin)
        } else {
            raw_value.trim_matches('"').to_string()
        };

        records.push(DeclaredRecord {
            name: owner,
            record_type,
            value,
        });
    }

    ParsedZone {
        format: ZoneFormat::Bind,
        records,
        skipped_lines,
    }
}

fn resolve_bind_name(raw: &str, origin: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "@" {
        return origin.to_string();
    }
    if let Some(fqdn) = trimmed.strip_suffix('.') {
        return normalize_fqdn(fqdn);
    }
    let norm = normalize_fqdn(trimmed);
    if origin.is_empty() || norm == origin || norm.ends_with(&format!(".{origin}")) {
        norm
    } else if norm.is_empty() {
        origin.to_string()
    } else {
        format!("{norm}.{origin}")
    }
}

#[derive(Deserialize)]
struct CloudflareEnvelope {
    result: Vec<CloudflareRecord>,
}

#[derive(Deserialize)]
struct CloudflareRecord {
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    content: String,
}

/// Parse a Cloudflare DNS API JSON export (either `{ "result": [...] }` or `[...]`).
pub fn parse_cloudflare_json(content: &str) -> Result<ParsedZone> {
    let cf_records: Vec<CloudflareRecord> =
        if let Ok(env) = serde_json::from_str::<CloudflareEnvelope>(content) {
            env.result
        } else {
            serde_json::from_str::<Vec<CloudflareRecord>>(content)
                .map_err(|e| parse_err(format!("invalid Cloudflare DNS JSON: {e}")))?
        };

    let records = cf_records
        .into_iter()
        .filter_map(|r| {
            let name = normalize_fqdn(&r.name);
            if name.is_empty() {
                return None;
            }
            let record_type = r.record_type.to_ascii_uppercase();
            let value = if record_type == "CNAME" {
                normalize_fqdn(&r.content)
            } else {
                r.content.trim().to_string()
            };
            Some(DeclaredRecord {
                name,
                record_type,
                value,
            })
        })
        .collect();

    Ok(ParsedZone {
        format: ZoneFormat::Cloudflare,
        records,
        skipped_lines: 0,
    })
}

#[derive(Deserialize)]
struct Route53Envelope {
    #[serde(rename = "ResourceRecordSets")]
    resource_record_sets: Vec<Route53RecordSet>,
}

#[derive(Deserialize)]
struct Route53RecordSet {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "ResourceRecords", default)]
    resource_records: Vec<Route53Value>,
    #[serde(rename = "AliasTarget", default)]
    alias_target: Option<Route53AliasTarget>,
}

#[derive(Deserialize)]
struct Route53Value {
    #[serde(rename = "Value")]
    value: String,
}

#[derive(Deserialize)]
struct Route53AliasTarget {
    #[serde(rename = "DNSName")]
    dns_name: String,
}

/// Parse an AWS Route 53 `list-resource-record-sets` JSON export.
pub fn parse_route53_json(content: &str) -> Result<ParsedZone> {
    let env: Route53Envelope = serde_json::from_str(content)
        .map_err(|e| parse_err(format!("invalid Route 53 JSON: {e}")))?;

    let mut records = Vec::new();
    for rrset in env.resource_record_sets {
        let name = normalize_fqdn(&rrset.name);
        if name.is_empty() {
            continue;
        }
        let record_type = rrset.record_type.to_ascii_uppercase();
        if record_type == "SOA" {
            continue;
        }
        if let Some(alias) = rrset.alias_target {
            records.push(DeclaredRecord {
                name,
                record_type: "ALIAS".to_string(),
                value: normalize_fqdn(&alias.dns_name),
            });
            continue;
        }
        for val in rrset.resource_records {
            let value = if record_type == "CNAME" || record_type == "NS" {
                normalize_fqdn(&val.value)
            } else {
                val.value.trim().trim_matches('"').to_string()
            };
            records.push(DeclaredRecord {
                name: name.clone(),
                record_type: record_type.clone(),
                value,
            });
        }
    }

    Ok(ParsedZone {
        format: ZoneFormat::Route53,
        records,
        skipped_lines: 0,
    })
}

/// Parse a Terraform v4 `terraform.tfstate` JSON file, extracting declared DNS
/// records and CDN aliases from common AWS, Cloudflare, GCP, Azure, DigitalOcean
/// and Hetzner provider resource types.
pub fn parse_terraform_state(content: &str) -> Result<ParsedZone> {
    let root: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| parse_err(format!("invalid Terraform state JSON: {e}")))?;

    let resources = root
        .get("resources")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| parse_err("Terraform state JSON missing top-level 'resources' array"))?;

    let mut records = Vec::new();
    for res in resources {
        let Some(res_type) = res.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(instances) = res.get("instances").and_then(serde_json::Value::as_array) else {
            continue;
        };

        for inst in instances {
            let Some(attrs) = inst
                .get("attributes")
                .and_then(serde_json::Value::as_object)
            else {
                continue;
            };
            extract_terraform_resource(res_type, attrs, &mut records);
        }
    }

    Ok(ParsedZone {
        format: ZoneFormat::Terraform,
        records,
        skipped_lines: 0,
    })
}

fn attr_str<'a>(
    attrs: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    attrs
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn attr_str_vec(attrs: &serde_json::Map<String, serde_json::Value>, key: &str) -> Vec<String> {
    attrs
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(|s| s.trim().trim_matches('"').to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn extract_terraform_resource(
    res_type: &str,
    attrs: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<DeclaredRecord>,
) {
    match res_type {
        "aws_route53_record" => {
            let Some(raw_name) = attr_str(attrs, "fqdn").or_else(|| attr_str(attrs, "name")) else {
                return;
            };
            let name = normalize_fqdn(raw_name);
            if name.is_empty() {
                return;
            }
            if let Some(aliases) = attrs.get("alias").and_then(serde_json::Value::as_array) {
                if !aliases.is_empty() {
                    for alias in aliases {
                        if let Some(target) = alias.get("name").and_then(serde_json::Value::as_str)
                        {
                            out.push(DeclaredRecord {
                                name: name.clone(),
                                record_type: "ALIAS".to_string(),
                                value: normalize_fqdn(target),
                            });
                        }
                    }
                    return;
                }
            }
            let rtype = attr_str(attrs, "type").unwrap_or("A").to_ascii_uppercase();
            for val in attr_str_vec(attrs, "records") {
                let value = if rtype == "CNAME" || rtype == "NS" {
                    normalize_fqdn(&val)
                } else {
                    val
                };
                out.push(DeclaredRecord {
                    name: name.clone(),
                    record_type: rtype.clone(),
                    value,
                });
            }
        }
        "cloudflare_record"
        | "cloudflare_dns_record"
        | "digitalocean_record"
        | "hetznerdns_record" => {
            let Some(raw_name) = attr_str(attrs, "hostname")
                .or_else(|| attr_str(attrs, "fqdn"))
                .or_else(|| attr_str(attrs, "name"))
            else {
                return;
            };
            let name = normalize_fqdn(raw_name);
            let rtype = attr_str(attrs, "type").unwrap_or("A").to_ascii_uppercase();
            let Some(raw_val) = attr_str(attrs, "content").or_else(|| attr_str(attrs, "value"))
            else {
                return;
            };
            let value = if rtype == "CNAME" {
                normalize_fqdn(raw_val)
            } else {
                raw_val.trim().to_string()
            };
            if !name.is_empty() {
                out.push(DeclaredRecord {
                    name,
                    record_type: rtype,
                    value,
                });
            }
        }
        "google_dns_record_set" => {
            let Some(raw_name) = attr_str(attrs, "name") else {
                return;
            };
            let name = normalize_fqdn(raw_name);
            let rtype = attr_str(attrs, "type").unwrap_or("A").to_ascii_uppercase();
            for val in attr_str_vec(attrs, "rrdatas") {
                let value = if rtype == "CNAME" || rtype == "NS" {
                    normalize_fqdn(&val)
                } else {
                    val
                };
                out.push(DeclaredRecord {
                    name: name.clone(),
                    record_type: rtype.clone(),
                    value,
                });
            }
        }
        "azurerm_dns_a_record" | "azurerm_dns_aaaa_record" => {
            let Some(raw_name) = attr_str(attrs, "fqdn").or_else(|| attr_str(attrs, "name")) else {
                return;
            };
            let name = normalize_fqdn(raw_name);
            let rtype = if res_type == "azurerm_dns_aaaa_record" {
                "AAAA"
            } else {
                "A"
            };
            for val in attr_str_vec(attrs, "records") {
                out.push(DeclaredRecord {
                    name: name.clone(),
                    record_type: rtype.to_string(),
                    value: val,
                });
            }
        }
        "azurerm_dns_cname_record" | "dns_cname_record" => {
            let Some(raw_name) = attr_str(attrs, "fqdn").or_else(|| attr_str(attrs, "name")) else {
                return;
            };
            let Some(raw_target) = attr_str(attrs, "record").or_else(|| attr_str(attrs, "cname"))
            else {
                return;
            };
            out.push(DeclaredRecord {
                name: normalize_fqdn(raw_name),
                record_type: "CNAME".to_string(),
                value: normalize_fqdn(raw_target),
            });
        }
        "aws_cloudfront_distribution" => {
            let target = attr_str(attrs, "domain_name")
                .map(normalize_fqdn)
                .unwrap_or_default();
            for alias in attr_str_vec(attrs, "aliases") {
                let name = normalize_fqdn(&alias);
                if !name.is_empty() {
                    out.push(DeclaredRecord {
                        name,
                        record_type: "ALIAS".to_string(),
                        value: target.clone(),
                    });
                }
            }
        }
        _ => {}
    }
}

/// Parse a zone file in the requested format.
pub fn parse_zone(
    format: ZoneFormat,
    content: &str,
    default_origin: Option<&str>,
) -> Result<ParsedZone> {
    match format {
        ZoneFormat::Bind => Ok(parse_bind_zone(content, default_origin)),
        ZoneFormat::Cloudflare => parse_cloudflare_json(content),
        ZoneFormat::Route53 => parse_route53_json(content),
        ZoneFormat::Terraform => parse_terraform_state(content),
    }
}

fn infer_apexes(declared: &[DeclaredRecord], explicit_origin: Option<&str>) -> Vec<String> {
    if let Some(origin) = explicit_origin {
        let norm = normalize_fqdn(origin);
        if !norm.is_empty() {
            return vec![norm];
        }
    }
    let mut apexes = BTreeSet::new();
    for rec in declared {
        let apex = crate::domain::normalize::registrable_domain(&rec.name);
        if !apex.is_empty() {
            apexes.insert(apex);
        }
    }
    apexes.into_iter().collect()
}

fn belongs_to_apexes(host: &str, apexes: &[String]) -> bool {
    apexes
        .iter()
        .any(|apex| host == apex || host.ends_with(&format!(".{apex}")))
}

/// Reconcile declared zone records against persisted Balebos observations.
pub fn reconcile_zone(
    parsed: &ParsedZone,
    records: &Records,
    explicit_origin: Option<&str>,
) -> ZoneReconciliationReport {
    let apexes = infer_apexes(&parsed.records, explicit_origin);

    // Group declared host-bearing records (A, AAAA, CNAME, ALIAS) by FQDN.
    let mut declared_by_host: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rec in &parsed.records {
        if is_host_record_type(&rec.record_type) && !rec.name.starts_with('*') {
            declared_by_host
                .entry(rec.name.clone())
                .or_default()
                .insert(format!("{}:{}", rec.record_type, rec.value));
        }
    }

    // Latest DNS and HTTP observations per host.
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

    // Collect all observed hosts in Balebos under the zone's apex(es).
    let mut observed_in_zone = BTreeSet::new();
    for item in &records.items {
        let norm = normalize_fqdn(&item.name);
        if belongs_to_apexes(&norm, &apexes) {
            observed_in_zone.insert(norm);
        }
    }
    for host in latest_dns.keys() {
        if belongs_to_apexes(host, &apexes) {
            observed_in_zone.insert(host.clone());
        }
    }
    for host in latest_http.keys() {
        if belongs_to_apexes(host, &apexes) {
            observed_in_zone.insert(host.clone());
        }
    }

    let shadow_it_hosts: Vec<String> = observed_in_zone
        .iter()
        .filter(|h| !declared_by_host.contains_key(*h))
        .cloned()
        .collect();

    let mut matched_hosts = Vec::new();
    let mut declared_dead_hosts = Vec::new();
    let mut declared_not_yet_probed = Vec::new();
    let mut value_mismatches = Vec::new();

    for (host, declared_vals) in &declared_by_host {
        let dns_opt = latest_dns.get(host).copied();
        let http_opt = latest_http.get(host).copied();

        match (dns_opt, http_opt) {
            (None, None) => {
                declared_not_yet_probed.push(host.clone());
            }
            (Some(dns), _) => {
                let mut obs_vals = BTreeSet::new();
                for a in &dns.a {
                    obs_vals.insert(format!("A:{a}"));
                }
                for aaaa in &dns.aaaa {
                    obs_vals.insert(format!("AAAA:{aaaa}"));
                }
                for c in &dns.cname {
                    obs_vals.insert(format!("CNAME:{}", normalize_fqdn(c)));
                }

                if obs_vals.is_empty() {
                    declared_dead_hosts.push(host.clone());
                } else {
                    // Compare non-ALIAS declared records against observed DNS.
                    let comparable_declared: BTreeSet<String> = declared_vals
                        .iter()
                        .filter(|v| !v.starts_with("ALIAS:"))
                        .cloned()
                        .collect();
                    if comparable_declared.is_empty()
                        || comparable_declared.iter().any(|d| obs_vals.contains(d))
                    {
                        matched_hosts.push(host.clone());
                    } else {
                        value_mismatches.push(ZoneValueMismatch {
                            host: host.clone(),
                            declared: comparable_declared.into_iter().collect(),
                            observed: obs_vals.into_iter().collect(),
                        });
                    }
                }
            }
            (None, Some(http)) => {
                if http.error_kind == Some(HttpErrorKind::DnsNotFound) {
                    declared_dead_hosts.push(host.clone());
                } else if http.status.is_some() {
                    matched_hosts.push(host.clone());
                } else {
                    declared_not_yet_probed.push(host.clone());
                }
            }
        }
    }

    ZoneReconciliationReport {
        format: parsed.format,
        zone_apexes: apexes,
        declared_records_total: parsed.records.len(),
        declared_hosts_total: declared_by_host.len(),
        skipped_lines: parsed.skipped_lines,
        matched_hosts,
        shadow_it_hosts,
        declared_dead_hosts,
        declared_not_yet_probed,
        value_mismatches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::probe::DnsObservation;
    use crate::domain::Domain;
    use crate::inventory::{InventoryItem, ItemType};
    use chrono::Utc;

    fn make_dns(target: &str, a: Vec<&str>, cname: Vec<&str>) -> DnsObservation {
        DnsObservation {
            item_type: ItemType::DnsRecord,
            id: "dns-1".to_string(),
            asset_type: "domain".to_string(),
            target: target.to_string(),
            a: a.into_iter().map(String::from).collect(),
            aaaa: vec![],
            cname: cname.into_iter().map(String::from).collect(),
            mx: vec![],
            ns: vec![],
            txt: vec![],
            soa: vec![],
            srv: vec![],
            checked_at: Utc::now(),
            source: "dnsx".to_string(),
        }
    }

    #[test]
    fn bind_zone_parser_resolves_origin_and_relative_names() {
        let bind = r#"
$ORIGIN example.com.
$TTL 3600
@     IN A     203.0.113.10
api   300 IN A 203.0.113.20
docs  IN CNAME old.github.io.
"#;
        let parsed = parse_bind_zone(bind, None);
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].name, "example.com");
        assert_eq!(parsed.records[1].name, "api.example.com");
        assert_eq!(parsed.records[2].name, "docs.example.com");
        assert_eq!(parsed.records[2].value, "old.github.io");
    }

    #[test]
    fn cloudflare_and_route53_parsers_extract_records() {
        let cf = r#"{"result":[{"name":"app.example.com","type":"A","content":"203.0.113.5"}]}"#;
        let cf_parsed = parse_cloudflare_json(cf).unwrap();
        assert_eq!(cf_parsed.records.len(), 1);
        assert_eq!(cf_parsed.records[0].name, "app.example.com");

        let r53 = r#"{
            "ResourceRecordSets": [
                {"Name": "www.example.com.", "Type": "A", "AliasTarget": {"DNSName": "d123.cloudfront.net."}},
                {"Name": "api.example.com.", "Type": "A", "ResourceRecords": [{"Value": "203.0.113.9"}]}
            ]
        }"#;
        let r53_parsed = parse_route53_json(r53).unwrap();
        assert_eq!(r53_parsed.records.len(), 2);
        assert_eq!(r53_parsed.records[0].record_type, "ALIAS");
        assert_eq!(r53_parsed.records[1].value, "203.0.113.9");
    }

    #[test]
    fn reconcile_distinguishes_shadow_it_dead_unprobed_mismatch_and_matched() {
        let bind = r#"
$ORIGIN example.com.
ok       IN A 203.0.113.1
moved    IN A 203.0.113.2
dead     IN A 203.0.113.3
unprobed IN A 203.0.113.4
"#;
        let parsed = parse_bind_zone(bind, None);

        let mut records = Records::default();
        records
            .dns_observations
            .push(make_dns("ok.example.com", vec!["203.0.113.1"], vec![]));
        records
            .dns_observations
            .push(make_dns("moved.example.com", vec!["203.0.113.99"], vec![]));
        records
            .dns_observations
            .push(make_dns("dead.example.com", vec![], vec![]));
        // Shadow IT under example.com:
        records
            .dns_observations
            .push(make_dns("shadow.example.com", vec!["203.0.113.50"], vec![]));
        // Unrelated domain must NOT appear as shadow IT for example.com:
        let other = Domain::new("other-company.org");
        records
            .items
            .push(InventoryItem::from_domain(&other, "cli", None));

        let report = reconcile_zone(&parsed, &records, None);
        assert_eq!(report.matched_hosts, vec!["ok.example.com"]);
        assert_eq!(report.shadow_it_hosts, vec!["shadow.example.com"]);
        assert_eq!(report.declared_dead_hosts, vec!["dead.example.com"]);
        assert_eq!(report.declared_not_yet_probed, vec!["unprobed.example.com"]);
        assert_eq!(report.value_mismatches.len(), 1);
        assert_eq!(report.value_mismatches[0].host, "moved.example.com");
    }

    #[test]
    fn terraform_state_parser_extracts_multicloud_dns_and_cloudfront_aliases() {
        let tfstate = r#"{
            "version": 4,
            "resources": [
                {
                    "type": "aws_route53_record",
                    "instances": [{
                        "attributes": {
                            "fqdn": "api.example.com",
                            "type": "A",
                            "records": ["203.0.113.10"]
                        }
                    }]
                },
                {
                    "type": "cloudflare_dns_record",
                    "instances": [{
                        "attributes": {
                            "name": "blog.example.com",
                            "type": "CNAME",
                            "content": "blog.pages.dev"
                        }
                    }]
                },
                {
                    "type": "google_dns_record_set",
                    "instances": [{
                        "attributes": {
                            "name": "gcp.example.com.",
                            "type": "A",
                            "rrdatas": ["203.0.113.20"]
                        }
                    }]
                },
                {
                    "type": "aws_cloudfront_distribution",
                    "instances": [{
                        "attributes": {
                            "domain_name": "d999.cloudfront.net",
                            "aliases": ["cdn.example.com"]
                        }
                    }]
                }
            ]
        }"#;

        let parsed = parse_terraform_state(tfstate).unwrap();
        assert_eq!(parsed.format, ZoneFormat::Terraform);
        assert_eq!(parsed.records.len(), 4);
        assert!(parsed.records.iter().any(|r| r.name == "api.example.com"
            && r.record_type == "A"
            && r.value == "203.0.113.10"));
        assert!(parsed.records.iter().any(|r| r.name == "blog.example.com"
            && r.record_type == "CNAME"
            && r.value == "blog.pages.dev"));
        assert!(parsed
            .records
            .iter()
            .any(|r| r.name == "gcp.example.com" && r.value == "203.0.113.20"));
        assert!(parsed.records.iter().any(|r| r.name == "cdn.example.com"
            && r.record_type == "ALIAS"
            && r.value == "d999.cloudfront.net"));
    }
}
