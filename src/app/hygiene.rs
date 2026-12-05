//! High-value DNS, TLS and domain registration hygiene checks.
//!
//! All checks in this module are pure, deterministic functions over persisted
//! observations and an explicit `now` timestamp (ADR 0004/0005).
//!
//! Epistemic invariants:
//! - Absence of an observation is never treated as a hygiene failure.
//! - Dangling CNAME detections are always reported as *candidates* requiring
//!   active verification, never as confirmed takeovers.
//! - DMARC is only flagged as missing when `_dmarc.<domain>` was actually
//!   observed without a `v=DMARC1` record.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};

use crate::app::finding::{Finding, FindingCategory, FindingSeverity};
use crate::app::probe::{DnsObservation, HttpErrorKind, HttpObservation};
use crate::domain::normalize::normalize_fqdn;
use crate::domain::DomainRegistrationRecord;

/// Cloud and SaaS CNAME suffixes commonly susceptible to dangling-DNS
/// subdomain takeover when unclaimed.
const TAKEOVER_PRONE_CNAME_SUFFIXES: &[&str] = &[
    ".s3.amazonaws.com",
    ".s3-website",
    ".cloudfront.net",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".cloudapp.azure.com",
    ".trafficmanager.net",
    ".github.io",
    ".netlify.app",
    ".vercel-dns.com",
    ".pages.dev",
    ".fastly.net",
    ".ghost.io",
    ".myshopify.com",
    ".zendesk.com",
    ".pantheonsite.io",
    ".surge.sh",
    ".bitbucket.io",
    ".readthedocs.io",
];

/// HTTP title markers indicative of an unclaimed cloud/SaaS endpoint.
const UNCLAIMED_TITLE_MARKERS: &[&str] = &[
    "nosuchbucket",
    "there isn't a github pages site here",
    "no such app",
    "deployment not found",
    "project not found",
    "this shop is currently unavailable",
    "help center closed",
    "404 site not found",
];

const TLS_HIGH_DAYS: i64 = 14;
const TLS_MEDIUM_DAYS: i64 = 30;
const DOMAIN_HIGH_DAYS: i64 = 30;
const DOMAIN_MEDIUM_DAYS: i64 = 60;

/// Run all deterministic DNS, TLS and domain registration hygiene checks.
pub fn run_hygiene_checks(
    dns_observations: &[DnsObservation],
    http_observations: &[HttpObservation],
    domain_registrations: &[DomainRegistrationRecord],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(check_dangling_cname_findings(
        dns_observations,
        http_observations,
    ));
    findings.extend(check_dns_email_hygiene_findings(dns_observations));
    findings.extend(check_tls_expiry_findings(http_observations, now));
    findings.extend(check_domain_expiry_findings(domain_registrations, now));
    findings
}

fn latest_dns_by_target(dns_observations: &[DnsObservation]) -> HashMap<String, &DnsObservation> {
    let mut map: HashMap<String, &DnsObservation> = HashMap::new();
    for obs in dns_observations {
        let key = normalize_fqdn(&obs.target);
        if key.is_empty() {
            continue;
        }
        map.entry(key)
            .and_modify(|existing| {
                if obs.checked_at > existing.checked_at {
                    *existing = obs;
                }
            })
            .or_insert(obs);
    }
    map
}

fn latest_http_by_target(
    http_observations: &[HttpObservation],
) -> HashMap<String, &HttpObservation> {
    let mut map: HashMap<String, &HttpObservation> = HashMap::new();
    for obs in http_observations {
        let key = normalize_fqdn(&obs.target);
        if key.is_empty() {
            continue;
        }
        map.entry(key)
            .and_modify(|existing| {
                if obs.checked_at > existing.checked_at {
                    *existing = obs;
                }
            })
            .or_insert(obs);
    }
    map
}

fn is_takeover_prone_cname(cname: &str) -> bool {
    let norm = normalize_fqdn(cname);
    TAKEOVER_PRONE_CNAME_SUFFIXES
        .iter()
        .any(|suffix| norm.ends_with(suffix) || norm.contains(".s3-website"))
}

fn has_unclaimed_http_signal(http: &HttpObservation) -> Option<&'static str> {
    if http.error_kind == Some(HttpErrorKind::DnsNotFound) {
        return Some("HTTP probe reported DNS not found");
    }
    if matches!(http.status, Some(404 | 410)) {
        if let Some(title) = &http.title {
            let lower = title.to_ascii_lowercase();
            if UNCLAIMED_TITLE_MARKERS.iter().any(|m| lower.contains(m)) {
                return Some("HTTP 404/410 with unclaimed-service title marker");
            }
        }
    }
    None
}

/// Flag CNAME records pointing to takeover-prone cloud/SaaS suffixes when
/// DNS returns no A/AAAA addresses or HTTP shows an unclaimed-service signal.
pub fn check_dangling_cname_findings(
    dns_observations: &[DnsObservation],
    http_observations: &[HttpObservation],
) -> Vec<Finding> {
    let latest_dns = latest_dns_by_target(dns_observations);
    let latest_http = latest_http_by_target(http_observations);
    let mut findings = Vec::new();

    for (target, dns) in latest_dns {
        let prone_cname = dns.cname.iter().find(|c| is_takeover_prone_cname(c));
        let Some(cname) = prone_cname else {
            continue;
        };

        let unresolved = dns.a.is_empty() && dns.aaaa.is_empty();
        let http_signal = latest_http
            .get(&target)
            .and_then(|http| has_unclaimed_http_signal(http));

        if unresolved || http_signal.is_some() {
            let reason = if unresolved {
                "no A/AAAA records resolved"
            } else {
                http_signal.unwrap_or("unclaimed service signal")
            };
            let message = format!(
                "Dangling CNAME candidate on {target} -> {cname} ({reason}; requires active verification)"
            );
            findings.push(Finding::new(
                FindingSeverity::High,
                FindingCategory::Security,
                "dangling_cname_candidate",
                &target,
                &message,
            ));
        }
    }

    findings
}

/// Check email-related DNS hygiene (SPF on MX-bearing domains, DMARC when
/// `_dmarc.<domain>` was actually observed).
pub fn check_dns_email_hygiene_findings(dns_observations: &[DnsObservation]) -> Vec<Finding> {
    let latest_dns = latest_dns_by_target(dns_observations);
    let mut findings = Vec::new();

    for (target, dns) in &latest_dns {
        // SPF check: only for domains observed with MX records.
        if !dns.mx.is_empty() {
            let has_spf = dns
                .txt
                .iter()
                .any(|txt| txt.to_ascii_lowercase().contains("v=spf1"));
            if !has_spf {
                let message = format!(
                    "Domain {target} publishes {} MX record(s) but no v=spf1 TXT record was observed",
                    dns.mx.len()
                );
                findings.push(Finding::new(
                    FindingSeverity::Medium,
                    FindingCategory::Security,
                    "missing_spf",
                    target,
                    &message,
                ));
            }
        }

        // DMARC check: only when `_dmarc.<domain>` was actually observed.
        if let Some(base_domain) = target.strip_prefix("_dmarc.") {
            let dmarc_record = dns
                .txt
                .iter()
                .find(|txt| txt.to_ascii_lowercase().contains("v=dmarc1"));
            match dmarc_record {
                None => {
                    let message = format!(
                        "Observed {target} without a v=DMARC1 TXT record for {base_domain}"
                    );
                    findings.push(Finding::new(
                        FindingSeverity::Medium,
                        FindingCategory::Security,
                        "missing_dmarc",
                        base_domain,
                        &message,
                    ));
                }
                Some(rec) if rec.to_ascii_lowercase().contains("p=none") => {
                    let message = format!(
                        "DMARC policy for {base_domain} is monitoring-only (p=none) on {target}"
                    );
                    findings.push(Finding::new(
                        FindingSeverity::Low,
                        FindingCategory::Security,
                        "dmarc_policy_none",
                        base_domain,
                        &message,
                    ));
                }
                Some(_) => {}
            }
        }
    }

    findings
}

/// Flag expired and soon-to-expire TLS certificates from persisted HTTP probes.
pub fn check_tls_expiry_findings(
    http_observations: &[HttpObservation],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let latest_http = latest_http_by_target(http_observations);
    let mut findings = Vec::new();

    for (target, http) in latest_http {
        let Some(tls) = &http.tls else {
            continue;
        };

        let remaining = tls.not_after.signed_duration_since(now);
        if remaining <= Duration::zero() {
            let expired_days = (-remaining).num_days();
            let message = format!(
                "TLS certificate for {target} expired {expired_days} day(s) ago (not_after: {})",
                tls.not_after.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::Critical,
                FindingCategory::Security,
                "tls_cert_expired",
                &target,
                &message,
            ));
        } else if remaining <= Duration::days(TLS_HIGH_DAYS) {
            let message = format!(
                "TLS certificate for {target} expires in {} day(s) (not_after: {})",
                remaining.num_days(),
                tls.not_after.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::High,
                FindingCategory::Operational,
                "tls_cert_expiring_soon",
                &target,
                &message,
            ));
        } else if remaining <= Duration::days(TLS_MEDIUM_DAYS) {
            let message = format!(
                "TLS certificate for {target} expires in {} day(s) (not_after: {})",
                remaining.num_days(),
                tls.not_after.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::Medium,
                FindingCategory::Operational,
                "tls_cert_expiring_soon",
                &target,
                &message,
            ));
        }
    }

    findings
}

/// Flag expired and soon-to-expire domain registrations from RDAP/WHOIS records.
pub fn check_domain_expiry_findings(
    registrations: &[DomainRegistrationRecord],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let mut latest: HashMap<String, &DomainRegistrationRecord> = HashMap::new();
    for rec in registrations {
        let key = normalize_fqdn(&rec.domain);
        if key.is_empty() {
            continue;
        }
        latest
            .entry(key)
            .and_modify(|existing| {
                if rec.created_at > existing.created_at {
                    *existing = rec;
                }
            })
            .or_insert(rec);
    }

    let mut findings = Vec::new();
    for (domain, rec) in latest {
        let Some(expires_at) = rec.expires_at else {
            continue;
        };

        let remaining = expires_at.signed_duration_since(now);
        if remaining <= Duration::zero() {
            let expired_days = (-remaining).num_days();
            let message = format!(
                "Domain {domain} registration expired {expired_days} day(s) ago (expires_at: {})",
                expires_at.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::Critical,
                FindingCategory::Operational,
                "domain_expired",
                &domain,
                &message,
            ));
        } else if remaining <= Duration::days(DOMAIN_HIGH_DAYS) {
            let message = format!(
                "Domain {domain} registration expires in {} day(s) (expires_at: {})",
                remaining.num_days(),
                expires_at.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::High,
                FindingCategory::Operational,
                "domain_expiring_soon",
                &domain,
                &message,
            ));
        } else if remaining <= Duration::days(DOMAIN_MEDIUM_DAYS) {
            let message = format!(
                "Domain {domain} registration expires in {} day(s) (expires_at: {})",
                remaining.num_days(),
                expires_at.to_rfc3339()
            );
            findings.push(Finding::new(
                FindingSeverity::Medium,
                FindingCategory::Operational,
                "domain_expiring_soon",
                &domain,
                &message,
            ));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::probe::types::TlsObservation;
    use crate::inventory::ItemType;

    fn make_dns(
        target: &str,
        a: Vec<&str>,
        cname: Vec<&str>,
        mx: Vec<&str>,
        txt: Vec<&str>,
        checked_at: DateTime<Utc>,
    ) -> DnsObservation {
        DnsObservation {
            item_type: ItemType::DnsRecord,
            id: "dns-1".to_string(),
            asset_type: "domain".to_string(),
            target: target.to_string(),
            a: a.into_iter().map(String::from).collect(),
            aaaa: vec![],
            cname: cname.into_iter().map(String::from).collect(),
            mx: mx.into_iter().map(String::from).collect(),
            ns: vec![],
            txt: txt.into_iter().map(String::from).collect(),
            soa: vec![],
            srv: vec![],
            checked_at,
            source: "dnsx".to_string(),
        }
    }

    fn make_http(
        target: &str,
        status: Option<u16>,
        title: Option<&str>,
        tls_not_after: Option<DateTime<Utc>>,
        checked_at: DateTime<Utc>,
    ) -> HttpObservation {
        HttpObservation {
            item_type: ItemType::HttpCheck,
            id: "http-1".to_string(),
            asset_type: "domain".to_string(),
            target: target.to_string(),
            status,
            response_time_ms: 50,
            final_url: None,
            redirect_chain: vec![],
            tls: tls_not_after.map(|not_after| TlsObservation {
                subject_dn: format!("CN={target}"),
                issuer_dn: "CN=Test CA".to_string(),
                not_before: checked_at - Duration::days(30),
                not_after,
                fingerprint_sha256: "abc".to_string(),
            }),
            tech: vec![],
            webserver: None,
            title: title.map(String::from),
            cdn_name: None,
            favicon_hash: None,
            checked_at,
            source: "httpx".to_string(),
            error_kind: None,
            error_message: None,
        }
    }

    fn make_registration(
        domain: &str,
        expires_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
    ) -> DomainRegistrationRecord {
        DomainRegistrationRecord {
            item_type: ItemType::OrgDomainRegistration,
            domain: domain.to_string(),
            registrar: Some("Example Registrar".to_string()),
            iana_registrar_id: None,
            registrar_handle: None,
            completeness: None,
            raw_dates: vec![],
            registered_at: None,
            expires_at,
            updated_at: None,
            status: vec![],
            registrant: None,
            admin: None,
            tech: None,
            source: "rdap".to_string(),
            created_at,
        }
    }

    #[test]
    fn dangling_cname_flags_unresolved_cloud_target_as_high_candidate() {
        let now = Utc::now();
        let dns = vec![make_dns(
            "docs.example.com",
            vec![],
            vec!["old-docs.github.io"],
            vec![],
            vec![],
            now,
        )];

        let findings = check_dangling_cname_findings(&dns, &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, "dangling_cname_candidate");
        assert_eq!(findings[0].severity, FindingSeverity::High);
        assert!(findings[0].message.contains("requires active verification"));
    }

    #[test]
    fn resolved_healthy_cname_does_not_trigger_dangling_finding() {
        let now = Utc::now();
        let dns = vec![make_dns(
            "cdn.example.com",
            vec!["203.0.113.10"],
            vec!["d123.cloudfront.net"],
            vec![],
            vec![],
            now,
        )];
        let http = vec![make_http(
            "cdn.example.com",
            Some(200),
            Some("Welcome"),
            None,
            now,
        )];

        let findings = check_dangling_cname_findings(&dns, &http);
        assert!(findings.is_empty());
    }

    #[test]
    fn resolved_cname_with_unclaimed_404_title_triggers_dangling_candidate() {
        let now = Utc::now();
        let dns = vec![make_dns(
            "assets.example.com",
            vec!["203.0.113.20"],
            vec!["old-bucket.s3.amazonaws.com"],
            vec![],
            vec![],
            now,
        )];
        let http = vec![make_http(
            "assets.example.com",
            Some(404),
            Some("404 NoSuchBucket"),
            None,
            now,
        )];

        let findings = check_dangling_cname_findings(&dns, &http);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, "dangling_cname_candidate");
    }

    #[test]
    fn spf_flagged_only_when_mx_records_are_observed_without_spf() {
        let now = Utc::now();
        let dns = vec![
            make_dns(
                "mail.example.com",
                vec!["203.0.113.1"],
                vec![],
                vec!["mx.example.com"],
                vec![],
                now,
            ),
            make_dns(
                "ok.example.com",
                vec!["203.0.113.2"],
                vec![],
                vec!["mx.example.com"],
                vec!["v=spf1 include:_spf.example.com ~all"],
                now,
            ),
            make_dns(
                "nomx.example.com",
                vec!["203.0.113.3"],
                vec![],
                vec![],
                vec![],
                now,
            ),
        ];

        let findings = check_dns_email_hygiene_findings(&dns);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_name, "missing_spf");
        assert_eq!(findings[0].target, "mail.example.com");
    }

    #[test]
    fn dmarc_checked_only_when_dmarc_record_was_observed() {
        let now = Utc::now();
        let dns = vec![
            make_dns(
                "_dmarc.missing.example.com",
                vec![],
                vec![],
                vec![],
                vec![],
                now,
            ),
            make_dns(
                "_dmarc.weak.example.com",
                vec![],
                vec![],
                vec![],
                vec!["v=DMARC1; p=none; rua=mailto:sec@example.com"],
                now,
            ),
            make_dns(
                "_dmarc.strict.example.com",
                vec![],
                vec![],
                vec![],
                vec!["v=DMARC1; p=reject"],
                now,
            ),
        ];

        let findings = check_dns_email_hygiene_findings(&dns);
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .any(|f| f.check_name == "missing_dmarc" && f.target == "missing.example.com"));
        assert!(findings
            .iter()
            .any(|f| f.check_name == "dmarc_policy_none" && f.target == "weak.example.com"));
    }

    #[test]
    fn tls_expiry_thresholds_classify_expired_high_medium_and_healthy() {
        let now = Utc::now();
        let http = vec![
            make_http(
                "expired.example.com",
                Some(200),
                None,
                Some(now - Duration::days(2)),
                now,
            ),
            make_http(
                "soon.example.com",
                Some(200),
                None,
                Some(now + Duration::days(7)),
                now,
            ),
            make_http(
                "warn.example.com",
                Some(200),
                None,
                Some(now + Duration::days(25)),
                now,
            ),
            make_http(
                "healthy.example.com",
                Some(200),
                None,
                Some(now + Duration::days(90)),
                now,
            ),
        ];

        let findings = check_tls_expiry_findings(&http, now);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.target == "expired.example.com"
            && f.check_name == "tls_cert_expired"
            && f.severity == FindingSeverity::Critical));
        assert!(findings.iter().any(|f| f.target == "soon.example.com"
            && f.check_name == "tls_cert_expiring_soon"
            && f.severity == FindingSeverity::High));
        assert!(findings.iter().any(|f| f.target == "warn.example.com"
            && f.check_name == "tls_cert_expiring_soon"
            && f.severity == FindingSeverity::Medium));
    }

    #[test]
    fn domain_expiry_thresholds_classify_expired_high_medium_and_healthy() {
        let now = Utc::now();
        let regs = vec![
            make_registration("expired.example.com", Some(now - Duration::days(1)), now),
            make_registration("soon.example.com", Some(now + Duration::days(15)), now),
            make_registration("warn.example.com", Some(now + Duration::days(45)), now),
            make_registration("healthy.example.com", Some(now + Duration::days(200)), now),
            make_registration("unknown.example.com", None, now),
        ];

        let findings = check_domain_expiry_findings(&regs, now);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.target == "expired.example.com"
            && f.check_name == "domain_expired"
            && f.severity == FindingSeverity::Critical));
        assert!(findings.iter().any(|f| f.target == "soon.example.com"
            && f.check_name == "domain_expiring_soon"
            && f.severity == FindingSeverity::High));
        assert!(findings.iter().any(|f| f.target == "warn.example.com"
            && f.check_name == "domain_expiring_soon"
            && f.severity == FindingSeverity::Medium));
    }
}
