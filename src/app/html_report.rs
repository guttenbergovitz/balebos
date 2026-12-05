//! Self-contained executive and evidence report generator (`balebos report
//! --format html|markdown|json`).
//!
//! Produces a single, zero-dependency HTML5 artefact (inline CSS and minimal
//! vanilla JS for local filtering, print-friendly for PDF export), a GitHub
//! Flavoured Markdown summary, or structured JSON — all from the same
//! deterministic `ExecutiveReport` snapshot over persisted `Records`.
//!
//! Security & epistemic invariants:
//! - Every untrusted string (hostnames, HTTP titles, DNS records, finding
//!   messages) is strictly HTML-escaped before interpolation.
//! - Scan completeness (`Complete`, `Incomplete`, `None`) and quarantine
//!   counts are surfaced prominently so readers never mistake a partial scan
//!   for healthy infrastructure (ADR 0005).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::app::drift::{drift_report, DriftEvidence};
use crate::app::finding::{Finding, FindingEventType};
use crate::app::snapshot;
use crate::domain::normalize::normalize_fqdn;
use crate::drift::DriftFinding;
use crate::error::Result;
use crate::inventory::ItemType;
use crate::storage::reader::Records;

/// Coverage status of the most recent recorded scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanCoverageState {
    Complete,
    Incomplete,
    NoScanRecorded,
}

/// Summary of a single asset in the inventory table.
#[derive(Debug, Clone, Serialize)]
pub struct AssetSummaryRow {
    pub name: String,
    pub kind: String,
    pub http_status: Option<u16>,
    pub http_error: Option<String>,
    pub tls_not_after: Option<String>,
    pub hosting: Option<String>,
    pub dns_summary: String,
    pub owner: Option<String>,
    pub importance: Option<u8>,
    pub tags: Vec<String>,
}

/// Paired drift finding and investigation evidence for rendering.
#[derive(Debug, Clone, Serialize)]
pub struct DriftItemRow {
    pub finding: DriftFinding,
    pub evidence: DriftEvidence,
}

/// Complete, deterministic snapshot used to render HTML, Markdown and JSON reports.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutiveReport {
    pub balebos_version: String,
    pub generated_at: DateTime<Utc>,
    pub within_hours: u64,
    pub coverage_state: ScanCoverageState,
    pub latest_scan_id: Option<String>,
    pub planned_targets: usize,
    pub quarantined_records: usize,
    pub domains_count: usize,
    pub subdomains_count: usize,
    pub open_findings_count: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
    pub open_findings: Vec<Finding>,
    pub drift_items: Vec<DriftItemRow>,
    pub assets: Vec<AssetSummaryRow>,
}

/// Build an `ExecutiveReport` deterministically from persisted `Records`.
pub fn build_executive_report(
    records: &Records,
    ignore_patterns: &[String],
    within_hours: u64,
    generated_at: DateTime<Utc>,
) -> ExecutiveReport {
    let junk_assets = crate::app::tags::get_junk_assets(&records.asset_tags);
    let is_excluded = |name: &str| {
        crate::ignore::is_ignored(name, ignore_patterns)
            || crate::ignore::is_junk(name, &junk_assets)
    };

    let coverage_state = if records.scan_reports.is_empty() {
        ScanCoverageState::NoScanRecorded
    } else if snapshot::latest_scan_is_complete(records) {
        ScanCoverageState::Complete
    } else {
        ScanCoverageState::Incomplete
    };
    let latest_scan = records.scan_reports.last();
    let latest_scan_id = latest_scan.map(|r| r.scan_id.to_string());
    let planned_targets = latest_scan.map_or(0, |r| r.planned_targets.len());

    // Open findings sorted by severity descending, then target.
    let resolved_ids: HashSet<&String> = records
        .finding_events
        .iter()
        .filter(|e| e.event_type == FindingEventType::Resolved)
        .map(|e| &e.finding_id)
        .collect();
    let mut open_findings: Vec<Finding> = records
        .findings
        .iter()
        .filter(|f| !resolved_ids.contains(&f.id) && !is_excluded(&f.target))
        .cloned()
        .collect();
    open_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.check_name.cmp(&b.check_name))
    });

    let mut findings_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for f in &open_findings {
        *findings_by_severity
            .entry(f.severity.to_string().to_ascii_lowercase())
            .or_insert(0) += 1;
    }

    // Drift items over the requested lookback window.
    let (drift_findings, drift_evidence, _) = drift_report(records, within_hours);
    let drift_items: Vec<DriftItemRow> = drift_findings
        .into_iter()
        .zip(drift_evidence)
        .filter(|(f, _)| !is_excluded(&f.asset))
        .map(|(finding, evidence)| DriftItemRow { finding, evidence })
        .collect();

    // Unique assets & latest observations.
    let mut asset_kinds: BTreeMap<String, &str> = BTreeMap::new();
    let mut domains_count = 0usize;
    let mut subdomains_count = 0usize;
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
    for kind in asset_kinds.values() {
        if *kind == "domain" {
            domains_count += 1;
        } else {
            subdomains_count += 1;
        }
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

    let assets: Vec<AssetSummaryRow> = asset_kinds
        .into_iter()
        .map(|(name, kind)| {
            let http = latest_http.get(&name).copied();
            let dns = latest_dns.get(&name).copied();
            let host = latest_hosting.get(&name).copied();

            let dns_summary = match dns {
                Some(d) => {
                    let mut parts = Vec::new();
                    if !d.a.is_empty() {
                        parts.push(format!(
                            "A: {}",
                            d.a.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
                        ));
                    }
                    if !d.cname.is_empty() {
                        parts.push(format!(
                            "CNAME: {}",
                            d.cname
                                .iter()
                                .take(1)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                    if parts.is_empty() {
                        "observed (no A/CNAME)".to_string()
                    } else {
                        parts.join(" · ")
                    }
                }
                None => "not observed".to_string(),
            };

            let hosting = host.and_then(|h| match (&h.cdn_name, &h.provider_name) {
                (Some(cdn), Some(prov)) if cdn != prov => Some(format!("{cdn} / {prov}")),
                (Some(cdn), _) => Some(cdn.clone()),
                (_, Some(prov)) => Some(prov.clone()),
                _ => None,
            });

            AssetSummaryRow {
                http_status: http.and_then(|h| h.status),
                http_error: http.and_then(|h| h.error_kind.map(|k| format!("{k:?}"))),
                tls_not_after: http
                    .and_then(|h| h.tls.as_ref())
                    .map(|t| t.not_after.format("%Y-%m-%d").to_string()),
                hosting,
                dns_summary,
                owner: metadata_by_asset.get(&name).and_then(|m| m.owner.clone()),
                importance: metadata_by_asset.get(&name).and_then(|m| m.importance),
                tags: tags_by_asset
                    .get(&name)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default(),
                name,
                kind: kind.to_string(),
            }
        })
        .collect();

    ExecutiveReport {
        balebos_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at,
        within_hours,
        coverage_state,
        latest_scan_id,
        planned_targets,
        quarantined_records: records.skipped.len(),
        domains_count,
        subdomains_count,
        open_findings_count: open_findings.len(),
        findings_by_severity,
        open_findings,
        drift_items,
        assets,
    }
}

/// Strictly escape untrusted text for safe HTML interpolation.
pub fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Render the `ExecutiveReport` as structured JSON.
pub fn render_json(report: &ExecutiveReport) -> Result<String> {
    serde_json::to_string_pretty(report).map_err(|e| crate::error::StorageError::from(e).into())
}

/// Render the `ExecutiveReport` as GitHub Flavoured Markdown.
pub fn render_markdown(report: &ExecutiveReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Balebos Infrastructure Report");
    let _ = writeln!(
        out,
        "\nGenerated: `{}` · Balebos `v{}` · Drift window: `{}h`\n",
        report.generated_at.to_rfc3339(),
        report.balebos_version,
        report.within_hours
    );

    let coverage_label = match report.coverage_state {
        ScanCoverageState::Complete => "Complete",
        ScanCoverageState::Incomplete => {
            "Incomplete (partial scan — absences are not verified disappearances)"
        }
        ScanCoverageState::NoScanRecorded => "No batch scan recorded",
    };
    let _ = writeln!(out, "## Executive Summary\n");
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(out, "| Domains | {} |", report.domains_count);
    let _ = writeln!(out, "| Subdomains | {} |", report.subdomains_count);
    let _ = writeln!(out, "| Open findings | {} |", report.open_findings_count);
    let _ = writeln!(
        out,
        "| Drift events ({}h) | {} |",
        report.within_hours,
        report.drift_items.len()
    );
    let _ = writeln!(out, "| Scan coverage | {coverage_label} |");
    let _ = writeln!(
        out,
        "| Quarantined records | {} |\n",
        report.quarantined_records
    );

    let _ = writeln!(out, "## Open Findings ({})\n", report.open_findings.len());
    if report.open_findings.is_empty() {
        let _ = writeln!(out, "No open findings.\n");
    } else {
        let _ = writeln!(out, "| Severity | Check | Target | Evidence |");
        let _ = writeln!(out, "|---|---|---|---|");
        for f in &report.open_findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                f.severity,
                f.check_name,
                f.target,
                f.message.replace('|', "\\|")
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "## Infrastructure Drift ({}h — {} items)\n",
        report.within_hours,
        report.drift_items.len()
    );
    if report.drift_items.is_empty() {
        let _ = writeln!(out, "No drift detected in this window.\n");
    } else {
        let _ = writeln!(out, "| Class | Asset | Detail | Sources |");
        let _ = writeln!(out, "|---|---|---|---|");
        for item in &report.drift_items {
            let _ = writeln!(
                out,
                "| `{:?}` | `{}` | {} | {} |",
                item.finding.class,
                item.finding.asset,
                item.finding.detail.replace('|', "\\|"),
                item.evidence.sources.join(", ")
            );
        }
        let _ = writeln!(out);
    }

    out
}

/// Render the `ExecutiveReport` as a single self-contained HTML5 file with
/// inline styles and zero external network dependencies.
pub fn render_html(report: &ExecutiveReport) -> String {
    let (cov_class, cov_title, cov_note) = match report.coverage_state {
        ScanCoverageState::Complete => (
            "cov-ok",
            "Scan coverage: COMPLETE",
            "Every planned target in the latest batch scan was inspected.",
        ),
        ScanCoverageState::Incomplete => (
            "cov-warn",
            "Scan coverage: INCOMPLETE (partial scan)",
            "Some targets failed or were skipped. Unobserved assets are not verified disappearances.",
        ),
        ScanCoverageState::NoScanRecorded => (
            "cov-muted",
            "Scan coverage: NO BATCH SCAN RECORDED",
            "Inventory contains ad-hoc probes or imports without a batch coverage report.",
        ),
    };

    let crit = *report.findings_by_severity.get("critical").unwrap_or(&0);
    let high = *report.findings_by_severity.get("high").unwrap_or(&0);
    let med = *report.findings_by_severity.get("medium").unwrap_or(&0);
    let low = *report.findings_by_severity.get("low").unwrap_or(&0);

    let mut findings_rows = String::new();
    if report.open_findings.is_empty() {
        findings_rows
            .push_str(r#"<tr><td colspan="5" class="muted">No open findings recorded.</td></tr>"#);
    } else {
        for f in &report.open_findings {
            let sev_lower = f.severity.to_string().to_ascii_lowercase();
            let _ = writeln!(
                findings_rows,
                "<tr><td><span class=\"badge sev-{sev}\">{sev_label}</span></td><td><code>{check}</code></td><td><code>{target}</code></td><td>{msg}</td><td class=\"muted\">{ts}</td></tr>",
                sev = html_escape(&sev_lower),
                sev_label = html_escape(&f.severity.to_string()),
                check = html_escape(&f.check_name),
                target = html_escape(&f.target),
                msg = html_escape(&f.message),
                ts = html_escape(&f.created_at.format("%Y-%m-%d %H:%M UTC").to_string()),
            );
        }
    }

    let mut drift_rows = String::new();
    if report.drift_items.is_empty() {
        drift_rows.push_str(
            r#"<tr><td colspan="5" class="muted">No drift events detected in this lookback window.</td></tr>"#,
        );
    } else {
        for item in &report.drift_items {
            let _ = writeln!(
                drift_rows,
                "<tr><td><code>{cls}</code></td><td><code>{asset}</code></td><td>{detail}</td><td class=\"muted\">{prev} &rarr; {curr}</td><td class=\"muted\">{src}</td></tr>",
                cls = html_escape(&format!("{:?}", item.finding.class)),
                asset = html_escape(&item.finding.asset),
                detail = html_escape(&item.finding.detail),
                prev = html_escape(&item.evidence.previous_summary),
                curr = html_escape(&item.evidence.current_summary),
                src = html_escape(&item.evidence.sources.join(", ")),
            );
        }
    }

    let mut asset_rows = String::new();
    if report.assets.is_empty() {
        asset_rows
            .push_str(r#"<tr><td colspan="7" class="muted">No assets in inventory.</td></tr>"#);
    } else {
        for a in &report.assets {
            let status_cell = match (a.http_status, &a.http_error) {
                (Some(code), _) => format!(
                    "<span class=\"badge http-{cls}\">{code}</span>",
                    cls = code / 100
                ),
                (None, Some(err)) => {
                    format!("<span class=\"badge sev-high\">{}</span>", html_escape(err))
                }
                (None, None) => "<span class=\"muted\">unchecked</span>".to_string(),
            };
            let tls_cell = a
                .tls_not_after
                .as_deref()
                .map(html_escape)
                .unwrap_or_else(|| "—".to_string());
            let host_cell = a
                .hosting
                .as_deref()
                .map(html_escape)
                .unwrap_or_else(|| "—".to_string());
            let mut tag_parts: Vec<String> = Vec::new();
            if let Some(owner) = &a.owner {
                tag_parts.push(format!(
                    "<span class=\"tag\">owner:{}</span>",
                    html_escape(owner)
                ));
            }
            if let Some(imp) = a.importance {
                tag_parts.push(format!("<span class=\"tag\">imp:{imp}/5</span>"));
            }
            for t in &a.tags {
                tag_parts.push(format!("<span class=\"tag\">{}</span>", html_escape(t)));
            }
            let tags_cell = if tag_parts.is_empty() {
                "—".to_string()
            } else {
                tag_parts.join(" ")
            };
            let _ = writeln!(
                asset_rows,
                "<tr class=\"asset-row\"><td><code>{name}</code></td><td class=\"muted\">{kind}</td><td>{status}</td><td class=\"muted\">{tls}</td><td>{host}</td><td class=\"muted\">{dns}</td><td>{tags}</td></tr>",
                name = html_escape(&a.name),
                kind = html_escape(&a.kind),
                status = status_cell,
                tls = tls_cell,
                host = host_cell,
                dns = html_escape(&a.dns_summary),
                tags = tags_cell,
            );
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Balebos Infrastructure Report — {generated_date}</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8; --ok: #22c55e;
  }}
  @media print {{
    :root {{
      --bg: #ffffff; --surface: #f8fafc; --border: #cbd5e1;
      --text: #0f172a; --muted: #475569;
    }}
    #asset-filter {{ display: none; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 2rem; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.75rem; }}
  h2 {{ margin: 2rem 0 .75rem; font-size: 1.2rem; border-bottom: 1px solid var(--border); padding-bottom: .35rem; }}
  .meta {{ color: var(--muted); font-size: .9rem; margin-bottom: 1.25rem; }}
  .banner {{ padding: .85rem 1rem; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 1.25rem; background: var(--surface); }}
  .cov-ok {{ border-left: 4px solid var(--ok); }}
  .cov-warn {{ border-left: 4px solid var(--med); }}
  .cov-muted {{ border-left: 4px solid var(--muted); }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: .85rem; margin-bottom: 1.5rem; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }}
  .card .label {{ font-size: .8rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .card .val {{ font-size: 1.6rem; font-weight: 700; margin-top: .25rem; }}
  .card .sub {{ font-size: .8rem; color: var(--muted); margin-top: .2rem; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: .9rem; }}
  th, td {{ text-align: left; padding: .6rem .75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); background: rgba(15,23,42,.35); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .85em; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: .15rem .5rem; border-radius: 999px; font-size: .75rem; font-weight: 600; }}
  .sev-critical {{ background: rgba(239,68,68,.2); color: #fca5a5; }}
  .sev-high {{ background: rgba(249,115,22,.2); color: #fdba74; }}
  .sev-medium {{ background: rgba(234,179,8,.2); color: #fde047; }}
  .sev-low, .sev-info {{ background: rgba(56,189,248,.2); color: #7dd3fc; }}
  .http-2 {{ background: rgba(34,197,94,.2); color: #86efac; }}
  .http-3 {{ background: rgba(56,189,248,.2); color: #7dd3fc; }}
  .http-4 {{ background: rgba(234,179,8,.2); color: #fde047; }}
  .http-5 {{ background: rgba(239,68,68,.2); color: #fca5a5; }}
  .tag {{ display: inline-block; padding: .1rem .45rem; border-radius: 4px; background: rgba(148,163,184,.18); font-size: .75rem; }}
  #asset-filter {{ width: 100%; max-width: 360px; padding: .5rem .75rem; margin-bottom: .75rem; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); }}
  footer {{ margin-top: 2.5rem; font-size: .8rem; color: var(--muted); border-top: 1px solid var(--border); padding-top: 1rem; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Balebos Infrastructure Report</h1>
  <div class="meta">Generated {generated_rfc3339} &middot; Balebos v{version} &middot; Drift window: {within_hours}h &middot; Quarantined records: {quarantined}</div>

  <div class="banner {cov_class}">
    <strong>{cov_title}</strong><br>
    <span class="muted">{cov_note}</span>
  </div>

  <div class="cards">
    <div class="card">
      <div class="label">Assets</div>
      <div class="val">{total_assets}</div>
      <div class="sub">{domains} domains &middot; {subdomains} subdomains</div>
    </div>
    <div class="card">
      <div class="label">Open Findings</div>
      <div class="val">{open_findings}</div>
      <div class="sub">C:{crit} &middot; H:{high} &middot; M:{med} &middot; L:{low}</div>
    </div>
    <div class="card">
      <div class="label">Drift ({within_hours}h)</div>
      <div class="val">{drift_count}</div>
      <div class="sub">Classified snapshot changes</div>
    </div>
    <div class="card">
      <div class="label">Evidence Integrity</div>
      <div class="val">{quarantined}</div>
      <div class="sub">Quarantined / unrecognised records</div>
    </div>
  </div>

  <h2>Open Findings ({open_findings})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Check</th><th>Target</th><th>Evidence</th><th>Detected</th></tr></thead>
    <tbody>{findings_rows}</tbody>
  </table>

  <h2>Infrastructure Drift ({within_hours}h &mdash; {drift_count})</h2>
  <table>
    <thead><tr><th>Class</th><th>Asset</th><th>Detail</th><th>Before &rarr; After</th><th>Sources</th></tr></thead>
    <tbody>{drift_rows}</tbody>
  </table>

  <h2>Asset Inventory ({total_assets})</h2>
  <input id="asset-filter" type="search" placeholder="Filter assets by hostname, hosting, DNS or tag…" oninput="filterAssets(this.value)">
  <table>
    <thead><tr><th>Asset</th><th>Kind</th><th>HTTP</th><th>TLS Expiry</th><th>Hosting / CDN</th><th>DNS</th><th>Tags</th></tr></thead>
    <tbody id="asset-tbody">{asset_rows}</tbody>
  </table>

  <footer>Generated locally by Balebos v{version} &mdash; evidence before interpretation; unknown is not healthy.</footer>
</div>
<script>
function filterAssets(q) {{
  var needle = (q || '').toLowerCase();
  var rows = document.querySelectorAll('#asset-tbody tr.asset-row');
  for (var i = 0; i < rows.length; i++) {{
    rows[i].style.display = rows[i].textContent.toLowerCase().indexOf(needle) !== -1 ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"#,
        generated_date = html_escape(&report.generated_at.format("%Y-%m-%d").to_string()),
        generated_rfc3339 = html_escape(&report.generated_at.to_rfc3339()),
        version = html_escape(&report.balebos_version),
        within_hours = report.within_hours,
        quarantined = report.quarantined_records,
        cov_class = cov_class,
        cov_title = cov_title,
        cov_note = cov_note,
        total_assets = report.domains_count + report.subdomains_count,
        domains = report.domains_count,
        subdomains = report.subdomains_count,
        open_findings = report.open_findings_count,
        crit = crit,
        high = high,
        med = med,
        low = low,
        drift_count = report.drift_items.len(),
        findings_rows = findings_rows,
        drift_rows = drift_rows,
        asset_rows = asset_rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::finding::{FindingCategory, FindingSeverity};
    use crate::domain::Domain;
    use crate::inventory::InventoryItem;

    #[test]
    fn html_escape_neutralises_xss_payloads() {
        let escaped = html_escape(r#"<script>alert("xss")</script> & 'test'"#);
        assert!(!escaped.contains("<script>"));
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#39;test&#39;"
        );
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_untrusted_findings() {
        let mut records = Records::default();
        let domain = Domain::new("example.com");
        records
            .items
            .push(InventoryItem::from_domain(&domain, "cli", None));
        records.findings.push(Finding::new(
            FindingSeverity::High,
            FindingCategory::Security,
            "dangling_cname_candidate",
            "docs.example.com",
            "Suspicious <script>alert(1)</script> marker",
        ));

        let report = build_executive_report(&records, &[], 168, Utc::now());
        assert_eq!(report.coverage_state, ScanCoverageState::NoScanRecorded);
        assert_eq!(report.domains_count, 1);
        assert_eq!(report.open_findings_count, 1);

        let html = render_html(&report);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("NO BATCH SCAN RECORDED"));
        assert!(html.contains("docs.example.com"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let md = render_markdown(&report);
        assert!(md.contains("# Balebos Infrastructure Report"));
        assert!(md.contains("dangling_cname_candidate"));

        let json = render_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["domains_count"], 1);
        assert_eq!(parsed["open_findings_count"], 1);
    }
}
