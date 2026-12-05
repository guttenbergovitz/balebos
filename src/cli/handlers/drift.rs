//! Drift command handler: compare a past evidence window with the current
//! state and print classified drift in text, Markdown or JSON (ADR 0009).

use std::fmt::Write as _;
use std::process;
use std::sync::Arc;

use serde_json::json;

use crate::app::drift::DriftEvidence;
use crate::cli::ReportFormat;
use crate::drift::{DriftClass, DriftFinding};
use crate::error::Result;
use crate::exit_codes::{EXIT_SUCCESS, EXIT_WARNING_ISSUES};
use crate::storage::StorageEngine;

/// Returns true when at least one finding represents an observed infrastructure
/// change (excluding pure uncertainty classes `NotObserved` and
/// `InsufficientEvidence` so partial scans never trigger false CI alerts).
pub fn has_material_drift(findings: &[DriftFinding]) -> bool {
    findings.iter().any(|f| {
        !matches!(
            f.class,
            DriftClass::NotObserved | DriftClass::InsufficientEvidence
        )
    })
}

/// Render drift findings as GitHub Flavoured Markdown (suitable for CI job
/// summaries, Bitbucket/GitLab notifications, or webhook payloads).
pub fn render_drift_markdown(
    within_hours: u64,
    complete: bool,
    findings: &[DriftFinding],
    evidence: &[DriftEvidence],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## Balebos Drift Report (last {within_hours}h)\n");
    let _ = writeln!(
        out,
        "**Scan coverage:** {}\n",
        if complete {
            "complete (latest scan fully observed)"
        } else {
            "incomplete — absences are `not_observed`, not verified disappearances"
        }
    );

    if findings.is_empty() {
        let _ = writeln!(out, "No drift detected.");
        return out;
    }

    let _ = writeln!(
        out,
        "| Asset | Class | Evidence | Before → After | Sources |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|");
    for (finding, ev) in findings.iter().zip(evidence.iter()) {
        let _ = writeln!(
            out,
            "| `{}` | `{:?}` | {} | {} → {} | {} |",
            finding.asset,
            finding.class,
            finding.detail.replace('|', "\\|"),
            ev.previous_summary.replace('|', "\\|"),
            ev.current_summary.replace('|', "\\|"),
            ev.sources.join(", "),
        );
    }
    let _ = writeln!(out, "\nTotal: {} finding(s).", findings.len());
    out
}

/// Render drift findings as structured JSON for CI automation and webhooks.
pub fn render_drift_json(
    within_hours: u64,
    complete: bool,
    findings: &[DriftFinding],
    evidence: &[DriftEvidence],
) -> Result<String> {
    let items: Vec<_> = findings
        .iter()
        .zip(evidence.iter())
        .map(|(f, ev)| json!({ "finding": f, "evidence": ev }))
        .collect();
    let payload = json!({
        "within_hours": within_hours,
        "scan_complete": complete,
        "material_drift": has_material_drift(findings),
        "count": items.len(),
        "items": items
    });
    serde_json::to_string_pretty(&payload).map_err(|e| crate::error::StorageError::from(e).into())
}

/// Report drift over the last `within_hours`: baseline is the latest
/// evidence at the window start, current is everything recorded, with
/// completeness taken from the most recent scan report.
pub fn cmd_drift(
    within_hours: u64,
    format: ReportFormat,
    fail_on_drift: bool,
    storage: &Arc<dyn StorageEngine>,
) -> Result<()> {
    let records = storage.read_all_records()?;
    let (findings, evidence, complete) = crate::app::drift::drift_report(&records, within_hours);

    match format {
        ReportFormat::Markdown => {
            print!(
                "{}",
                render_drift_markdown(within_hours, complete, &findings, &evidence)
            );
        }
        ReportFormat::Json => {
            println!(
                "{}",
                render_drift_json(within_hours, complete, &findings, &evidence)?
            );
        }
        ReportFormat::Text | ReportFormat::Html => {
            println!("Drift report (window: last {within_hours} h)");
            println!(
                "Coverage: {}",
                if complete {
                    "complete (latest scan fully observed)"
                } else {
                    "incomplete — absences are 'not observed', not verified change"
                }
            );
            println!();

            if findings.is_empty() {
                println!("No drift detected.");
            } else {
                println!("{:<28} {:<24} EVIDENCE", "ASSET", "CLASS");
                for finding in &findings {
                    println!(
                        "{:<28} {:<24} {}",
                        finding.asset,
                        format!("{:?}", finding.class),
                        finding.detail
                    );
                }
                println!();
                println!("{} finding(s).", findings.len());
            }
        }
    }

    if fail_on_drift && has_material_drift(&findings) {
        process::exit(EXIT_WARNING_ISSUES);
    }
    if fail_on_drift {
        process::exit(EXIT_SUCCESS);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_drift_ignores_pure_uncertainty_classes() {
        let uncertain = vec![
            DriftFinding {
                asset: "a.example.com".to_string(),
                class: DriftClass::NotObserved,
                detail: "not observed".to_string(),
            },
            DriftFinding {
                asset: "b.example.com".to_string(),
                class: DriftClass::InsufficientEvidence,
                detail: "unobserved".to_string(),
            },
        ];
        assert!(!has_material_drift(&uncertain));

        let real = vec![DriftFinding {
            asset: "c.example.com".to_string(),
            class: DriftClass::DnsChange,
            detail: "A:1.1.1.1 -> A:2.2.2.2".to_string(),
        }];
        assert!(has_material_drift(&real));
    }

    #[test]
    fn markdown_and_json_renderers_preserve_coverage_and_findings() {
        let findings = vec![DriftFinding {
            asset: "api.example.com".to_string(),
            class: DriftClass::TlsChange,
            detail: "cert changed".to_string(),
        }];
        let evidence = vec![DriftEvidence {
            previous_summary: "TLS A".to_string(),
            current_summary: "TLS B".to_string(),
            last_observed: None,
            sources: vec!["httpx".to_string()],
            latest_scan_id: None,
        }];

        let md = render_drift_markdown(24, false, &findings, &evidence);
        assert!(md.contains("incomplete"));
        assert!(md.contains("api.example.com"));

        let json_str = render_drift_json(24, true, &findings, &evidence).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["scan_complete"], true);
        assert_eq!(parsed["material_drift"], true);
        assert_eq!(parsed["count"], 1);
    }
}
