//! Environment and local-readiness diagnostics (`balebos doctor`).
//!
//! Verifies external scanner binaries on `PATH`, SQLite operational store
//! health, and optional compiled features without performing any network
//! traffic. Every subprocess probe runs inside `process::run_bounded` with a
//! short timeout so a broken binary cannot hang the command.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::app::probe::process;
use crate::error::{BalebosError, ProbeError};
use crate::storage::StorageEngine;

const TOOL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const TOOL_PROBE_MAX_OUTPUT: usize = 64 * 1024;

/// Whether a missing external binary blocks core reconnaissance workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRequirement {
    Required,
    Optional,
}

/// Availability state of a single external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ToolStatus {
    Available { version: Option<String> },
    Missing,
    Error { detail: String },
}

/// Diagnostic result for one external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCheck {
    pub name: String,
    pub requirement: ToolRequirement,
    pub purpose: String,
    pub status: ToolStatus,
}

/// Diagnostic snapshot of the local SQLite operational store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageHealth {
    pub path: String,
    pub exists: bool,
    pub size_bytes: u64,
    pub total_records: usize,
    pub quarantined_records: usize,
    pub error: Option<String>,
}

/// Complete environment readiness report produced by `balebos doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub balebos_version: String,
    pub parquet_archive_enabled: bool,
    pub storage: StorageHealth,
    pub tools: Vec<ToolCheck>,
    pub ready: bool,
}

/// Extract the first non-empty line from combined stdout/stderr output as a
/// concise version string.
pub fn extract_version_line(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    let pick = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|line| line.chars().take(120).collect::<String>())
    };
    pick(stdout).or_else(|| pick(stderr))
}

/// Probe a single external binary using bounded execution.
pub fn probe_tool(
    name: &str,
    version_args: &[&str],
    requirement: ToolRequirement,
    purpose: &str,
) -> ToolCheck {
    let mut cmd = Command::new(name);
    cmd.args(version_args);

    let status = match process::run_bounded(&mut cmd, TOOL_PROBE_TIMEOUT, TOOL_PROBE_MAX_OUTPUT) {
        Ok(output) => {
            let version = extract_version_line(&output.stdout, &output.stderr);
            if output.status.success() {
                ToolStatus::Available { version }
            } else {
                let detail = match version {
                    Some(msg) => format!("exited with {} ({msg})", output.status),
                    None => format!("exited with {}", output.status),
                };
                ToolStatus::Error { detail }
            }
        }
        Err(BalebosError::Probe(ProbeError::ToolNotFound { .. })) => ToolStatus::Missing,
        Err(err) => ToolStatus::Error {
            detail: err.to_string(),
        },
    };

    ToolCheck {
        name: name.to_string(),
        requirement,
        purpose: purpose.to_string(),
        status,
    }
}

/// Assemble a `DoctorReport` from measured storage health and tool checks.
///
/// `ready` is true only when storage is readable without error and every
/// `Required` external tool is `Available`.
pub fn build_report(storage: StorageHealth, tools: Vec<ToolCheck>) -> DoctorReport {
    let storage_ok = storage.error.is_none();
    let required_tools_ok = tools
        .iter()
        .filter(|t| t.requirement == ToolRequirement::Required)
        .all(|t| matches!(t.status, ToolStatus::Available { .. }));

    DoctorReport {
        balebos_version: env!("CARGO_PKG_VERSION").to_string(),
        parquet_archive_enabled: cfg!(feature = "parquet-archive"),
        storage,
        tools,
        ready: storage_ok && required_tools_ok,
    }
}

/// Inspect the local SQLite store without mutating it.
pub fn inspect_storage(data_dir: &str, storage: &Arc<dyn StorageEngine>) -> StorageHealth {
    let db_path = Path::new(data_dir).join("balebos.db");
    let exists = db_path.exists();
    let size_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

    match storage.read_all_records() {
        Ok(records) => StorageHealth {
            path: db_path.display().to_string(),
            exists,
            size_bytes,
            total_records: records.items.len()
                + records.dns_observations.len()
                + records.http_observations.len()
                + records.asn_observations.len()
                + records.hosting_observations.len()
                + records.domain_registrations.len()
                + records.findings.len()
                + records.finding_events.len()
                + records.lifecycle_events.len()
                + records.asset_tags.len()
                + records.scan_reports.len()
                + records.enrichment_candidates.len()
                + records.service_observations.len()
                + records.application_references.len(),
            quarantined_records: records.skipped.len(),
            error: None,
        },
        Err(err) => StorageHealth {
            path: db_path.display().to_string(),
            exists,
            size_bytes,
            total_records: 0,
            quarantined_records: 0,
            error: Some(err.to_string()),
        },
    }
}

/// Run full local environment diagnostics.
pub fn run_doctor(data_dir: &str, storage: &Arc<dyn StorageEngine>) -> DoctorReport {
    let storage_health = inspect_storage(data_dir, storage);

    let tools = vec![
        probe_tool(
            "subfinder",
            &["-version"],
            ToolRequirement::Required,
            "Subdomain enumeration",
        ),
        probe_tool(
            "dnsx",
            &["-version"],
            ToolRequirement::Required,
            "DNS record inspection (A/AAAA/CNAME/MX/NS/TXT/SOA/SRV)",
        ),
        probe_tool(
            "httpx",
            &["-version"],
            ToolRequirement::Required,
            "HTTP/TLS probing and technology fingerprinting",
        ),
        probe_tool(
            "rdap",
            &["--version"],
            ToolRequirement::Optional,
            "Authoritative domain registration lookup (falls back to WHOIS)",
        ),
        probe_tool(
            "asnmap",
            &["-version"],
            ToolRequirement::Optional,
            "IP-to-ASN mapping (falls back to Team Cymru / WHOIS)",
        ),
        probe_tool(
            "curl",
            &["--version"],
            ToolRequirement::Optional,
            "Bounded CT/JS/OpenAPI fetching in `discover run`",
        ),
    ];

    build_report(storage_health, tools)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_storage() -> StorageHealth {
        StorageHealth {
            path: "data/balebos.db".to_string(),
            exists: true,
            size_bytes: 4096,
            total_records: 12,
            quarantined_records: 0,
            error: None,
        }
    }

    #[test]
    fn probe_missing_tool_reports_missing_without_hanging() {
        let check = probe_tool(
            "balebos-nonexistent-binary-99999",
            &["--version"],
            ToolRequirement::Required,
            "Test tool",
        );
        assert_eq!(check.status, ToolStatus::Missing);
    }

    #[test]
    fn report_is_ready_when_required_tools_and_storage_are_healthy() {
        let tools = vec![
            ToolCheck {
                name: "dnsx".to_string(),
                requirement: ToolRequirement::Required,
                purpose: "DNS".to_string(),
                status: ToolStatus::Available {
                    version: Some("v1.2.1".to_string()),
                },
            },
            ToolCheck {
                name: "asnmap".to_string(),
                requirement: ToolRequirement::Optional,
                purpose: "ASN".to_string(),
                status: ToolStatus::Missing,
            },
        ];

        let report = build_report(healthy_storage(), tools);
        assert!(report.ready);
    }

    #[test]
    fn report_is_not_ready_when_required_tool_is_missing() {
        let tools = vec![ToolCheck {
            name: "httpx".to_string(),
            requirement: ToolRequirement::Required,
            purpose: "HTTP".to_string(),
            status: ToolStatus::Missing,
        }];

        let report = build_report(healthy_storage(), tools);
        assert!(!report.ready);
    }

    #[test]
    fn report_is_not_ready_when_storage_has_error() {
        let mut storage = healthy_storage();
        storage.error = Some("corrupt database".to_string());
        let report = build_report(storage, vec![]);
        assert!(!report.ready);
    }

    #[test]
    fn extract_version_line_falls_back_to_stderr() {
        assert_eq!(
            extract_version_line(b"", b"\n  Current Version: v1.3.0\nextra\n"),
            Some("Current Version: v1.3.0".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_failing_binary_reports_error_not_available() {
        let check = probe_tool("false", &[], ToolRequirement::Required, "Failing tool");
        assert!(matches!(check.status, ToolStatus::Error { .. }));
    }
}
