use std::process;
use std::sync::Arc;

use crate::app::doctor::{run_doctor, ToolRequirement, ToolStatus};
use crate::exit_codes::{EXIT_EXTERNAL_TOOL_ERROR, EXIT_STORAGE_ERROR, EXIT_SUCCESS};
use crate::storage::StorageEngine;

/// Run local environment diagnostics and print either human-readable or JSON
/// output. Exits non-zero when storage fails or a required external scanner
/// binary is unavailable.
pub fn cmd_doctor(data_dir: &str, json: bool, storage: &Arc<dyn StorageEngine>) {
    let report = run_doctor(data_dir, storage);

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(err) => {
                eprintln!("Failed to serialise doctor report: {err}");
                process::exit(EXIT_STORAGE_ERROR);
            }
        }
    } else {
        println!("Balebos Doctor (v{})", report.balebos_version);
        println!("==============================");
        println!(
            "Optional feature parquet-archive: {}",
            if report.parquet_archive_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!();

        println!("Storage:");
        if let Some(err) = &report.storage.error {
            println!("  [FAIL] {} ({})", report.storage.path, err);
        } else {
            println!(
                "  [OK]   {} ({} bytes, {} records, {} quarantined)",
                report.storage.path,
                report.storage.size_bytes,
                report.storage.total_records,
                report.storage.quarantined_records
            );
        }
        println!();

        println!("External tools:");
        for tool in &report.tools {
            let req = match tool.requirement {
                ToolRequirement::Required => "required",
                ToolRequirement::Optional => "optional",
            };
            match &tool.status {
                ToolStatus::Available { version } => {
                    let ver = version.as_deref().unwrap_or("available");
                    println!(
                        "  [OK]   {:<10} ({req}) — {} [{}]",
                        tool.name, tool.purpose, ver
                    );
                }
                ToolStatus::Missing => {
                    let tag = if tool.requirement == ToolRequirement::Required {
                        "FAIL"
                    } else {
                        "WARN"
                    };
                    println!(
                        "  [{tag}] {:<10} ({req}) — {} [not on PATH]",
                        tool.name, tool.purpose
                    );
                }
                ToolStatus::Error { detail } => {
                    let tag = if tool.requirement == ToolRequirement::Required {
                        "FAIL"
                    } else {
                        "WARN"
                    };
                    println!(
                        "  [{tag}] {:<10} ({req}) — {} [error: {detail}]",
                        tool.name, tool.purpose
                    );
                }
            }
        }
        println!();

        if report.ready {
            println!("Status: READY");
        } else {
            println!("Status: NOT READY (missing required tools or storage error)");
        }
    }

    if report.storage.error.is_some() {
        process::exit(EXIT_STORAGE_ERROR);
    }
    if !report.ready {
        process::exit(EXIT_EXTERNAL_TOOL_ERROR);
    }
    process::exit(EXIT_SUCCESS);
}
