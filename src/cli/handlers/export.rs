use std::process;
use std::sync::Arc;

use chrono::Utc;

use crate::app::export::{render_targets_jsonl, render_targets_urls, TargetExportFormat};
use crate::exit_codes::{EXIT_INVALID_ARGUMENT, EXIT_STORAGE_ERROR, EXIT_SUCCESS};
use crate::storage::StorageEngine;

/// Export targets using Balebos's versioned JSONL contract (ADR 0010) or a
/// plain URL list for direct piping into downstream tools (e.g. `nzw check`).
pub fn cmd_export_targets(
    format_raw: &str,
    live_only: bool,
    output: Option<&str>,
    storage: &Arc<dyn StorageEngine>,
    ignore_patterns: &[String],
) {
    let Some(format) = TargetExportFormat::parse(format_raw) else {
        eprintln!("Unsupported export format '{format_raw}'. Expected one of: jsonl, urls");
        process::exit(EXIT_INVALID_ARGUMENT);
    };

    let records = match storage.read_all_records() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to read Balebos storage: {e}");
            process::exit(EXIT_STORAGE_ERROR);
        }
    };

    let rendered = match format {
        TargetExportFormat::Jsonl => {
            match render_targets_jsonl(&records, ignore_patterns, live_only, Utc::now()) {
                Ok(out) => out,
                Err(e) => {
                    eprintln!("Failed to render JSONL target export: {e}");
                    process::exit(EXIT_STORAGE_ERROR);
                }
            }
        }
        TargetExportFormat::Urls => render_targets_urls(&records, ignore_patterns),
    };

    if let Some(path) = output {
        if let Err(e) = std::fs::write(path, &rendered) {
            eprintln!("Failed to write export to '{path}': {e}");
            process::exit(EXIT_STORAGE_ERROR);
        }
        println!("Export written to {path}");
    } else {
        print!("{rendered}");
    }

    process::exit(EXIT_SUCCESS);
}
