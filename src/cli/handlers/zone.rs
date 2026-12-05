use std::collections::BTreeSet;
use std::process;
use std::sync::Arc;

use crate::app::zone_import::{parse_zone, reconcile_zone, ZoneFormat};
use crate::domain::normalize::normalize_fqdn;
use crate::domain::Domain;
use crate::exit_codes::{EXIT_INVALID_ARGUMENT, EXIT_STORAGE_ERROR, EXIT_SUCCESS};
use crate::inventory::InventoryItem;
use crate::storage::{StorageEngine, StorageEngineExt};

/// Parse a first-party DNS zone file, reconcile it against persisted Balebos
/// observations, optionally save newly declared hosts to inventory, and print
/// a human-readable or JSON report.
pub fn cmd_import_zone(
    format_raw: &str,
    input_path: &str,
    origin: Option<&str>,
    save: bool,
    json: bool,
    storage: &Arc<dyn StorageEngine>,
) {
    let Some(format) = ZoneFormat::parse(format_raw) else {
        eprintln!(
            "Unsupported zone format '{format_raw}'. Expected one of: bind, cloudflare, route53, terraform"
        );
        process::exit(EXIT_INVALID_ARGUMENT);
    };

    let content = match std::fs::read_to_string(input_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read zone file '{input_path}': {e}");
            process::exit(EXIT_STORAGE_ERROR);
        }
    };

    let parsed = match parse_zone(format, &content, origin) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to parse zone file: {e}");
            process::exit(EXIT_INVALID_ARGUMENT);
        }
    };

    let records = match storage.read_all_records() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to read Balebos storage: {e}");
            process::exit(EXIT_STORAGE_ERROR);
        }
    };

    let report = reconcile_zone(&parsed, &records, origin);

    let mut saved_count = 0usize;
    if save {
        let existing: BTreeSet<String> = records
            .items
            .iter()
            .map(|i| normalize_fqdn(&i.name))
            .collect();
        let source = format!("zone_import:{}", format.as_str());
        let mut new_items = Vec::new();
        for host in report
            .declared_not_yet_probed
            .iter()
            .chain(report.declared_dead_hosts.iter())
            .chain(report.matched_hosts.iter())
        {
            if !existing.contains(host) {
                let dom = Domain::new(host);
                new_items.push(InventoryItem::from_domain(&dom, &source, None));
            }
        }
        saved_count = new_items.len();
        if !new_items.is_empty() {
            if let Err(e) = storage.save_batch(&new_items) {
                eprintln!("Failed to persist imported hosts: {e}");
                process::exit(EXIT_STORAGE_ERROR);
            }
            let _ = storage.flush();
        }
    }

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(e) => {
                eprintln!("Failed to serialise reconciliation report: {e}");
                process::exit(EXIT_STORAGE_ERROR);
            }
        }
        process::exit(EXIT_SUCCESS);
    }

    println!("Zone Reconciliation ({})", format.as_str());
    println!("============================");
    println!("Zone apexes:            {}", report.zone_apexes.join(", "));
    println!("Declared records:       {}", report.declared_records_total);
    println!("Declared hosts:         {}", report.declared_hosts_total);
    if report.skipped_lines > 0 {
        println!("Skipped lines:          {}", report.skipped_lines);
    }
    println!("Matched hosts:          {}", report.matched_hosts.len());
    println!("Shadow IT (undeclared): {}", report.shadow_it_hosts.len());
    println!("Value mismatches:       {}", report.value_mismatches.len());
    println!(
        "Declared dead:          {}",
        report.declared_dead_hosts.len()
    );
    println!(
        "Not yet probed:         {}",
        report.declared_not_yet_probed.len()
    );
    if save {
        println!("Saved new hosts:        {saved_count}");
    }

    if !report.shadow_it_hosts.is_empty() {
        println!("\nShadow IT (observed in Balebos, absent from zone):");
        for h in &report.shadow_it_hosts {
            println!("  ! {h}");
        }
    }
    if !report.value_mismatches.is_empty() {
        println!("\nDNS Value Mismatches (declared vs observed):");
        for m in &report.value_mismatches {
            println!(
                "  ~ {} (declared: {} | observed: {})",
                m.host,
                m.declared.join(", "),
                m.observed.join(", ")
            );
        }
    }
    if !report.declared_dead_hosts.is_empty() {
        println!("\nDeclared Dead (in zone, observed with no A/AAAA or DNS error):");
        for h in &report.declared_dead_hosts {
            println!("  x {h}");
        }
    }
    if !report.declared_not_yet_probed.is_empty() {
        println!("\nDeclared Not Yet Probed (run `balebos probe dns` to verify):");
        for h in report.declared_not_yet_probed.iter().take(25) {
            println!("  ? {h}");
        }
        if report.declared_not_yet_probed.len() > 25 {
            println!("  … and {} more", report.declared_not_yet_probed.len() - 25);
        }
    }

    process::exit(EXIT_SUCCESS);
}
