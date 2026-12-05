//! Local-first read-only Model Context Protocol (MCP) server over stdio
//! (ADR 0032).
//!
//! Speaks newline-delimited JSON-RPC 2.0 (MCP protocol version `2024-11-05`)
//! over `stdin`/`stdout`. All queries delegate directly to shared application
//! services (`app::drift`, `app::relationships`, `app::doctor`, `storage`) and
//! never mutate storage or perform active network probing.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, Write};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::app::doctor::run_doctor;
use crate::app::drift::drift_report;
use crate::app::finding::{Finding, FindingEventType, FindingSeverity};
use crate::app::relationships::{explain_connection, related_entities};
use crate::app::snapshot;
use crate::domain::normalize::normalize_fqdn;
use crate::error::Result;
use crate::inventory::ItemType;
use crate::storage::reader::Records;
use crate::storage::StorageEngine;

const PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Serve MCP JSON-RPC requests line-by-line from `reader` to `writer` until
/// EOF. Notifications (requests without an `id`) receive no response.
pub fn serve_stdio<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    data_dir: &str,
    storage: &Arc<dyn StorageEngine>,
) -> Result<()> {
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_request(req, data_dir, storage),
            Err(err) => Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp).map_err(crate::error::StorageError::from)?;
            writeln!(writer, "{encoded}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn handle_request(
    req: JsonRpcRequest,
    data_dir: &str,
    storage: &Arc<dyn StorageEngine>,
) -> Option<JsonRpcResponse> {
    // JSON-RPC notifications omit `id` and expect no reply.
    let id = req.id?;

    let resp = match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "resources": {}
                },
                "serverInfo": {
                    "name": "balebos",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tool_call(id, &req.params, data_dir, storage),
        "resources/list" => JsonRpcResponse::ok(id, json!({ "resources": resource_definitions() })),
        "resources/read" => handle_resource_read(id, &req.params, storage),
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };

    Some(resp)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "balebos_summary",
            "description": "Return high-level Balebos inventory counts, open findings by severity, latest scan coverage completeness, and quarantined record count.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_inventory_list",
            "description": "List known domains and subdomains from the local SQLite store with optional substring filter and result cap.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Optional case-insensitive substring filter on host name." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum number of assets to return (default 100)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_asset_show",
            "description": "Return persisted evidence for a single target: latest DNS, HTTP/TLS, hosting attribution, domain registration, tags, open findings, and direct relationships.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Domain or FQDN to inspect (e.g. api.example.com)." }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_findings_list",
            "description": "List persisted Balebos findings filtered by lifecycle status and severity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["open", "acknowledged", "resolved", "all"], "description": "Lifecycle filter (default: open)." },
                    "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"], "description": "Optional exact severity filter." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum findings to return (default 100)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_drift_report",
            "description": "Compute infrastructure drift over a time window together with per-finding evidence and scan completeness status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "within_hours": { "type": "integer", "minimum": 1, "description": "Lookback window in hours (default 24)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_related",
            "description": "Return direct observed relationships and shared-infrastructure clues for an entity (domain, FQDN, IP, ASN, certificate).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Entity identifier to query." }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_explain",
            "description": "Explain direct edges and shared-infrastructure paths between two entities with supporting evidence and uncertainty.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entity_a": { "type": "string", "description": "First entity identifier." },
                    "entity_b": { "type": "string", "description": "Second entity identifier." }
                },
                "required": ["entity_a", "entity_b"],
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_services_list",
            "description": "List persisted external network service observations with protocol verification status and uncertainty.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional IP/host substring filter." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum services to return (default 100)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "balebos_doctor",
            "description": "Report local external scanner binary availability and SQLite operational store health without network access.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "balebos://summary",
            "name": "Balebos Inventory Summary",
            "description": "High-level inventory counts, open findings by severity, and latest scan coverage.",
            "mimeType": "application/json"
        },
        {
            "uri": "balebos://findings/open",
            "name": "Open Findings",
            "description": "All currently open Balebos findings.",
            "mimeType": "application/json"
        },
        {
            "uri": "balebos://drift/latest",
            "name": "Latest 24h Drift Report",
            "description": "Infrastructure drift findings over the last 24 hours with scan completeness.",
            "mimeType": "application/json"
        }
    ])
}

fn tool_ok(id: Value, payload: &Value) -> JsonRpcResponse {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    JsonRpcResponse::ok(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
    )
}

fn tool_error(id: Value, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse::ok(
        id,
        json!({
            "content": [{ "type": "text", "text": message.into() }],
            "isError": true
        }),
    )
}

fn parse_limit(args: &Value) -> usize {
    args.get("limit")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, MAX_LIMIT))
        .unwrap_or(DEFAULT_LIMIT)
}

fn handle_tool_call(
    id: Value,
    params: &Value,
    data_dir: &str,
    storage: &Arc<dyn StorageEngine>,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "Missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if name == "balebos_doctor" {
        let report = run_doctor(data_dir, storage);
        return match serde_json::to_value(report) {
            Ok(v) => tool_ok(id, &v),
            Err(e) => tool_error(id, format!("Serialisation error: {e}")),
        };
    }

    if name == "balebos_inventory_list" {
        let records = match storage.read_records_by_types(&["domain", "subdomain"]) {
            Ok(r) => r,
            Err(e) => return tool_error(id, format!("Failed to read Balebos storage: {e}")),
        };
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let limit = parse_limit(&args);
        return tool_ok(id, &build_inventory_list(&records, query.as_deref(), limit));
    }

    if name == "balebos_findings_list" {
        let records = match storage.read_records_by_types(&["finding", "finding_event"]) {
            Ok(r) => r,
            Err(e) => return tool_error(id, format!("Failed to read Balebos storage: {e}")),
        };
        let status = args.get("status").and_then(Value::as_str).unwrap_or("open");
        let severity = args.get("severity").and_then(Value::as_str);
        let limit = parse_limit(&args);
        return tool_ok(id, &build_findings_list(&records, status, severity, limit));
    }

    if name == "balebos_services_list" {
        let records = match storage.read_records_by_types(&["network_service"]) {
            Ok(r) => r,
            Err(e) => return tool_error(id, format!("Failed to read Balebos storage: {e}")),
        };
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let limit = parse_limit(&args);
        let filtered: Vec<_> = records
            .service_observations
            .iter()
            .filter(|svc| match &target {
                Some(q) => {
                    svc.host_ip
                        .as_deref()
                        .is_some_and(|ip| ip.to_ascii_lowercase().contains(q))
                        || svc.endpoint.host_or_ip.to_ascii_lowercase().contains(q)
                        || svc
                            .associated_hosts
                            .iter()
                            .any(|h| h.to_ascii_lowercase().contains(q))
                }
                None => true,
            })
            .take(limit)
            .collect();
        return tool_ok(
            id,
            &json!({
                "total_matching": filtered.len(),
                "services": filtered
            }),
        );
    }

    let records = match storage.read_all_records() {
        Ok(r) => r,
        Err(e) => return tool_error(id, format!("Failed to read Balebos storage: {e}")),
    };

    match name {
        "balebos_summary" => tool_ok(id, &build_summary(&records)),
        "balebos_inventory_list" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let limit = parse_limit(&args);
            tool_ok(id, &build_inventory_list(&records, query.as_deref(), limit))
        }
        "balebos_asset_show" => {
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return JsonRpcResponse::err(id, -32602, "Missing required argument: target");
            };
            tool_ok(id, &build_asset_show(&records, target))
        }
        "balebos_findings_list" => {
            let status = args.get("status").and_then(Value::as_str).unwrap_or("open");
            let severity = args.get("severity").and_then(Value::as_str);
            let limit = parse_limit(&args);
            tool_ok(id, &build_findings_list(&records, status, severity, limit))
        }
        "balebos_drift_report" => {
            let within_hours = args
                .get("within_hours")
                .and_then(Value::as_u64)
                .filter(|&h| h > 0)
                .unwrap_or(24);
            tool_ok(id, &build_drift_payload(&records, within_hours))
        }
        "balebos_related" => {
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return JsonRpcResponse::err(id, -32602, "Missing required argument: target");
            };
            let report = related_entities(&records, target);
            match serde_json::to_value(report) {
                Ok(v) => tool_ok(id, &v),
                Err(e) => tool_error(id, format!("Serialisation error: {e}")),
            }
        }
        "balebos_explain" => {
            let Some(entity_a) = args.get("entity_a").and_then(Value::as_str) else {
                return JsonRpcResponse::err(id, -32602, "Missing required argument: entity_a");
            };
            let Some(entity_b) = args.get("entity_b").and_then(Value::as_str) else {
                return JsonRpcResponse::err(id, -32602, "Missing required argument: entity_b");
            };
            let report = explain_connection(&records, entity_a, entity_b);
            match serde_json::to_value(report) {
                Ok(v) => tool_ok(id, &v),
                Err(e) => tool_error(id, format!("Serialisation error: {e}")),
            }
        }
        "balebos_services_list" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let limit = parse_limit(&args);
            let filtered: Vec<_> = records
                .service_observations
                .iter()
                .filter(|svc| match &target {
                    Some(q) => {
                        svc.host_ip
                            .as_deref()
                            .is_some_and(|ip| ip.to_ascii_lowercase().contains(q))
                            || svc.endpoint.host_or_ip.to_ascii_lowercase().contains(q)
                            || svc
                                .associated_hosts
                                .iter()
                                .any(|h| h.to_ascii_lowercase().contains(q))
                    }
                    None => true,
                })
                .take(limit)
                .collect();
            tool_ok(
                id,
                &json!({
                    "total_matching": filtered.len(),
                    "services": filtered
                }),
            )
        }
        unknown => JsonRpcResponse::err(id, -32601, format!("Unknown tool: {unknown}")),
    }
}

fn handle_resource_read(
    id: Value,
    params: &Value,
    storage: &Arc<dyn StorageEngine>,
) -> JsonRpcResponse {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "Missing resource uri");
    };

    let records = match storage.read_all_records() {
        Ok(r) => r,
        Err(e) => return JsonRpcResponse::err(id, -32603, format!("Storage error: {e}")),
    };

    let payload = match uri {
        "balebos://summary" => build_summary(&records),
        "balebos://findings/open" => build_findings_list(&records, "open", None, MAX_LIMIT),
        "balebos://drift/latest" => build_drift_payload(&records, 24),
        other => {
            return JsonRpcResponse::err(id, -32602, format!("Unknown resource URI: {other}"));
        }
    };

    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    JsonRpcResponse::ok(
        id,
        json!({
            "contents": [{
                "uri": uri,
                "mimeType": "application/json",
                "text": text
            }]
        }),
    )
}

fn open_findings(records: &Records) -> Vec<&Finding> {
    let resolved_ids: HashSet<&String> = records
        .finding_events
        .iter()
        .filter(|e| e.event_type == FindingEventType::Resolved)
        .map(|e| &e.finding_id)
        .collect();
    records
        .findings
        .iter()
        .filter(|f| !resolved_ids.contains(&f.id))
        .collect()
}

fn build_summary(records: &Records) -> Value {
    let mut domains = BTreeSet::new();
    let mut subdomains = BTreeSet::new();
    for item in &records.items {
        let norm = normalize_fqdn(&item.name);
        if norm.is_empty() {
            continue;
        }
        match item.item_type {
            ItemType::Domain => {
                domains.insert(norm);
            }
            ItemType::Subdomain => {
                subdomains.insert(norm);
            }
            _ => {}
        }
    }

    let open = open_findings(records);
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for f in &open {
        *by_severity
            .entry(f.severity.to_string().to_ascii_lowercase())
            .or_insert(0) += 1;
    }

    let latest_scan = records.scan_reports.last().map(|r| {
        json!({
            "scan_id": r.scan_id,
            "started_at": r.started_at,
            "finished_at": r.finished_at,
            "complete": snapshot::latest_scan_is_complete(records),
            "planned_targets": r.planned_targets.len()
        })
    });

    json!({
        "domains": domains.len(),
        "subdomains": subdomains.len(),
        "dns_observations": records.dns_observations.len(),
        "http_observations": records.http_observations.len(),
        "service_observations": records.service_observations.len(),
        "open_findings": open.len(),
        "open_findings_by_severity": by_severity,
        "quarantined_records": records.skipped.len(),
        "latest_scan": latest_scan
    })
}

fn build_inventory_list(records: &Records, query: Option<&str>, limit: usize) -> Value {
    let mut unique: BTreeMap<String, &str> = BTreeMap::new();
    for item in &records.items {
        let norm = normalize_fqdn(&item.name);
        if norm.is_empty() {
            continue;
        }
        let kind = match item.item_type {
            ItemType::Domain => "domain",
            ItemType::Subdomain => "subdomain",
            _ => continue,
        };
        unique.entry(norm).or_insert(kind);
    }

    let assets: Vec<Value> = unique
        .into_iter()
        .filter(|(name, _)| match query {
            Some(q) => name.contains(q),
            None => true,
        })
        .take(limit)
        .map(|(name, kind)| json!({ "name": name, "kind": kind }))
        .collect();

    json!({
        "count": assets.len(),
        "assets": assets
    })
}

fn build_asset_show(records: &Records, target: &str) -> Value {
    let norm = normalize_fqdn(target);

    let latest_dns = records
        .dns_observations
        .iter()
        .filter(|d| normalize_fqdn(&d.target) == norm)
        .max_by_key(|d| d.checked_at);

    let latest_http = records
        .http_observations
        .iter()
        .filter(|h| normalize_fqdn(&h.target) == norm)
        .max_by_key(|h| h.checked_at);

    let latest_hosting = records
        .hosting_observations
        .iter()
        .filter(|h| normalize_fqdn(&h.target) == norm)
        .max_by_key(|h| h.checked_at);

    let latest_registration = records
        .domain_registrations
        .iter()
        .filter(|r| normalize_fqdn(&r.domain) == norm)
        .max_by_key(|r| r.created_at);

    let tags: BTreeSet<&str> = records
        .asset_tags
        .iter()
        .filter(|t| normalize_fqdn(&t.asset_name) == norm)
        .map(|t| t.tag.as_str())
        .collect();

    let metadata_map = crate::domain::project_asset_metadata(&records.asset_metadata);
    let metadata = metadata_map.get(&norm);

    let open: Vec<&Finding> = open_findings(records)
        .into_iter()
        .filter(|f| normalize_fqdn(&f.target) == norm)
        .collect();

    let related = related_entities(records, &norm);

    json!({
        "target": norm,
        "latest_dns": latest_dns,
        "latest_http": latest_http,
        "latest_hosting": latest_hosting,
        "latest_registration": latest_registration,
        "metadata": metadata,
        "tags": tags,
        "open_findings": open,
        "relationships": related
    })
}

fn parse_severity(raw: &str) -> Option<FindingSeverity> {
    match raw.to_ascii_lowercase().as_str() {
        "info" => Some(FindingSeverity::Info),
        "low" => Some(FindingSeverity::Low),
        "medium" => Some(FindingSeverity::Medium),
        "high" => Some(FindingSeverity::High),
        "critical" => Some(FindingSeverity::Critical),
        _ => None,
    }
}

fn build_findings_list(
    records: &Records,
    status: &str,
    severity: Option<&str>,
    limit: usize,
) -> Value {
    let resolved_ids: HashSet<&String> = records
        .finding_events
        .iter()
        .filter(|e| e.event_type == FindingEventType::Resolved)
        .map(|e| &e.finding_id)
        .collect();
    let ack_ids: HashSet<&String> = records
        .finding_events
        .iter()
        .filter(|e| e.event_type == FindingEventType::Acknowledged)
        .map(|e| &e.finding_id)
        .collect();

    let sev_filter = severity.and_then(parse_severity);

    let findings: Vec<&Finding> = records
        .findings
        .iter()
        .filter(|f| match status {
            "open" => !resolved_ids.contains(&f.id),
            "acknowledged" => ack_ids.contains(&f.id) && !resolved_ids.contains(&f.id),
            "resolved" => resolved_ids.contains(&f.id),
            _ => true,
        })
        .filter(|f| sev_filter.is_none_or(|s| f.severity == s))
        .take(limit)
        .collect();

    json!({
        "status_filter": status,
        "count": findings.len(),
        "findings": findings
    })
}

fn build_drift_payload(records: &Records, within_hours: u64) -> Value {
    let (findings, evidence, complete) = drift_report(records, within_hours);
    let items: Vec<Value> = findings
        .into_iter()
        .zip(evidence)
        .map(|(finding, ev)| {
            json!({
                "finding": finding,
                "evidence": ev
            })
        })
        .collect();

    json!({
        "within_hours": within_hours,
        "scan_complete": complete,
        "count": items.len(),
        "items": items
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::finding::FindingCategory;
    use crate::inventory::InventoryItem;
    use crate::storage::{SqliteStorage, StorageEngineExt};
    use std::io::Cursor;

    fn temp_storage() -> (String, Arc<dyn StorageEngine>) {
        let dir = std::env::temp_dir().join(format!("balebos_mcp_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("balebos.db");
        let storage: Arc<dyn StorageEngine> =
            Arc::new(SqliteStorage::new(db.to_str().unwrap()).unwrap());
        (dir.to_str().unwrap().to_string(), storage)
    }

    fn run_session(
        input_lines: &[&str],
        data_dir: &str,
        storage: &Arc<dyn StorageEngine>,
    ) -> Vec<Value> {
        let payload = format!("{}\n", input_lines.join("\n"));
        let reader = Cursor::new(payload.into_bytes());
        let mut out = Vec::new();
        serve_stdio(reader, &mut out, data_dir, storage).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect()
    }

    #[test]
    fn handshake_lists_tools_and_resources_and_ignores_notifications() {
        let (dir, storage) = temp_storage();
        let responses = run_session(
            &[
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
            ],
            &dir,
            &storage,
        );

        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "balebos");

        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "balebos_summary"));
        assert!(tools.iter().any(|t| t["name"] == "balebos_drift_report"));
        assert!(tools.iter().any(|t| t["name"] == "balebos_doctor"));

        let resources = responses[2]["result"]["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summary_and_findings_tools_return_persisted_evidence() {
        let (dir, storage) = temp_storage();
        let domain = crate::domain::Domain::new("example.com");
        let item = InventoryItem::from_domain(&domain, "cli", None);
        storage.save(&item).unwrap();
        let finding = Finding::new(
            FindingSeverity::High,
            FindingCategory::Security,
            "dangling_cname_candidate",
            "docs.example.com",
            "Dangling CNAME candidate",
        );
        storage.save(&finding).unwrap();

        let responses = run_session(
            &[
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"balebos_summary","arguments":{}}}"#,
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"balebos_findings_list","arguments":{"severity":"high"}}}"#,
                r#"{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"balebos://summary"}}"#,
            ],
            &dir,
            &storage,
        );

        assert_eq!(responses.len(), 3);
        let summary_text = responses[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let summary: Value = serde_json::from_str(summary_text).unwrap();
        assert_eq!(summary["domains"], 1);
        assert_eq!(summary["open_findings"], 1);
        assert_eq!(summary["open_findings_by_severity"]["high"], 1);

        let findings_text = responses[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let findings: Value = serde_json::from_str(findings_text).unwrap();
        assert_eq!(findings["count"], 1);
        assert_eq!(
            findings["findings"][0]["check_name"],
            "dangling_cname_candidate"
        );

        let res_text = responses[2]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap();
        let res_summary: Value = serde_json::from_str(res_text).unwrap();
        assert_eq!(res_summary["domains"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_json_and_unknown_methods_return_jsonrpc_errors() {
        let (dir, storage) = temp_storage();
        let responses = run_session(
            &[
                "{not-json",
                r#"{"jsonrpc":"2.0","id":99,"method":"nonexistent/method"}"#,
            ],
            &dir,
            &storage,
        );

        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert_eq!(responses[1]["error"]["code"], -32601);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
