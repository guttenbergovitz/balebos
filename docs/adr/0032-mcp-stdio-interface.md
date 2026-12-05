# 0032 — Local-first read-only MCP stdio interface

**Status:** Accepted

## Context

Operators increasingly inspect infrastructure state through AI coding and
operations clients (such as Claude Desktop, Cursor, Codex and Antigravity)
using the Model Context Protocol (MCP). Without a native structured interface,
agents either scrape human-oriented CLI output (losing coverage and uncertainty
semantics) or run ad-hoc commands that bypass Balebos's persisted evidence.

At the same time, Balebos is strictly local-first (ADR 0001), avoids
unnecessary dependencies and async runtime bloat (ADR 0017), and enforces
shared application services across operator interfaces (ADR 0006).

## Decision

Balebos exposes a local-first **MCP server over stdio** (`balebos mcp`) using
newline-delimited JSON-RPC 2.0 on standard input/output (protocol version
`2024-11-05`), implemented directly over `serde_json` with zero additional
dependencies or network listeners.

Key invariants:

1. **Read-only by default.** `balebos mcp` reads persisted SQLite records and
   local environment health only; it never mutates storage, never invokes
   active network probes, and never opens a network socket.
2. **Thin interface layer.** `src/mcp/` delegates all queries to shared
   application services (`app::drift`, `app::relationships`, `app::doctor`,
   `storage`) and contains no independent business rules (ADR 0006).
3. **Epistemic honesty preserved.** Every tool response preserves scan
   completeness (`scan_complete`), quarantine counts, timestamps, sources and
   uncertainty metadata so AI clients never conflate incomplete or failed scans
   with healthy infrastructure (ADR 0005).
4. **Structured JSON payloads.** Tool results return valid JSON inside MCP
   `content` items, and read-only resources (`balebos://summary`,
   `balebos://findings/open`, `balebos://drift/latest`) provide direct context
   reads.

## Consequences

- Any MCP-compatible desktop or CLI client can query Balebos inventory, open
  findings, drift, infrastructure relationships, network services and local
  environment health by spawning `balebos --data-dir <dir> mcp`.
- No daemon, HTTP server, authentication layer or async runtime is introduced.
- Any future active-probing MCP tools must require an explicit opt-in flag and
  pass through the existing scope and SSRF guards (ADR 0031).
