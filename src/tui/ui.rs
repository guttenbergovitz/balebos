//! Main UI rendering module.
//!
//! This module handles the overall layout and delegates tab-specific
//! rendering to the `tabs` submodules.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Tabs},
    Frame,
};

use crate::tui::app::{App, ExportFormat, InputMode, Tab};
use crate::tui::tabs::{draw_drift, draw_findings, draw_inventory, draw_overview, draw_runs};

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

pub fn draw(f: &mut Frame, app: &mut App) {
    // Clear old status messages
    app.clear_old_status();

    let show_filter = app.input_mode == InputMode::Filtering
        || !app.filter.is_empty()
        || app.inventory.hide_external_redirects
        || app.inventory.filter_tag.is_some();

    // Build constraints dynamically
    let mut constraints = vec![
        Constraint::Length(3), // Header/Stats
        Constraint::Length(3), // Tab bar
    ];

    if show_filter {
        constraints.push(Constraint::Length(3)); // Filter Bar
    }

    constraints.push(Constraint::Min(10)); // Main View (flexible)
    constraints.push(Constraint::Length(3)); // Status Bar (always visible - increased for better visibility)
    constraints.push(Constraint::Length(3)); // Footer/Help

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(f.area());

    let mut idx = 0;
    draw_header(f, app, chunks[idx]);
    idx += 1;
    draw_tab_bar(f, app, chunks[idx]);
    idx += 1;

    if show_filter {
        draw_filter_bar(f, app, chunks[idx]);
        idx += 1;
    }

    draw_main_content(f, app, chunks[idx]);
    idx += 1;
    draw_status_bar(f, app, chunks[idx]); // Always show status bar
    idx += 1;
    draw_footer(f, app, chunks[idx]);

    // Modal overlays
    if app.input_mode == InputMode::Editing {
        draw_input_modal(f, app);
    }
    if app.input_mode == InputMode::TagFilterSelecting {
        draw_tag_filter_select_modal(f, app);
    }
    if app.input_mode == InputMode::TagSelecting {
        draw_tag_select_modal(f, app);
    }
    if app.input_mode == InputMode::TagAdding {
        draw_tag_add_modal(f, app);
    }
    if app.input_mode == InputMode::TagRemovingSelecting {
        draw_tag_remove_select_modal(f, app);
    }
    if app.input_mode == InputMode::TagRemoving {
        draw_tag_remove_modal(f, app);
    }
    if app.input_mode == InputMode::AssetDetails {
        draw_asset_details_modal(f, app);
    }
    if app.input_mode == InputMode::LifecycleEditing {
        draw_lifecycle_edit_modal(f, app);
    }
    if app.input_mode == InputMode::ResetFilters {
        draw_reset_filters_modal(f, app);
    }
    if app.input_mode == InputMode::ExportData {
        draw_export_data_modal(f, app);
    }
    if app.input_mode == InputMode::ImportData {
        draw_import_data_modal(f, app);
    }
    if app.input_mode == InputMode::Help {
        draw_help_modal(f);
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let stats = &app.model.stats;
    let is_scanning = *app.is_scanning.lock().unwrap_or_else(|p| p.into_inner());

    let scanning_span = if is_scanning {
        Span::styled(
            " ⟳ SCANNING… (c: cancel) ",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let coverage_span = match app.coverage_complete {
        Some(true) => Span::styled(" Coverage: complete ", Style::default().fg(Color::Green)),
        Some(false) => Span::styled(" Coverage: incomplete ", Style::default().fg(Color::Yellow)),
        None => Span::styled(" Coverage: no scan ", Style::default().fg(Color::DarkGray)),
    };

    let storage_name = app.storage.name();
    let text = vec![Line::from(vec![
        Span::styled(
            format!(" Storage: {} ", storage_name),
            Style::default()
                .bg(if storage_name == "DuckDB" {
                    Color::Blue
                } else {
                    Color::DarkGray
                })
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | "),
        Span::styled(
            format!(" Balebos v{} ", env!("CARGO_PKG_VERSION")),
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Cyan),
        ),
        Span::raw(" | "),
        Span::styled(
            format!(" Assets: {} ", stats.total),
            Style::default().fg(Color::White),
        ),
        Span::styled(
            format!(" Alive: {} ", stats.alive),
            Style::default().fg(Color::Green),
        ),
        Span::styled(
            format!(" HTTP Errors: {} ", stats.http_errors),
            Style::default().fg(Color::Red),
        ),
        Span::styled(
            format!(" DNS Issues: {} ", stats.dns_issues),
            Style::default().fg(Color::Yellow),
        ),
        coverage_span,
        scanning_span,
    ])];

    let header =
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(" Overview "));
    f.render_widget(header, area);
}

// ---------------------------------------------------------------------------
// Tab bar
// ---------------------------------------------------------------------------

fn draw_tab_bar(f: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::all()
        .iter()
        .enumerate()
        .map(|(i, tab)| {
            let num = format!("[{}] ", i + 1);
            let style = if *tab == app.active_tab {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(vec![
                Span::styled(num, style),
                Span::styled(tab.title(), style),
            ])
        })
        .collect();

    let selected = match app.active_tab {
        Tab::Overview => 0,
        Tab::Runs => 1,
        Tab::Inventory => 2,
        Tab::Drift => 3,
        Tab::Findings => 4,
    };

    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(" Tabs "))
        .select(selected)
        .style(Style::default())
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
        .divider(" | ");

    f.render_widget(tabs, area);
}

// ---------------------------------------------------------------------------
// Filter bar (only for Inventory tab currently)
// ---------------------------------------------------------------------------

fn draw_filter_bar(f: &mut Frame, app: &App, area: Rect) {
    let mut spans = Vec::new();

    if !app.filter.is_empty() || app.input_mode == InputMode::Filtering {
        let style = if app.input_mode == InputMode::Filtering {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::DarkGray)
        };

        let filter_text = if app.filter.is_empty() && app.input_mode == InputMode::Filtering {
            "Type to filter...".to_string()
        } else {
            app.filter.clone()
        };

        spans.push(Span::styled(format!(" SEARCH: /{} ", filter_text), style));
    }

    if app.inventory.hide_external_redirects {
        spans.push(Span::styled(
            " [EXT REDIRECTS HIDDEN] ",
            Style::default()
                .fg(Color::Indexed(208))
                .add_modifier(Modifier::BOLD),
        ));
    }

    let p = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Active Filters "),
    );
    f.render_widget(p, area);
}

// ---------------------------------------------------------------------------
// Main content (delegates to tab modules)
// ---------------------------------------------------------------------------

fn draw_main_content(f: &mut Frame, app: &mut App, area: Rect) {
    match app.active_tab {
        Tab::Overview => draw_overview(f, app, area),
        Tab::Runs => draw_runs(f, app, area),
        Tab::Inventory => draw_inventory(f, app, area),
        Tab::Drift => draw_drift(f, app, area),
        Tab::Findings => draw_findings(f, app, area),
    }
}

// ---------------------------------------------------------------------------
// Status bar (for messages/toasts)
// ---------------------------------------------------------------------------

fn draw_status_bar(f: &mut Frame, app: &App, area: Rect) {
    use crate::tui::quotes::get_random_quote;

    let scan_status_locked = app.scan_status.lock().unwrap_or_else(|p| p.into_inner());
    let scan_state = scan_status_locked.clone();
    drop(scan_status_locked);

    let is_scanning = *app.is_scanning.lock().unwrap_or_else(|p| p.into_inner());

    // Check if status expired (older than 5 seconds) or empty
    let now = chrono::Utc::now();
    let should_show_status = !scan_state.message.is_empty()
        && (is_scanning
            || now
                .signed_duration_since(scan_state.timestamp)
                .num_seconds()
                < 5);

    // Get active filters summary
    let filters_summary = app.inventory.active_filters_summary();

    let status_text = if should_show_status {
        if is_scanning && !scan_state.steps.is_empty() {
            // Show current step and summary of completed steps
            let done = scan_state.steps.len();
            format!("⟳ {} [{} completed]", scan_state.message, done)
        } else {
            scan_state.message
        }
    } else if let Some((ref msg, msg_time)) = app.status_message {
        if now.signed_duration_since(msg_time).num_seconds() < 5 {
            msg.clone()
        } else if !filters_summary.is_empty() {
            // Show filters summary when no other status
            filters_summary
        } else {
            get_random_quote().to_string()
        }
    } else if !filters_summary.is_empty() {
        // Show filters summary when no other status
        filters_summary
    } else {
        get_random_quote().to_string()
    };

    let status_style = if status_text.starts_with('✓') {
        Style::default().fg(Color::Green)
    } else if status_text.contains("error")
        || status_text.contains("failed")
        || status_text.starts_with('❌')
    {
        Style::default().fg(Color::Red)
    } else if status_text.starts_with('⟳') {
        Style::default().fg(Color::Cyan)
    } else {
        // Quotes are displayed in dim/gray
        Style::default().fg(Color::Gray).add_modifier(Modifier::DIM)
    };

    let status = Paragraph::new(format!(" {} ", status_text))
        .style(status_style)
        .block(Block::default().borders(Borders::TOP).title(" Status "));

    f.render_widget(status, area);
}

// ---------------------------------------------------------------------------
// Footer (context-sensitive help)
// ---------------------------------------------------------------------------

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let help_text = match app.active_tab {
        Tab::Overview => {
            " 1-5: Tabs | s: Scan | C: Run Checks | R: Refresh | ?: Help | q: Quit "
        }
        Tab::Runs => {
            " 1-5: Tabs | s: New Scan | c: Cancel Active | R: Refresh | ?: Help | q: Quit "
        }
        Tab::Inventory => {
            " 1-5: Tabs | /: Filter | t: Tag | T/d: Edit Tag | L: Lifecycle | s: Scan | i/Enter: Inspect | ?: Help | q: Quit "
        }
        Tab::Drift => {
            " 1-5: Tabs | j/k: Nav | Enter/i: Inspect — yellow classes are uncertainty, not incidents | ?: Help | q: Quit "
        }
        Tab::Findings => {
            " 1-5: Tabs | a: Ack | r: Resolve | f: Filter | Space: Toggle | j/k: Nav | ?: Help | q: Quit "
        }
    };

    let footer =
        Paragraph::new(help_text).block(Block::default().borders(Borders::ALL).title(" Help "));
    f.render_widget(footer, area);
}

// ---------------------------------------------------------------------------
// Modals
// ---------------------------------------------------------------------------

fn draw_input_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(60, 20, f.area());
    let block = Block::default()
        .title(" Add New Domain to Scan ")
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black));
    let input = Paragraph::new(app.input.as_str())
        .style(Style::default().fg(Color::Yellow))
        .block(block);
    f.render_widget(Clear, area);
    f.render_widget(input, area);

    f.set_cursor_position(ratatui::layout::Position::new(
        area.x + app.input.len() as u16 + 1,
        area.y + 1,
    ));
}

fn draw_tag_filter_select_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 50, f.area());

    let block = Block::default()
        .title(" Filter by Tag (↑/↓: navigate, Enter: select, c/x: clear filter, Esc: cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);
    f.render_widget(block.clone(), area);

    // Inner area for list
    let inner = Rect {
        x: area.x + 2,
        y: area.y + 2,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(4),
    };

    if app.available_tags.is_empty() {
        let text = vec![
            Line::from("No tags available."),
            Line::from(""),
            Line::from("Add tags to assets first with 'T'."),
        ];
        let paragraph = Paragraph::new(text);
        f.render_widget(paragraph, inner);
    } else {
        // Show current filter at top
        let mut lines = vec![];
        if let Some(ref current_tag) = app.inventory.filter_tag {
            lines.push(Line::from(vec![
                Span::styled(
                    "Current filter: ",
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    current_tag.as_str(),
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(""));
        }

        // Show list of tags
        for (i, tag) in app.available_tags.iter().enumerate() {
            let style = if i == app.tag_select_index {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(format!("  {}", tag), style)));
        }

        let paragraph = Paragraph::new(lines);
        f.render_widget(paragraph, inner);
    }
}

fn draw_tag_select_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 50, f.area());
    let asset_name = app
        .selected_asset()
        .map(|a| a.name.as_str())
        .unwrap_or("(none)");

    let block = Block::default()
        .title(format!(
            " Select Tag for '{}' (↑/↓: navigate, Enter: select, n: new, Esc: cancel) ",
            asset_name
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);
    f.render_widget(block.clone(), area);

    // Inner area for list
    let inner = Rect {
        x: area.x + 2,
        y: area.y + 2,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(4),
    };

    if app.available_tags.is_empty() {
        let text = vec![
            Line::from("No existing tags."),
            Line::from(""),
            Line::from("Press 'n' to create a new tag."),
        ];
        let paragraph = Paragraph::new(text);
        f.render_widget(paragraph, inner);
    } else {
        // Show list of tags
        let items: Vec<Line> = app
            .available_tags
            .iter()
            .enumerate()
            .map(|(i, tag)| {
                let style = if i == app.tag_select_index {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                };
                Line::from(Span::styled(format!("  {}", tag), style))
            })
            .collect();

        let paragraph = Paragraph::new(items);
        f.render_widget(paragraph, inner);
    }
}

fn draw_tag_add_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 40, f.area());
    let asset_name = app
        .selected_asset()
        .map(|a| a.name.as_str())
        .unwrap_or("(none)");

    // Get all unique tags
    let all_tags: Vec<String> = app
        .model
        .asset_tags
        .values()
        .flat_map(|tags| tags.iter())
        .map(|s| s.to_string())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();

    // Get current tags for this asset
    let current_tags = app
        .model
        .asset_tags
        .get(asset_name)
        .map(|tags| {
            tags.iter()
                .map(|t| format!("  • {}", t))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_else(|| "  (none)".to_string());

    let available_tags = if all_tags.is_empty() {
        "  (no existing tags)".to_string()
    } else {
        all_tags
            .iter()
            .map(|t| format!("  • {}", t))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let text = format!(
        "Add tag to '{}':\n\nCurrent tags:\n{}\n\nAvailable tags:\n{}\n\nNew tag: {}_",
        asset_name, current_tags, available_tags, app.input
    );

    let block = Block::default()
        .title(" Add Tag (Enter to confirm, Esc to cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .style(Style::default().bg(Color::Black));

    let paragraph = Paragraph::new(text)
        .style(Style::default().fg(Color::Yellow))
        .block(block);

    f.render_widget(Clear, area);
    f.render_widget(paragraph, area);
}

fn draw_tag_remove_select_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 50, f.area());
    let asset_name = app
        .selected_asset()
        .map(|a| a.name.as_str())
        .unwrap_or("(none)");

    let block = Block::default()
        .title(format!(
            " Remove Tag from '{}' (↑/↓: navigate, Enter: remove, Esc: cancel) ",
            asset_name
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);
    f.render_widget(block.clone(), area);

    // Inner area for list
    let inner = Rect {
        x: area.x + 2,
        y: area.y + 2,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(4),
    };

    if app.available_tags.is_empty() {
        let text = vec![
            Line::from("No tags on this asset."),
            Line::from(""),
            Line::from("Add tags first with 'T'."),
        ];
        let paragraph = Paragraph::new(text);
        f.render_widget(paragraph, inner);
    } else {
        // Show list of tags to remove
        let items: Vec<Line> = app
            .available_tags
            .iter()
            .enumerate()
            .map(|(i, tag)| {
                let style = if i == app.tag_select_index {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                };
                Line::from(Span::styled(format!("  {}", tag), style))
            })
            .collect();

        let paragraph = Paragraph::new(items);
        f.render_widget(paragraph, inner);
    }
}

fn draw_tag_remove_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(60, 30, f.area());
    let asset_name = app
        .selected_asset()
        .map(|a| a.name.as_str())
        .unwrap_or("(none)");

    // Show current tags
    let current_tags = app
        .selected_asset()
        .and_then(|a| app.model.asset_tags.get(&a.name))
        .map(|tags| {
            tags.iter()
                .map(|t| format!("  • {}", t))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_else(|| "  (no tags)".to_string());

    let text = format!(
        "Remove tag from '{}':\n\nCurrent tags:\n{}\n\nTag to remove: {}_",
        asset_name, current_tags, app.input
    );

    let block = Block::default()
        .title(" Remove Tag (Enter to confirm, Esc to cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red))
        .style(Style::default().bg(Color::Black));

    let paragraph = Paragraph::new(text)
        .style(Style::default().fg(Color::Yellow))
        .block(block);

    f.render_widget(Clear, area);
    f.render_widget(paragraph, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn draw_asset_details_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(90, 90, f.area());
    let block = Block::default()
        .title(" Full Asset Details (Esc/Enter to close, j/k to scroll) ")
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);

    if let Some(asset) = app.selected_asset() {
        let text = crate::tui::tabs::inventory::build_details_text(asset, app);
        let details = Paragraph::new(text)
            .block(block)
            .scroll((app.asset_details_scroll, 0))
            .wrap(ratatui::widgets::Wrap { trim: true });
        f.render_widget(details, area);
    }
}

fn draw_lifecycle_edit_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(50, 40, f.area());
    let block = Block::default()
        .title(" Set Asset Lifecycle State (Esc to cancel) ")
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);

    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("1. ", Style::default().fg(Color::Green)),
            Span::raw(" "),
            Span::styled("Active", Style::default().fg(Color::Green)),
            Span::raw(" - Normal operations"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("2. ", Style::default().fg(Color::Yellow)),
            Span::raw(" "),
            Span::styled("Under Review", Style::default().fg(Color::Yellow)),
            Span::raw(" - Being evaluated"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("3. ", Style::default().fg(Color::Magenta)),
            Span::raw(" "),
            Span::styled("Deprecated", Style::default().fg(Color::Magenta)),
            Span::raw(" - Scheduled for removal"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("4. ", Style::default().fg(Color::Gray)),
            Span::raw(" "),
            Span::styled("Decommissioned", Style::default().fg(Color::Gray)),
            Span::raw(" - Removed but tracked"),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("5. ", Style::default().fg(Color::Red)),
            Span::raw(" "),
            Span::styled("Abandoned", Style::default().fg(Color::Red)),
            Span::raw(" - No owner, stale"),
        ]),
        Line::from(""),
        Line::from(""),
        Line::from(vec![
            Span::styled("Current: ", Style::default().add_modifier(Modifier::BOLD)),
            if let Some(asset) = app.selected_asset() {
                let state = crate::inventory::get_current_lifecycle(
                    &app.model.lifecycle_events,
                    &asset.name,
                );
                match state {
                    Some(s) => Span::styled(
                        format!("{} {}", s.icon(), s),
                        Style::default().fg(s.color()),
                    ),
                    None => Span::styled("Not set", Style::default().fg(Color::DarkGray)),
                }
            } else {
                Span::raw("No asset selected")
            },
        ]),
    ];

    let paragraph = Paragraph::new(text).block(block);
    f.render_widget(paragraph, area);
}

fn draw_reset_filters_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(50, 20, f.area());
    let block = Block::default()
        .title(" Reset All Filters (y/n) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);

    // Show current active filters
    let filters_summary = app.inventory.active_filters_summary();
    let current_filters = if filters_summary.is_empty() {
        "No active filters".to_string()
    } else {
        filters_summary
    };

    let text = vec![
        Line::from(""),
        Line::from("Are you sure you want to reset all filters?"),
        Line::from(""),
        Line::from(vec![
            Span::styled("Current filters: ", Style::default().fg(Color::DarkGray)),
            Span::styled(current_filters, Style::default().fg(Color::Cyan)),
        ]),
        Line::from(""),
        Line::from("This will reset:"),
        Line::from("  • Tag filter"),
        Line::from("  • Junk filter (will hide junk)"),
        Line::from("  • External redirects filter"),
        Line::from("  • Risk sort"),
        Line::from("  • Marked assets"),
        Line::from("  • Search filter"),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "y",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" - Reset all filters"),
        ]),
        Line::from(vec![
            Span::styled(
                "n",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" or "),
            Span::styled(
                "Esc",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" - Cancel"),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(block);
    f.render_widget(paragraph, area);
}

fn draw_export_data_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 25, f.area());
    let block = Block::default()
        .title(" Export Data (←/→: format, Enter: export, Esc: cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);

    let formats = ExportFormat::all();
    let current_format = app.export_format;

    let format_line = Line::from(
        formats
            .iter()
            .map(|&format| {
                if format == current_format {
                    Span::styled(
                        format!(" [{}] ", format.title()),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled(
                        format!(" {} ", format.title()),
                        Style::default().fg(Color::DarkGray),
                    )
                }
            })
            .collect::<Vec<Span>>(),
    );

    let text = vec![
        Line::from(""),
        Line::from("Select export format:"),
        Line::from(""),
        format_line,
        Line::from(""),
        Line::from("Export path:"),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.export_path, Style::default().fg(Color::Yellow)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("←/→", Style::default().fg(Color::Cyan)),
            Span::raw(" or "),
            Span::styled("h/l", Style::default().fg(Color::Cyan)),
            Span::raw(" - Change format"),
        ]),
        Line::from(vec![
            Span::styled("Enter", Style::default().fg(Color::Green)),
            Span::raw(" - Export to file"),
        ]),
        Line::from(vec![
            Span::styled("Esc", Style::default().fg(Color::Red)),
            Span::raw(" - Cancel"),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(block);
    f.render_widget(paragraph, area);
}

fn draw_import_data_modal(f: &mut Frame, app: &App) {
    let area = centered_rect(70, 20, f.area());
    let block = Block::default()
        .title(" Import Data (Enter: import, Esc: cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .style(Style::default().bg(Color::Black));

    f.render_widget(Clear, area);

    // Auto-detect format from extension
    let detected_format = if app.import_path.ends_with(".json") {
        Some("JSON")
    } else if app.import_path.ends_with(".csv") {
        Some("CSV")
    } else if app.import_path.ends_with(".parquet") {
        Some("Parquet")
    } else {
        None
    };

    let format_hint = if let Some(format) = detected_format {
        format!(" (Detected: {})", format)
    } else {
        String::new()
    };

    let text = vec![
        Line::from(""),
        Line::from("Import file path:"),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.import_path, Style::default().fg(Color::Yellow)),
            Span::styled(format_hint, Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(""),
        Line::from("Supported formats:"),
        Line::from("  • JSON (.json)"),
        Line::from("  • CSV (.csv)"),
        Line::from("  • Parquet (.parquet)"),
        Line::from(""),
        Line::from(vec![
            Span::styled("Enter", Style::default().fg(Color::Green)),
            Span::raw(" - Import from file"),
        ]),
        Line::from(vec![
            Span::styled("Esc", Style::default().fg(Color::Red)),
            Span::raw(" - Cancel"),
        ]),
    ];

    let paragraph = Paragraph::new(text).block(block);
    f.render_widget(paragraph, area);
}

fn draw_help_modal(f: &mut Frame) {
    let area = centered_rect(70, 65, f.area());
    let block = Block::default()
        .title(" Balebos Workbench Help (Esc/? to close) ")
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black));
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Global Keys",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  1..5        Switch tabs (Overview, Runs, Explore, Changes, Findings)"),
        Line::from("  Tab/BackTab Cycle tabs"),
        Line::from("  s           Start scan (or rescan selected asset in Explore)"),
        Line::from("  c           Cancel running scan"),
        Line::from("  R           Refresh from SQLite"),
        Line::from("  E / I       Export / Import data"),
        Line::from("  ? / Esc     Toggle / close help"),
        Line::from("  q           Quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Explore & Findings",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  / or f      Filter assets or findings"),
        Line::from("  j / k       Move selection"),
        Line::from("  i / Enter   Inspect full asset, network services & application references"),
        Line::from("  a / r       Acknowledge / Resolve finding"),
    ];
    f.render_widget(Paragraph::new(lines).block(block), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SqliteStorage;
    use ratatui::{backend::TestBackend, Terminal};
    use std::sync::Arc;

    #[test]
    fn renders_all_five_workbench_tabs_and_help_on_standard_and_small_terminals() {
        let dir = std::env::temp_dir().join(format!("balebos_tui_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("balebos.db");
        let storage: Arc<dyn crate::storage::StorageEngine> =
            Arc::new(SqliteStorage::new(db.to_str().unwrap()).unwrap());
        let mut app = App::new(storage).unwrap();

        for (w, h) in [(120u16, 36u16), (80u16, 24u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            for tab in Tab::all() {
                app.set_tab(*tab);
                terminal.draw(|f| draw(f, &mut app)).unwrap();
            }
            app.input_mode = InputMode::Help;
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            app.input_mode = InputMode::Normal;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
