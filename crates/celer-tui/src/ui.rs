use crate::app::{TuiApp, TuiTab};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table, Tabs,
};

/// Renders the full 4-panel Celer interactive dashboard.
pub fn draw(frame: &mut Frame, app: &TuiApp) {
    let mono = app.cfg.monochrome;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Header + progress gauge
            Constraint::Length(3), // Tab bar
            Constraint::Min(10),   // Active panel
            Constraint::Length(2), // Footer + status/bookmark input
        ])
        .split(frame.area());

    draw_header(frame, app, chunks[0], mono);
    draw_tabs(frame, app, chunks[1], mono);

    match app.active_tab {
        TuiTab::TimeSeries => draw_time_series(frame, app, chunks[2], mono),
        TuiTab::HeatmapHist => draw_heatmap_and_hist(frame, app, chunks[2], mono),
        TuiTab::StatusPhases => draw_status_and_phases(frame, app, chunks[2], mono),
        TuiTab::Inspector => draw_inspector(frame, app, chunks[2], mono),
    }

    draw_footer(frame, app, chunks[3], mono);
}

fn accent_style(mono: bool) -> Style {
    if mono {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    }
}

fn draw_header(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Length(2)])
        .split(area);

    let health = if app.latest.generator_saturated {
        Span::styled(
            "▲ SATURATED",
            if mono {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            },
        )
    } else {
        Span::styled(
            "● Generator OK",
            if mono {
                Style::default()
            } else {
                Style::default().fg(Color::Green)
            },
        )
    };

    let title = Line::from(vec![
        Span::styled(
            format!(" celer v{} ", app.cfg.celer_version),
            accent_style(mono),
        ),
        Span::raw(format!(
            "| {} {} [{} | {}] | ",
            app.cfg.method,
            app.redacted_url(),
            app.cfg.protocol,
            app.cfg.engine_label
        )),
        health,
    ]);
    let p = Paragraph::new(title)
        .block(Block::default().borders(Borders::TOP | Borders::LEFT | Borders::RIGHT));
    frame.render_widget(p, rows[0]);

    let ratio = match app.cfg.duration {
        Some(d) if !d.is_zero() => (app.latest.elapsed_secs / d.as_secs_f64()).clamp(0.0, 1.0),
        _ => 1.0,
    };
    let dur_label = match app.cfg.duration {
        Some(d) if !d.is_zero() => {
            format!("{:.1}s / {:.1}s", app.latest.elapsed_secs, d.as_secs_f64())
        }
        _ => format!("{:.1}s (soak)", app.latest.elapsed_secs),
    };
    let lat_tag = if app.use_co_latency { "CO" } else { "Raw" };
    let label = format!(
        "{dur_label} | {:.0} RPS | {} conns | {} errs | mode: {lat_tag}",
        app.latest.interval_rps, app.latest.active_connections, app.latest.error_count
    );
    let gauge_style = if mono {
        Style::default()
    } else {
        Style::default().fg(Color::Cyan).bg(Color::DarkGray)
    };
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::BOTTOM | Borders::LEFT | Borders::RIGHT))
        .gauge_style(gauge_style)
        .ratio(ratio)
        .label(label);
    frame.render_widget(gauge, rows[1]);
}

fn draw_tabs(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let titles = vec![
        "[1] Time Series",
        "[2] Heatmap & Hist",
        "[3] Status & Phases",
        "[4] Inspector",
    ];
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL))
        .select(app.active_tab as usize)
        .highlight_style(accent_style(mono));
    frame.render_widget(tabs, area);
}

fn draw_time_series(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let cols = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(45),
            Constraint::Percentage(45),
            Constraint::Length(3),
        ])
        .split(area);

    let rps_data: Vec<u64> = app
        .rps_history
        .iter()
        .rev()
        .take(app.zoom_window)
        .rev()
        .copied()
        .collect();
    let rps_spark = Sparkline::default()
        .block(
            Block::default()
                .title(format!(
                    " RPS Over Time (current: {:.0} RPS | total: {}) ",
                    app.latest.interval_rps, app.latest.total_requests
                ))
                .borders(Borders::ALL),
        )
        .data(&rps_data)
        .style(if mono {
            Style::default()
        } else {
            Style::default().fg(Color::Cyan)
        });
    frame.render_widget(rps_spark, cols[0]);

    let p99_data: Vec<u64> = app
        .p99_history
        .iter()
        .rev()
        .take(app.zoom_window)
        .rev()
        .copied()
        .collect();
    let (p50, p95, p99, mode) = if app.use_co_latency {
        (
            app.latest.co_p50_ms.unwrap_or(app.latest.p50_ms),
            app.latest.co_p95_ms.unwrap_or(app.latest.p95_ms),
            app.latest.co_p99_ms.unwrap_or(app.latest.p99_ms),
            "CO-corrected",
        )
    } else {
        (
            app.latest.p50_ms,
            app.latest.p95_ms,
            app.latest.p99_ms,
            "Raw",
        )
    };
    let lat_spark = Sparkline::default()
        .block(
            Block::default()
                .title(format!(
                    " Latency ({mode}) — p50: {p50:.2}ms | p95: {p95:.2}ms | p99: {p99:.2}ms "
                ))
                .borders(Borders::ALL),
        )
        .data(&p99_data)
        .style(if mono {
            Style::default()
        } else {
            Style::default().fg(Color::Yellow)
        });
    frame.render_widget(lat_spark, cols[1]);

    let bm_text = if app.bookmarks.is_empty() {
        "Bookmarks: none (press 'm' to drop a timestamped annotation)".to_string()
    } else {
        let items: Vec<String> = app
            .bookmarks
            .iter()
            .rev()
            .take(5)
            .map(|b| format!("[{:.1}s] {}", b.elapsed_secs, b.label))
            .collect();
        format!("Bookmarks: {}", items.join("  |  "))
    };
    let bm_box = Paragraph::new(bm_text).block(Block::default().borders(Borders::ALL));
    frame.render_widget(bm_box, cols[2]);
}

fn draw_heatmap_and_hist(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Left: ASCII/Unicode density heatmap (time × latency bucket)
    let shades = [' ', '░', '▒', '▓', '█'];
    let mut lines = Vec::new();
    let max_val = app
        .heatmap_columns
        .iter()
        .flat_map(|col| col.iter().copied())
        .max()
        .unwrap_or(1)
        .max(1);
    let rows = app.heatmap_columns.back().map_or(0, Vec::len);
    for r in (0..rows).rev() {
        let mut row_str = format!("B{r:02} │");
        for col in &app.heatmap_columns {
            let v = col.get(r).copied().unwrap_or(0);
            let idx = ((v as f64 / max_val as f64) * (shades.len() - 1) as f64).round() as usize;
            row_str.push(shades[idx.min(shades.len() - 1)]);
        }
        lines.push(Line::from(row_str));
    }
    if lines.is_empty() {
        lines.push(Line::from("Waiting for latency bucket samples..."));
    }
    let heatmap = Paragraph::new(lines).block(
        Block::default()
            .title(" Live Latency Heatmap (Time × Bucket) ")
            .borders(Borders::ALL),
    );
    frame.render_widget(heatmap, split[0]);

    // Right: Live cumulative latency histogram bar chart
    let bars: Vec<Bar> = app
        .latest
        .latency_buckets
        .iter()
        .map(|b| {
            Bar::default()
                .label(Line::from(format!("{:.1}ms", b.upper_ms)))
                .value(b.count)
        })
        .collect();
    let chart = BarChart::default()
        .block(
            Block::default()
                .title(" Cumulative Latency Histogram ")
                .borders(Borders::ALL),
        )
        .data(BarGroup::default().bars(&bars))
        .bar_width(7)
        .bar_gap(1)
        .bar_style(if mono {
            Style::default()
        } else {
            Style::default().fg(Color::Cyan)
        });
    frame.render_widget(chart, split[1]);
}

fn draw_status_and_phases(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let status_bars = vec![
        Bar::default()
            .label(Line::from("2xx"))
            .value(app.latest.status_2xx),
        Bar::default()
            .label(Line::from("3xx"))
            .value(app.latest.status_3xx),
        Bar::default()
            .label(Line::from("4xx"))
            .value(app.latest.status_4xx),
        Bar::default()
            .label(Line::from("5xx"))
            .value(app.latest.status_5xx),
        Bar::default()
            .label(Line::from("Err"))
            .value(app.latest.error_count),
    ];
    let status_chart = BarChart::default()
        .block(
            Block::default()
                .title(" HTTP Status Codes & Transport Errors ")
                .borders(Borders::ALL),
        )
        .data(BarGroup::default().bars(&status_bars))
        .bar_width(7)
        .bar_gap(2)
        .bar_style(if mono {
            Style::default()
        } else {
            Style::default().fg(Color::Green)
        });
    frame.render_widget(status_chart, split[0]);

    let phases = [
        ("DNS", app.latest.phase_dns_ms),
        ("TCP Connect", app.latest.phase_tcp_ms),
        ("TLS Handshake", app.latest.phase_tls_ms),
        ("Req Write", app.latest.phase_write_ms),
        ("TTFB", app.latest.phase_ttfb_ms),
        ("Body Read", app.latest.phase_body_ms),
    ];
    let total: f64 = phases.iter().map(|(_, ms)| *ms).sum::<f64>().max(1e-6);
    let rows: Vec<Row> = phases
        .iter()
        .map(|(name, ms)| {
            let pct = (*ms / total) * 100.0;
            let bar_len = ((pct / 100.0) * 20.0).round() as usize;
            let bar = "█".repeat(bar_len);
            Row::new(vec![
                Cell::from(*name),
                Cell::from(format!("{ms:.3} ms")),
                Cell::from(format!("{pct:>5.1}%")),
                Cell::from(bar),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Min(10),
        ],
    )
    .header(Row::new(["Phase", "Mean", "Share", "Waterfall"]).style(accent_style(mono)))
    .block(
        Block::default()
            .title(" Live Phase-Timing Waterfall ")
            .borders(Borders::ALL),
    );
    frame.render_widget(table, split[1]);
}

fn draw_inspector(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let title = if app.inspector_frozen {
        " Sampled Slow/Failed Requests [FROZEN — press 'p' to resume, 'e' for curl] "
    } else {
        " Sampled Slow/Failed Requests [LIVE — 'p' freeze, 'j/k' select, 'e' export curl] "
    };

    let rows: Vec<Row> = app
        .inspector
        .iter()
        .enumerate()
        .map(|(idx, rec)| {
            let status = rec
                .status_code
                .map_or_else(|| "-".to_string(), |c| c.to_string());
            let err = rec.error.map_or_else(|| "-".to_string(), |e| e.to_string());
            let style = if idx == app.inspector_selected {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(format!("#{}", rec.request_id)),
                Cell::from(status),
                Cell::from(format!("{:.2}ms", rec.latency_ms)),
                Cell::from(format!("{:.2}ms", rec.phases.ttfb_ns as f64 / 1_000_000.0)),
                Cell::from(err),
                Cell::from(rec.url.clone()),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(14),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(["ID", "Status", "Latency", "TTFB", "Error", "Target"]).style(accent_style(mono)),
    )
    .block(Block::default().title(title).borders(Borders::ALL));
    let mut state = ratatui::widgets::TableState::default();
    if !app.inspector.is_empty() {
        state.select(Some(app.inspector_selected.min(app.inspector.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_footer(frame: &mut Frame, app: &TuiApp, area: Rect, mono: bool) {
    let text = if let Some(ref input) = app.bookmark_input {
        format!(" Bookmark label> {input}_ ")
    } else if let Some(ref msg) = app.status_message {
        format!(
            " {msg}  |  1-4/h,l tab | [/] ±10% load | m bookmark | s snap | c Raw/CO | e curl | q quit "
        )
    } else {
        " 1-4/h,l tab | [/] ±10% load | m bookmark | s save snap | c Raw/CO | p freeze | e curl | q quit "
            .to_string()
    };
    let footer = Paragraph::new(text).style(if mono {
        Style::default()
    } else {
        Style::default().fg(Color::DarkGray)
    });
    frame.render_widget(footer, area);
}
