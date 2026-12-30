//! Zero-dependency output formatters: text, JSON, GitHub Actions, SARIF v2.1.0, and HTML matrix report.

use std::collections::BTreeSet;

use crate::audit::{AuditReport, DiffResult, MatrixRow, Severity};
use crate::robots::MatchDecision;

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn gh_escape_prop(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn gh_escape_val(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

pub fn format_text(r: &AuditReport) -> String {
    let status = if r.valid { "PASS" } else { "FAIL" };
    let mut out = format!(
        "{} — score {}/100 ({}) | {} error(s), {} warning(s), {} info",
        status, r.score, r.grade, r.errors, r.warnings, r.info
    );
    if r.sitemap_url_count > 0 {
        out.push_str(&format!(" | {} sitemap URL(s)", r.sitemap_url_count));
    }
    out.push('\n');

    for f in &r.findings {
        let loc = match f.line {
            Some(l) => format!("{}:{}", f.source, l),
            None => f.source.clone(),
        };
        out.push_str(&format!(
            "  {:<7} {:<11} {} — {} [{}]\n          fix: {}\n",
            f.severity.as_str(),
            f.layer,
            loc,
            f.message,
            f.rule,
            f.fix
        ));
    }
    out.trim_end().to_string()
}

pub fn format_matrix_text(rows: &[MatrixRow], paths: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!("{:<20} {:<12}", "BOT", "CATEGORY"));
    for p in paths {
        out.push_str(&format!(" {:<16}", truncate(p, 15)));
    }
    out.push('\n');
    for row in rows {
        out.push_str(&format!("{:<20} {:<12}", row.bot, row.category));
        for d in &row.decisions {
            let label = if d.allowed { "ALLOW" } else { "BLOCK" };
            out.push_str(&format!(" {:<16}", label));
        }
        out.push('\n');
    }
    out.trim_end().to_string()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn format_decision_text(d: &MatchDecision) -> String {
    let verdict = if d.allowed { "ALLOW" } else { "BLOCK" };
    let group = d
        .matched_group
        .as_deref()
        .unwrap_or("(default — no matching group)");
    let rule = match &d.winning_rule {
        Some(r) => format!("{} {} (line {})", r.kind.as_str(), r.pattern, r.line),
        None => "none (allowed by default)".to_string(),
    };
    let mut out = format!(
        "Decision: {}\nBot:      {}\nPath:     {}\nGroup:    {}\nRule:     {}",
        verdict, d.bot, d.path, group, rule
    );
    if d.tie_broken_by_allow {
        out.push_str(
            "\nNote:     RFC 9309 tie-break applied (Allow won over equal-length Disallow).",
        );
    }
    if let Some(delay) = &d.crawl_delay_secs {
        out.push_str(&format!("\nDelay:    {}s", delay));
    }
    out
}

pub fn format_json(r: &AuditReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"score\": {},\n", r.score));
    out.push_str(&format!("  \"grade\": {},\n", json_escape(&r.grade)));
    out.push_str(&format!("  \"valid\": {},\n", r.valid));
    out.push_str(&format!("  \"errors\": {},\n", r.errors));
    out.push_str(&format!("  \"warnings\": {},\n", r.warnings));
    out.push_str(&format!("  \"info\": {},\n", r.info));
    out.push_str(&format!(
        "  \"sitemapUrlCount\": {},\n",
        r.sitemap_url_count
    ));
    out.push_str("  \"findings\": [");
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let line_json = match f.line {
            Some(l) => l.to_string(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "\n    {{\"rule\":{},\"severity\":{},\"layer\":{},\"source\":{},\"line\":{},\"message\":{},\"fix\":{},\"impact\":{}}}",
            json_escape(&f.rule),
            json_escape(f.severity.as_str()),
            json_escape(&f.layer),
            json_escape(&f.source),
            line_json,
            json_escape(&f.message),
            json_escape(&f.fix),
            f.impact
        ));
    }
    if !r.findings.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n  \"matrix\": [");
    for (i, row) in r.matrix.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"bot\":{},\"operator\":{},\"category\":{},\"decisions\":[",
            json_escape(&row.bot),
            json_escape(&row.operator),
            json_escape(&row.category)
        ));
        for (j, d) in row.decisions.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let rule_json = match &d.winning_rule {
                Some(rule) => json_escape(&format!(
                    "{} {} (line {})",
                    rule.kind.as_str(),
                    rule.pattern,
                    rule.line
                )),
                None => "null".to_string(),
            };
            out.push_str(&format!(
                "{{\"path\":{},\"allowed\":{},\"rule\":{}}}",
                json_escape(&d.path),
                d.allowed,
                rule_json
            ));
        }
        out.push_str("]}");
    }
    if !r.matrix.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}");
    out
}

pub fn format_github(r: &AuditReport) -> String {
    let mut lines = Vec::new();
    for f in &r.findings {
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "notice",
        };
        let line_prop = match f.line {
            Some(l) => format!(",line={}", l),
            None => String::new(),
        };
        lines.push(format!(
            "::{} file={}{}::{}",
            level,
            gh_escape_prop(&f.source),
            line_prop,
            gh_escape_val(&format!("[{}] {} — {}", f.rule, f.message, f.fix))
        ));
    }
    lines.join("\n")
}

pub fn format_sarif(r: &AuditReport) -> String {
    let mut rule_ids: BTreeSet<&str> = BTreeSet::new();
    for f in &r.findings {
        rule_ids.insert(f.rule.as_str());
    }

    let mut out = String::from(
        "{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [\n    {\n      \"tool\": {\n        \"driver\": {\n          \"name\": \"crawl-policy\",\n          \"informationUri\": \"https://github.com/mghdotco/crawl-policy\",\n          \"version\": \"1.0.0\",\n          \"rules\": [",
    );
    for (i, id) in rule_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n            {{\"id\":{},\"shortDescription\":{{\"text\":{}}}}}",
            json_escape(id),
            json_escape(id)
        ));
    }
    if !rule_ids.is_empty() {
        out.push_str("\n          ");
    }
    out.push_str("]\n        }\n      },\n      \"results\": [");
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "note",
        };
        let region = match f.line {
            Some(l) => format!(",\"region\":{{\"startLine\":{}}}", l),
            None => String::new(),
        };
        out.push_str(&format!(
            "\n        {{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}{}}}}}]}}",
            json_escape(&f.rule),
            json_escape(level),
            json_escape(&format!("{} Fix: {}", f.message, f.fix)),
            json_escape(&f.source),
            region
        ));
    }
    if !r.findings.is_empty() {
        out.push_str("\n      ");
    }
    out.push_str("]\n    }\n  ]\n}");
    out
}

pub fn format_html(r: &AuditReport) -> String {
    let color = if r.score >= 90 {
        "#16a34a"
    } else if r.score >= 70 {
        "#ca8a04"
    } else {
        "#dc2626"
    };
    let circumference = 251.2f64;
    let dash = (r.score as f64 / 100.0) * circumference;

    let mut html = format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>crawl-policy Report ({}/100 · {})</title>
<style>
:root{{--bg:#0f172a;--card:#1e293b;--fg:#f1f5f9;--muted:#94a3b8;--border:#334155;--ok:#166534;--ok-fg:#bbf7d0;--bad:#7f1d1d;--bad-fg:#fecaca;--warn:#713f12;--warn-fg:#fef08a;--info:#1e3a8a;--info-fg:#bfdbfe}}
*{{box-sizing:border-box}}body{{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);line-height:1.5}}
.wrap{{max-width:1180px;margin:0 auto}}
.hero{{display:flex;gap:24px;align-items:center;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:20px;flex-wrap:wrap}}
.stats{{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px}}.pill{{padding:4px 10px;border-radius:999px;font-size:13px;background:#0f172a;border:1px solid var(--border)}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px;margin-bottom:20px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}}
.allow{{background:var(--ok);color:var(--ok-fg);font-weight:600;border-radius:6px;padding:2px 8px;display:inline-block}}
.block{{background:var(--bad);color:var(--bad-fg);font-weight:600;border-radius:6px;padding:2px 8px;display:inline-block}}
.sev-error{{background:var(--bad);color:var(--bad-fg);padding:2px 7px;border-radius:6px;font-size:12px}}
.sev-warning{{background:var(--warn);color:var(--warn-fg);padding:2px 7px;border-radius:6px;font-size:12px}}
.sev-info{{background:var(--info);color:var(--info-fg);padding:2px 7px;border-radius:6px;font-size:12px}}
code{{font-size:12px;color:#cbd5e1}}footer{{color:var(--muted);font-size:13px;text-align:center;margin-top:20px}}a{{color:#60a5fa}}
</style>
</head>
<body>
<div class="wrap">
<div class="hero">
  <svg width="104" height="104" viewBox="0 0 100 100" aria-label="Score gauge">
    <circle cx="50" cy="50" r="40" fill="none" stroke="#334155" stroke-width="10"/>
    <circle cx="50" cy="50" r="40" fill="none" stroke="{}" stroke-width="10" stroke-dasharray="{:.1} {:.1}" transform="rotate(-90 50 50)" stroke-linecap="round"/>
    <text x="50" y="48" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="700">{}</text>
    <text x="50" y="66" text-anchor="middle" fill="#94a3b8" font-size="13">{}</text>
  </svg>
  <div>
    <h1 style="margin:0 0 4px;font-size:22px">crawl-policy Cross-Layer Audit Report</h1>
    <div style="color:var(--muted);font-size:14px">RFC 9309 robots.txt · XML Sitemap · AI Crawlers (GEO/AEO) · Meta Robots</div>
    <div class="stats">
      <span class="pill">Errors: {}</span>
      <span class="pill">Warnings: {}</span>
      <span class="pill">Info: {}</span>
      <span class="pill">Sitemap URLs: {}</span>
    </div>
  </div>
</div>
"##,
        r.score,
        html_escape(&r.grade),
        color,
        dash,
        circumference,
        r.score,
        html_escape(&r.grade),
        r.errors,
        r.warnings,
        r.info,
        r.sitemap_url_count
    );

    if !r.matrix.is_empty() {
        html.push_str("<div class=\"card\"><h2 style=\"margin:0 0 12px;font-size:17px\">Crawler Access Matrix</h2><table><thead><tr><th>Bot</th><th>Operator</th><th>Category</th>");
        for p in &r.paths {
            html.push_str(&format!("<th><code>{}</code></th>", html_escape(p)));
        }
        html.push_str("</tr></thead><tbody>");
        for row in &r.matrix {
            html.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td>{}</td><td><code>{}</code></td>",
                html_escape(&row.bot),
                html_escape(&row.operator),
                html_escape(&row.category)
            ));
            for d in &row.decisions {
                let tip = match &d.winning_rule {
                    Some(rule) => format!(
                        "{} {} (line {})",
                        rule.kind.as_str(),
                        rule.pattern,
                        rule.line
                    ),
                    None => "Allowed by default".to_string(),
                };
                let (cls, txt) = if d.allowed {
                    ("allow", "ALLOW")
                } else {
                    ("block", "BLOCK")
                };
                html.push_str(&format!(
                    "<td title=\"{}\"><span class=\"{}\">{}</span></td>",
                    html_escape(&tip),
                    cls,
                    txt
                ));
            }
            html.push_str("</tr>");
        }
        html.push_str("</tbody></table></div>");
    }

    html.push_str("<div class=\"card\"><h2 style=\"margin:0 0 12px;font-size:17px\">Findings</h2>");
    if r.findings.is_empty() {
        html.push_str(
            "<p style=\"color:var(--ok-fg)\">No issues detected across audited layers.</p>",
        );
    } else {
        html.push_str("<table><thead><tr><th>Severity</th><th>Layer</th><th>Rule</th><th>Location</th><th>Issue &amp; Fix</th></tr></thead><tbody>");
        for f in &r.findings {
            let loc = match f.line {
                Some(l) => format!("{}:{}", f.source, l),
                None => f.source.clone(),
            };
            html.push_str(&format!(
                "<tr><td><span class=\"sev-{}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}<br><span style=\"color:var(--muted);font-size:12px\">Fix: {}</span></td></tr>",
                f.severity.as_str(),
                f.severity.as_str(),
                html_escape(&f.layer),
                html_escape(&f.rule),
                html_escape(&loc),
                html_escape(&f.message),
                html_escape(&f.fix)
            ));
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</div><footer>Generated by <a href=\"https://github.com/mghdotco/crawl-policy\">crawl-policy</a> · Open-source SEO &amp; GEO engineering by <a href=\"https://mghdotco.ir\">MGH.CO</a></footer></div></body></html>\n");
    html
}

pub fn format_diff_text(d: &DiffResult) -> String {
    let status = if d.has_regression { "REGRESSION" } else { "OK" };
    let mut out = format!(
        "{} — score {} → {} (Δ {:+}) | sitemap URLs Δ {:+}\n",
        status,
        d.base_score,
        d.head_score,
        d.head_score - d.base_score,
        d.sitemap_delta
    );
    if !d.newly_blocked.is_empty() {
        out.push_str("  Newly blocked:\n");
        for (bot, path) in &d.newly_blocked {
            out.push_str(&format!("    - {} on {}\n", bot, path));
        }
    }
    if !d.newly_allowed.is_empty() {
        out.push_str("  Newly allowed:\n");
        for (bot, path) in &d.newly_allowed {
            out.push_str(&format!("    + {} on {}\n", bot, path));
        }
    }
    if !d.new_errors.is_empty() {
        out.push_str("  New errors:\n");
        for e in &d.new_errors {
            out.push_str(&format!("    ! {}\n", e));
        }
    }
    out.trim_end().to_string()
}
