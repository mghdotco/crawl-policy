use std::process::Command;

use crawl_policy::audit::{diff_policies, generate_preset, run_audit, AuditInput};
use crawl_policy::directives::parse_directives_csv;
use crawl_policy::format::{format_github, format_html, format_json, format_sarif};
use crawl_policy::robots::{parse_robots, pattern_matches};
use crawl_policy::sitemap::{
    is_valid_changefreq, is_valid_lastmod, is_valid_priority, parse_sitemap, SitemapKind,
};

#[test]
fn rfc9309_wildcard_and_anchor_matching() {
    assert!(pattern_matches("/admin/", "/admin/users"));
    assert!(!pattern_matches("/admin/", "/administrator/"));
    assert!(pattern_matches("/$", "/"));
    assert!(!pattern_matches("/$", "/about"));
    assert!(pattern_matches("/*.pdf$", "/docs/whitepaper.pdf"));
    assert!(!pattern_matches("/*.pdf$", "/docs/whitepaper.pdf?dl=1"));
    assert!(pattern_matches("/search?*sort=", "/search?q=rust&sort=asc"));
    assert!(pattern_matches("/foo*", "/foo"));
    // Linear-time stress check (would explode with naive recursive backtracking)
    let path = format!("/{}/end", "a".repeat(200));
    assert!(!pattern_matches("/*a*a*a*a*a*b$", &path));
}

#[test]
fn rfc9309_longest_match_and_allow_tie_break() {
    let raw = "\
User-agent: *
Disallow: /p
Allow: /public/
Disallow: /public/secret/
Allow: /tie/
Disallow: /tie/
";
    let r = parse_robots(raw);
    assert!(r.evaluate("Googlebot", "/public/page.html").allowed);
    assert!(!r.evaluate("Googlebot", "/public/secret/file").allowed);
    let tie = r.evaluate("Googlebot", "/tie/item");
    assert!(tie.allowed);
    assert!(tie.tie_broken_by_allow);
    assert!(!r.evaluate("Googlebot", "/private").allowed);
}

#[test]
fn user_agent_group_merging_and_specificity() {
    let raw = "\
User-agent: GPTBot
User-agent: ClaudeBot
Disallow: /

User-agent: OAI-SearchBot
Allow: /
Disallow: /admin/

User-agent: *
Allow: /
";
    let r = parse_robots(raw);
    assert!(!r.evaluate("GPTBot", "/").allowed);
    assert!(!r.evaluate("ClaudeBot", "/blog/").allowed);
    assert!(r.evaluate("OAI-SearchBot", "/blog/").allowed);
    assert!(!r.evaluate("OAI-SearchBot", "/admin/").allowed);
    assert!(r.evaluate("PerplexityBot", "/blog/").allowed);
}

#[test]
fn sitemap_urlset_and_index_parsing() {
    let xml = include_str!("../examples/healthy-sitemap.xml");
    let doc = parse_sitemap(xml);
    assert_eq!(doc.kind, SitemapKind::UrlSet);
    assert!(doc.parse_error.is_none());
    assert_eq!(doc.urls.len(), 3);
    assert_eq!(doc.urls[0].alternates.len(), 2);

    let index_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc><lastmod>2026-12-01</lastmod></sitemap>
  <sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>
</sitemapindex>"#;
    let idx = parse_sitemap(index_xml);
    assert_eq!(idx.kind, SitemapKind::SitemapIndex);
    assert_eq!(idx.child_sitemaps.len(), 2);

    assert!(is_valid_lastmod("2026-12-20"));
    assert!(is_valid_lastmod("2026-12-20T10:30:00Z"));
    assert!(!is_valid_lastmod("20-12-2026"));
    assert!(is_valid_changefreq("weekly"));
    assert!(!is_valid_changefreq("sometimes"));
    assert!(is_valid_priority("0.8"));
    assert!(!is_valid_priority("1.5"));
}

#[test]
fn healthy_examples_score_100_a_plus() {
    let robots = parse_robots(include_str!("../examples/healthy-robots.txt"));
    let sitemap = parse_sitemap(include_str!("../examples/healthy-sitemap.xml"));
    let paths = vec!["/".to_string(), "/blog/seo-guide/".to_string()];
    let report = run_audit(AuditInput {
        robots_source: Some("examples/healthy-robots.txt"),
        robots: Some(&robots),
        sitemap_source: Some("examples/healthy-sitemap.xml"),
        sitemap: Some(&sitemap),
        paths: &paths,
        origin: Some("https://example.com"),
        strict: true,
        ..Default::default()
    });
    assert!(
        report.valid,
        "expected valid report, got {:?}",
        report.findings
    );
    assert_eq!(report.score, 100);
    assert_eq!(report.grade, "A+");
}

#[test]
fn broken_examples_catch_cross_layer_contradictions() {
    let robots = parse_robots(include_str!("../examples/broken-robots.txt"));
    let sitemap = parse_sitemap(include_str!("../examples/broken-sitemap.xml"));
    let directives = parse_directives_csv(include_str!("../examples/directives.csv"));
    let report = run_audit(AuditInput {
        robots_source: Some("examples/broken-robots.txt"),
        robots: Some(&robots),
        sitemap_source: Some("examples/broken-sitemap.xml"),
        sitemap: Some(&sitemap),
        directives_source: Some("examples/directives.csv"),
        directives: &directives,
        ..Default::default()
    });
    assert!(!report.valid);
    let has = |rule: &str| report.findings.iter().any(|f| f.rule == rule);
    for rule in [
        "robots-rule-before-user-agent",
        "robots-duplicate-user-agent-group",
        "robots-nonstandard-directive",
        "robots-sitemap-insecure",
        "robots-crawl-delay-ignored",
        "robots-allow-disallow-tie",
        "robots-training-vs-search-mismatch",
        "sitemap-duplicate-loc",
        "sitemap-insecure-url",
        "sitemap-fragment-url",
        "sitemap-invalid-lastmod",
        "sitemap-invalid-changefreq",
        "sitemap-invalid-priority",
        "sitemap-hreflang-missing-self",
        "cross-sitemap-blocked-by-robots",
        "cross-sitemap-noindex-conflict",
        "cross-robots-blocks-noindex-discovery",
    ] {
        assert!(has(rule), "missing rule {} in {:?}", rule, report.findings);
    }

    let json = format_json(&report);
    assert!(json.contains("\"score\":") && json.contains("\"matrix\":"));
    let sarif = format_sarif(&report);
    assert!(
        sarif.contains("\"version\": \"2.1.0\"")
            && sarif.contains("cross-sitemap-noindex-conflict")
    );
    let gh = format_github(&report);
    assert!(gh.contains("::error file="));
    let html = format_html(&report);
    assert!(html.contains("Crawler Access Matrix") && html.contains("https://mghdotco.ir"));
}

#[test]
fn diff_detects_newly_blocked_ai_search_bot() {
    let base = parse_robots(include_str!("../examples/healthy-robots.txt"));
    let head = parse_robots("User-agent: *\nDisallow: /\n");
    let paths = vec!["/".to_string()];
    let diff = diff_policies(&base, &head, None, None, &paths);
    assert!(diff.has_regression);
    assert!(diff.newly_blocked.iter().any(|(b, _)| b == "Googlebot"));
    assert!(diff.newly_blocked.iter().any(|(b, _)| b == "OAI-SearchBot"));
}

#[test]
fn presets_are_valid_and_pass_audit() {
    for preset in ["open", "balanced-ai", "block-training-allow-search"] {
        let raw = generate_preset(preset, Some("https://example.com/sitemap.xml")).unwrap();
        let parsed = parse_robots(&raw);
        let rep = run_audit(AuditInput {
            robots_source: Some(preset),
            robots: Some(&parsed),
            strict: true,
            ..Default::default()
        });
        assert!(rep.valid, "preset {} failed: {:?}", preset, rep.findings);
        assert_eq!(rep.score, 100, "preset {} score {}", preset, rep.score);
    }
    assert!(generate_preset("nonexistent", None).is_err());
}

#[test]
fn cli_end_to_end_smoke() {
    let bin = env!("CARGO_BIN_EXE_crawl-policy");
    let ok = Command::new(bin)
        .args([
            "audit",
            "--robots",
            "examples/healthy-robots.txt",
            "--sitemap",
            "examples/healthy-sitemap.xml",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let sim_blocked = Command::new(bin)
        .args([
            "simulate",
            "--robots",
            "examples/healthy-robots.txt",
            "--bot",
            "GPTBot",
            "--path",
            "https://example.com/blog/",
        ])
        .output()
        .unwrap();
    assert_eq!(sim_blocked.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sim_blocked.stdout).contains("Decision: BLOCK"));

    let sim_allowed = Command::new(bin)
        .args([
            "simulate",
            "--robots",
            "examples/healthy-robots.txt",
            "--bot",
            "OAI-SearchBot",
            "--path",
            "/blog/",
        ])
        .output()
        .unwrap();
    assert_eq!(sim_allowed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&sim_allowed.stdout).contains("Decision: ALLOW"));
}
