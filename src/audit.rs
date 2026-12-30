//! Cross-layer policy auditor, matrix simulator, diff engine, and robots.txt preset generator.

use std::collections::{HashMap, HashSet};

use crate::bots::{BotCategory, KNOWN_BOTS};
use crate::directives::PageDirective;
use crate::robots::{normalize_path, parse_robots, MatchDecision, RobotsFile};
use crate::sitemap::{
    is_valid_changefreq, is_valid_lastmod, is_valid_priority, SitemapDocument, SitemapKind,
};

const MAX_ROBOTS_BYTES: usize = 500 * 1024;
const MAX_SITEMAP_URLS: usize = 50_000;
const MAX_SITEMAP_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub layer: String,
    pub source: String,
    pub line: Option<usize>,
    pub message: String,
    pub fix: String,
    pub impact: i32,
}

#[derive(Debug, Clone)]
pub struct MatrixRow {
    pub bot: String,
    pub operator: String,
    pub category: String,
    pub decisions: Vec<MatchDecision>,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub robots_source: Option<String>,
    pub sitemap_source: Option<String>,
    pub directives_source: Option<String>,
    pub score: i32,
    pub grade: String,
    pub valid: bool,
    pub errors: usize,
    pub warnings: usize,
    pub info: usize,
    pub sitemap_url_count: usize,
    pub paths: Vec<String>,
    pub matrix: Vec<MatrixRow>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditInput<'a> {
    pub robots_source: Option<&'a str>,
    pub robots: Option<&'a RobotsFile>,
    pub sitemap_source: Option<&'a str>,
    pub sitemap: Option<&'a SitemapDocument>,
    pub directives_source: Option<&'a str>,
    pub directives: &'a [PageDirective],
    pub paths: &'a [String],
    pub origin: Option<&'a str>,
    pub strict: bool,
}

#[derive(Debug, Clone)]
pub struct DiffResult {
    pub base_score: i32,
    pub head_score: i32,
    pub newly_blocked: Vec<(String, String)>,
    pub newly_allowed: Vec<(String, String)>,
    pub new_errors: Vec<String>,
    pub sitemap_delta: isize,
    pub has_regression: bool,
}

pub fn letter_grade(score: i32) -> &'static str {
    match score {
        95..=100 => "A+",
        90..=94 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

fn origin_of(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let rest = &url[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    Some(format!(
        "{}://{}",
        url[..scheme_end].to_ascii_lowercase(),
        rest[..host_end].to_ascii_lowercase()
    ))
}

pub fn build_matrix(robots: &RobotsFile, paths: &[String]) -> Vec<MatrixRow> {
    KNOWN_BOTS
        .iter()
        .map(|bot| {
            let decisions = paths
                .iter()
                .map(|p| robots.evaluate(bot.token, p))
                .collect();
            MatrixRow {
                bot: bot.token.to_string(),
                operator: bot.operator.to_string(),
                category: bot.category.as_str().to_string(),
                decisions,
            }
        })
        .collect()
}

pub fn run_audit(input: AuditInput<'_>) -> AuditReport {
    let mut findings: Vec<Finding> = Vec::new();
    let mut add = |rule: &str,
                   severity: Severity,
                   layer: &str,
                   source: &str,
                   line: Option<usize>,
                   message: String,
                   fix: &str,
                   impact: i32| {
        findings.push(Finding {
            rule: rule.to_string(),
            severity,
            layer: layer.to_string(),
            source: source.to_string(),
            line,
            message,
            fix: fix.to_string(),
            impact,
        });
    };

    let matrix_paths: Vec<String> = if input.paths.is_empty() {
        vec!["/".to_string()]
    } else {
        input.paths.iter().map(|p| normalize_path(p)).collect()
    };

    let mut matrix = Vec::new();
    let rsrc = input.robots_source.unwrap_or("robots.txt");
    let ssrc = input.sitemap_source.unwrap_or("sitemap.xml");
    let dsrc = input.directives_source.unwrap_or("directives.csv");

    if let Some(robots) = input.robots {
        if robots.byte_len > MAX_ROBOTS_BYTES {
            add(
                "robots-file-too-large",
                Severity::Error,
                "robots",
                rsrc,
                None,
                format!(
                    "robots.txt is {} bytes (exceeds Google's 500 KiB parsing cap).",
                    robots.byte_len
                ),
                "Consolidate wildcard patterns and remove obsolete rules to keep robots.txt under 500 KiB.",
                18,
            );
        }

        for iss in &robots.issues {
            let sev = match iss.code {
                "robots-invalid-line"
                | "robots-rule-before-user-agent"
                | "robots-empty-user-agent" => Severity::Error,
                "robots-unknown-directive"
                | "robots-duplicate-user-agent-group"
                | "robots-invalid-crawl-delay" => Severity::Warning,
                _ => Severity::Info,
            };
            let impact = match sev {
                Severity::Error => 12,
                Severity::Warning => 6,
                Severity::Info => 2,
            };
            add(
                iss.code,
                sev,
                "robots",
                rsrc,
                Some(iss.line),
                iss.message.clone(),
                "Fix the directive syntax to comply with RFC 9309.",
                impact,
            );
        }

        for (sm_url, line) in &robots.sitemaps {
            if sm_url.starts_with("http://") {
                add(
                    "robots-sitemap-insecure",
                    Severity::Warning,
                    "robots",
                    rsrc,
                    Some(*line),
                    format!("Sitemap URL {:?} uses HTTP instead of HTTPS.", sm_url),
                    "Serve and advertise sitemaps over HTTPS.",
                    6,
                );
            } else if !sm_url.starts_with("https://") {
                add(
                    "robots-sitemap-relative",
                    Severity::Error,
                    "robots",
                    rsrc,
                    Some(*line),
                    format!("Sitemap directive {:?} must be an absolute URL.", sm_url),
                    "Specify the full absolute URL (e.g., https://example.com/sitemap.xml).",
                    10,
                );
            }
        }

        if robots.sitemaps.is_empty() {
            add(
                "robots-missing-sitemap",
                Severity::Info,
                "robots",
                rsrc,
                None,
                "No Sitemap: directive declared in robots.txt.".to_string(),
                "Add `Sitemap: https://your-domain.example/sitemap.xml` at the end of robots.txt.",
                3,
            );
        }

        for g in &robots.groups {
            if let Some((delay, line)) = g.crawl_delay {
                for ua in &g.user_agents {
                    if ua.eq_ignore_ascii_case("googlebot")
                        || ua.eq_ignore_ascii_case("oai-searchbot")
                        || ua.eq_ignore_ascii_case("claudebot")
                        || ua.eq_ignore_ascii_case("gptbot")
                    {
                        add(
                            "robots-crawl-delay-ignored",
                            Severity::Info,
                            "robots",
                            rsrc,
                            Some(line),
                            format!(
                                "Crawl-delay: {} in group {:?} is ignored by {}.",
                                delay, ua, ua
                            ),
                            "Use server-level rate limiting or Search Console crawl rate controls instead.",
                            2,
                        );
                    }
                }
            }
        }

        for (group_label, allow_rule, disallow_rule) in robots.find_exact_ties() {
            add(
                "robots-allow-disallow-tie",
                Severity::Warning,
                "robots",
                rsrc,
                Some(allow_rule.line),
                format!(
                    "Exact pattern tie for {:?} in group {:?} (Allow line {}, Disallow line {}); RFC 9309 lets Allow win.",
                    allow_rule.pattern, group_label, allow_rule.line, disallow_rule.line
                ),
                "Remove the redundant Disallow rule so intent is unambiguous.",
                5,
            );
        }

        matrix = build_matrix(robots, &matrix_paths);

        // Check homepage/root accessibility for core search and AI-search bots.
        let google_root = robots.evaluate("Googlebot", "/");
        if !google_root.allowed {
            add(
                "robots-search-root-blocked",
                Severity::Error,
                "robots",
                rsrc,
                google_root.winning_rule.as_ref().map(|r| r.line),
                "Primary search crawler Googlebot is blocked from '/'.".to_string(),
                "Remove `Disallow: /` for Googlebot / `*` unless the site is intentionally private or staging.",
                35,
            );
        }

        let blocked_ai_search: Vec<&str> = KNOWN_BOTS
            .iter()
            .filter(|b| b.category == BotCategory::AiSearch)
            .filter(|b| !robots.evaluate(b.token, "/").allowed)
            .map(|b| b.token)
            .collect();
        if !blocked_ai_search.is_empty() {
            add(
                "robots-ai-search-blocked",
                Severity::Warning,
                "geo",
                rsrc,
                None,
                format!(
                    "AI-search citation crawler(s) blocked from '/': {}.",
                    blocked_ai_search.join(", ")
                ),
                "If you want visibility in AI answers while blocking training, Allow OAI-SearchBot/Claude-SearchBot/PerplexityBot separately from GPTBot/ClaudeBot.",
                10,
            );
        }

        // Detect common OpenAI / Anthropic training vs search mix-up.
        let gpt_train = robots.evaluate("GPTBot", "/").allowed;
        let oai_search = robots.evaluate("OAI-SearchBot", "/").allowed;
        if gpt_train && !oai_search {
            add(
                "robots-training-vs-search-mismatch",
                Severity::Warning,
                "geo",
                rsrc,
                None,
                "GPTBot (training) is ALLOWED on '/' while OAI-SearchBot (search citations) is BLOCKED."
                    .to_string(),
                "Review whether you intended to block training while keeping search citations enabled.",
                8,
            );
        }
        let claude_train = robots.evaluate("ClaudeBot", "/").allowed;
        let claude_search = robots.evaluate("Claude-SearchBot", "/").allowed;
        if claude_train && !claude_search {
            add(
                "robots-training-vs-search-mismatch",
                Severity::Warning,
                "geo",
                rsrc,
                None,
                "ClaudeBot (training) is ALLOWED on '/' while Claude-SearchBot (search citations) is BLOCKED."
                    .to_string(),
                "Align ClaudeBot and Claude-SearchBot rules with your intended AI citation policy.",
                8,
            );
        }
    }

    let mut sitemap_url_count = 0usize;
    if let Some(sm) = input.sitemap {
        if let Some(err) = &sm.parse_error {
            add(
                "sitemap-parse-error",
                Severity::Error,
                "sitemap",
                ssrc,
                None,
                err.clone(),
                "Ensure the sitemap is well-formed XML with a <urlset> or <sitemapindex> root element.",
                30,
            );
        }
        if sm.byte_len > MAX_SITEMAP_BYTES {
            add(
                "sitemap-file-too-large",
                Severity::Error,
                "sitemap",
                ssrc,
                None,
                format!(
                    "Sitemap exceeds 50 MiB uncompressed cap ({} bytes).",
                    sm.byte_len
                ),
                "Split into multiple sitemaps referenced by a <sitemapindex>.",
                20,
            );
        }
        sitemap_url_count = match sm.kind {
            SitemapKind::UrlSet => sm.urls.len(),
            SitemapKind::SitemapIndex => sm.child_sitemaps.len(),
            SitemapKind::Unknown => 0,
        };
        if sm.parse_error.is_none() && sitemap_url_count == 0 {
            add(
                "sitemap-empty",
                Severity::Warning,
                "sitemap",
                ssrc,
                None,
                "Sitemap contains zero <url> or <sitemap> entries.".to_string(),
                "Populate the sitemap with canonical indexable URLs.",
                10,
            );
        }
        if sitemap_url_count > MAX_SITEMAP_URLS {
            add(
                "sitemap-too-many-urls",
                Severity::Error,
                "sitemap",
                ssrc,
                None,
                format!(
                    "Sitemap contains {} entries (spec limit is 50,000).",
                    sitemap_url_count
                ),
                "Shard entries into multiple sitemap files indexed by a <sitemapindex>.",
                20,
            );
        }

        let mut seen_locs: HashSet<String> = HashSet::new();
        let mut alt_map: HashMap<String, HashSet<String>> = HashMap::new();
        let expected_origin = input.origin.and_then(origin_of);

        for u in &sm.urls {
            if u.loc.is_empty() {
                add(
                    "sitemap-empty-loc",
                    Severity::Error,
                    "sitemap",
                    ssrc,
                    Some(u.line),
                    "Sitemap <url> entry is missing <loc>.".to_string(),
                    "Add a canonical HTTPS <loc> element inside every <url>.",
                    8,
                );
                continue;
            }
            if !seen_locs.insert(u.loc.clone()) {
                add(
                    "sitemap-duplicate-loc",
                    Severity::Warning,
                    "sitemap",
                    ssrc,
                    Some(u.line),
                    format!("Duplicate <loc> entry: {}", u.loc),
                    "Deduplicate sitemap URLs to preserve crawl budget.",
                    5,
                );
            }
            if u.loc.starts_with("http://") {
                add(
                    "sitemap-insecure-url",
                    Severity::Warning,
                    "sitemap",
                    ssrc,
                    Some(u.line),
                    format!("Non-HTTPS URL in sitemap: {}", u.loc),
                    "List canonical HTTPS URLs in sitemaps.",
                    6,
                );
            } else if !u.loc.starts_with("https://") {
                add(
                    "sitemap-relative-url",
                    Severity::Error,
                    "sitemap",
                    ssrc,
                    Some(u.line),
                    format!("Relative or invalid URL in sitemap: {}", u.loc),
                    "Use absolute HTTPS URLs in <loc>.",
                    8,
                );
            }
            if u.loc.contains('#') {
                add(
                    "sitemap-fragment-url",
                    Severity::Warning,
                    "sitemap",
                    ssrc,
                    Some(u.line),
                    format!("URL contains a fragment identifier '#': {}", u.loc),
                    "Strip URL fragments from sitemap entries.",
                    5,
                );
            }
            if let Some(exp) = &expected_origin {
                if let Some(actual) = origin_of(&u.loc) {
                    if &actual != exp {
                        add(
                            "sitemap-cross-origin-loc",
                            Severity::Warning,
                            "sitemap",
                            ssrc,
                            Some(u.line),
                            format!(
                                "URL origin {} does not match expected origin {}.",
                                actual, exp
                            ),
                            "Ensure sitemap entries belong to the verified site origin.",
                            6,
                        );
                    }
                }
            }
            if let Some(lm) = &u.lastmod {
                if !is_valid_lastmod(lm) {
                    add(
                        "sitemap-invalid-lastmod",
                        Severity::Warning,
                        "sitemap",
                        ssrc,
                        Some(u.line),
                        format!("Invalid W3C <lastmod> date {:?} for {}.", lm, u.loc),
                        "Format <lastmod> as YYYY-MM-DD or full ISO 8601 timestamp.",
                        4,
                    );
                }
            }
            if let Some(cf) = &u.changefreq {
                if !is_valid_changefreq(cf) {
                    add(
                        "sitemap-invalid-changefreq",
                        Severity::Warning,
                        "sitemap",
                        ssrc,
                        Some(u.line),
                        format!("Invalid <changefreq> value {:?} for {}.", cf, u.loc),
                        "Use one of: always, hourly, daily, weekly, monthly, yearly, never.",
                        3,
                    );
                }
            }
            if let Some(pr) = &u.priority {
                if !is_valid_priority(pr) {
                    add(
                        "sitemap-invalid-priority",
                        Severity::Warning,
                        "sitemap",
                        ssrc,
                        Some(u.line),
                        format!("Invalid <priority> value {:?} (must be 0.0–1.0).", pr),
                        "Set <priority> between 0.0 and 1.0 or omit it.",
                        3,
                    );
                }
            }
            if !u.alternates.is_empty() {
                let has_self = u.alternates.iter().any(|a| a.href == u.loc);
                if !has_self {
                    add(
                        "sitemap-hreflang-missing-self",
                        Severity::Warning,
                        "sitemap",
                        ssrc,
                        Some(u.line),
                        format!(
                            "Hreflang cluster on {} is missing a self-referencing alternate.",
                            u.loc
                        ),
                        "Include an xhtml:link whose href matches <loc>.",
                        5,
                    );
                }
                let set = alt_map.entry(u.loc.clone()).or_default();
                for a in &u.alternates {
                    set.insert(a.href.clone());
                }
            }
        }

        // Check hreflang reciprocity across entries present in this sitemap.
        for (src_url, targets) in &alt_map {
            for target in targets {
                if target == src_url {
                    continue;
                }
                if let Some(back_links) = alt_map.get(target) {
                    if !back_links.contains(src_url) {
                        add(
                            "sitemap-hreflang-non-reciprocal",
                            Severity::Warning,
                            "sitemap",
                            ssrc,
                            None,
                            format!(
                                "Non-reciprocal hreflang: {} references {} without return link.",
                                src_url, target
                            ),
                            "Add matching bidirectional xhtml:link hreflang alternates on both URLs.",
                            6,
                        );
                    }
                }
            }
        }

        // Cross-layer: sitemap URLs vs robots.txt
        if let Some(robots) = input.robots {
            if let Some(sm_name) = input.sitemap_source {
                let base = sm_name.rsplit('/').next().unwrap_or(sm_name);
                if !robots.sitemaps.is_empty()
                    && !robots.sitemaps.iter().any(|(u, _)| u.ends_with(base))
                {
                    add(
                        "cross-sitemap-not-listed-in-robots",
                        Severity::Info,
                        "cross-layer",
                        rsrc,
                        None,
                        format!(
                            "Audited sitemap {:?} is not listed in robots.txt Sitemap: lines.",
                            sm_name
                        ),
                        "Add the sitemap URL to robots.txt so crawlers discover it automatically.",
                        2,
                    );
                }
            }

            for u in &sm.urls {
                if u.loc.is_empty() {
                    continue;
                }
                let gb = robots.evaluate("Googlebot", &u.loc);
                if !gb.allowed {
                    let rule_desc = gb
                        .winning_rule
                        .as_ref()
                        .map(|r| format!("{} {} (line {})", r.kind.as_str(), r.pattern, r.line))
                        .unwrap_or_default();
                    add(
                        "cross-sitemap-blocked-by-robots",
                        Severity::Error,
                        "cross-layer",
                        ssrc,
                        Some(u.line),
                        format!(
                            "Sitemap URL {} is BLOCKED for Googlebot by robots.txt rule [{}].",
                            u.loc, rule_desc
                        ),
                        "Remove the URL from sitemap.xml or allow it in robots.txt.",
                        15,
                    );
                } else {
                    let blocked_ai: Vec<&str> = KNOWN_BOTS
                        .iter()
                        .filter(|b| b.category == BotCategory::AiSearch)
                        .filter(|b| !robots.evaluate(b.token, &u.loc).allowed)
                        .map(|b| b.token)
                        .collect();
                    if !blocked_ai.is_empty() {
                        add(
                            "cross-sitemap-blocked-ai-search",
                            Severity::Warning,
                            "cross-layer",
                            ssrc,
                            Some(u.line),
                            format!(
                                "Sitemap URL {} is blocked for AI-search bot(s): {}.",
                                u.loc,
                                blocked_ai.join(", ")
                            ),
                            "Either remove non-citation URLs from the sitemap or allow AI-search bots on them.",
                            7,
                        );
                    }
                }
            }
        }
    }

    // Cross-layer: meta robots / X-Robots-Tag vs sitemap & robots.txt
    if !input.directives.is_empty() {
        let sm_locs: HashSet<&str> = input
            .sitemap
            .map(|s| s.urls.iter().map(|u| u.loc.as_str()).collect())
            .unwrap_or_default();

        for d in input.directives {
            let applies_to_google = d.agent.is_none() || d.agent.as_deref() == Some("googlebot");
            if d.is_noindex() && applies_to_google {
                if sm_locs.contains(d.url.as_str()) {
                    add(
                        "cross-sitemap-noindex-conflict",
                        Severity::Error,
                        "cross-layer",
                        dsrc,
                        Some(d.line),
                        format!(
                            "URL {} is listed in sitemap.xml AND marked '{}' via {}.",
                            d.url, d.raw_content, d.source
                        ),
                        "Remove noindex URLs from sitemap.xml so crawlers receive consistent signals.",
                        14,
                    );
                }
                if let Some(robots) = input.robots {
                    let decision = robots.evaluate("Googlebot", &d.url);
                    if !decision.allowed {
                        add(
                            "cross-robots-blocks-noindex-discovery",
                            Severity::Warning,
                            "cross-layer",
                            dsrc,
                            Some(d.line),
                            format!(
                                "URL {} is blocked by robots.txt AND has '{}' ({}); crawlers cannot fetch the page to see noindex.",
                                d.url, d.raw_content, d.source
                            ),
                            "Allow crawling in robots.txt temporarily so Googlebot can observe noindex and drop the URL.",
                            9,
                        );
                    }
                }
            }
        }
    }

    let mut penalty = 0i32;
    let (mut errors, mut warnings, mut info) = (0usize, 0usize, 0usize);
    for f in &findings {
        penalty += f.impact;
        match f.severity {
            Severity::Error => errors += 1,
            Severity::Warning => warnings += 1,
            Severity::Info => info += 1,
        }
    }
    let score = (100 - penalty).clamp(0, 100);
    let valid = errors == 0 && (!input.strict || warnings == 0);

    AuditReport {
        robots_source: input.robots_source.map(str::to_string),
        sitemap_source: input.sitemap_source.map(str::to_string),
        directives_source: input.directives_source.map(str::to_string),
        score,
        grade: letter_grade(score).to_string(),
        valid,
        errors,
        warnings,
        info,
        sitemap_url_count,
        paths: matrix_paths,
        matrix,
        findings,
    }
}

/// Compares a baseline policy snapshot against a candidate head policy snapshot.
pub fn diff_policies(
    base_robots: &RobotsFile,
    head_robots: &RobotsFile,
    base_sitemap: Option<&SitemapDocument>,
    head_sitemap: Option<&SitemapDocument>,
    paths: &[String],
) -> DiffResult {
    let base_rep = run_audit(AuditInput {
        robots_source: Some("base/robots.txt"),
        robots: Some(base_robots),
        sitemap_source: base_sitemap.map(|_| "base/sitemap.xml"),
        sitemap: base_sitemap,
        paths,
        ..Default::default()
    });
    let head_rep = run_audit(AuditInput {
        robots_source: Some("head/robots.txt"),
        robots: Some(head_robots),
        sitemap_source: head_sitemap.map(|_| "head/sitemap.xml"),
        sitemap: head_sitemap,
        paths,
        ..Default::default()
    });

    let eval_paths: Vec<String> = if paths.is_empty() {
        vec!["/".to_string()]
    } else {
        paths.iter().map(|p| normalize_path(p)).collect()
    };

    let mut newly_blocked = Vec::new();
    let mut newly_allowed = Vec::new();
    for bot in KNOWN_BOTS {
        for p in &eval_paths {
            let b = base_robots.evaluate(bot.token, p).allowed;
            let h = head_robots.evaluate(bot.token, p).allowed;
            if b && !h {
                newly_blocked.push((bot.token.to_string(), p.clone()));
            } else if !b && h {
                newly_allowed.push((bot.token.to_string(), p.clone()));
            }
        }
    }

    let base_errs: HashSet<String> = base_rep
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .map(|f| format!("{}:{}", f.rule, f.message))
        .collect();
    let new_errors: Vec<String> = head_rep
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .filter(|f| !base_errs.contains(&format!("{}:{}", f.rule, f.message)))
        .map(|f| format!("[{}] {}", f.rule, f.message))
        .collect();

    let sitemap_delta = head_rep.sitemap_url_count as isize - base_rep.sitemap_url_count as isize;
    let has_regression =
        head_rep.score < base_rep.score || !new_errors.is_empty() || !newly_blocked.is_empty();

    DiffResult {
        base_score: base_rep.score,
        head_score: head_rep.score,
        newly_blocked,
        newly_allowed,
        new_errors,
        sitemap_delta,
        has_regression,
    }
}

/// Generates an annotated RFC 9309 `robots.txt` preset tailored to a GEO/AI crawling strategy.
pub fn generate_preset(name: &str, sitemap_url: Option<&str>) -> Result<String, String> {
    let sm_line = format!(
        "\nSitemap: {}\n",
        sitemap_url.unwrap_or("https://example.com/sitemap.xml")
    );
    let body = match name.to_ascii_lowercase().as_str() {
        "open" => {
            "# Open search + AI-search + AI-training policy\n\
             User-agent: *\n\
             Allow: /\n\
             Disallow: /admin/\n\
             Disallow: /api/\n"
                .to_string()
        }
        "balanced-ai" => {
            "# Balanced GEO/AEO policy: allow search & AI answer citations, rate-protect private routes\n\
             User-agent: Googlebot\n\
             User-agent: Bingbot\n\
             User-agent: OAI-SearchBot\n\
             User-agent: Claude-SearchBot\n\
             User-agent: PerplexityBot\n\
             User-agent: Applebot\n\
             Allow: /\n\
             Disallow: /admin/\n\
             Disallow: /api/\n\n\
             User-agent: *\n\
             Allow: /\n\
             Disallow: /admin/\n\
             Disallow: /api/\n\
             Disallow: /search?\n"
                .to_string()
        }
        "block-training-allow-search" => {
            "# Block LLM training crawlers while keeping Google, Bing, and AI-search citations indexed\n\
             User-agent: GPTBot\n\
             User-agent: ClaudeBot\n\
             User-agent: Google-Extended\n\
             User-agent: Applebot-Extended\n\
             User-agent: CCBot\n\
             User-agent: Bytespider\n\
             User-agent: Meta-ExternalAgent\n\
             Disallow: /\n\n\
             User-agent: OAI-SearchBot\n\
             User-agent: Claude-SearchBot\n\
             User-agent: PerplexityBot\n\
             User-agent: Googlebot\n\
             User-agent: Bingbot\n\
             Allow: /\n\
             Disallow: /admin/\n\
             Disallow: /api/\n\n\
             User-agent: *\n\
             Allow: /\n\
             Disallow: /admin/\n\
             Disallow: /api/\n"
                .to_string()
        }
        "strict-private" => {
            "# Staging / private environment — block all crawlers\n\
             User-agent: *\n\
             Disallow: /\n"
                .to_string()
        }
        other => {
            return Err(format!(
                "Unknown preset {:?}. Expected: open, balanced-ai, block-training-allow-search, strict-private",
                other
            ));
        }
    };
    if name.eq_ignore_ascii_case("strict-private") {
        Ok(body)
    } else {
        Ok(format!("{}{}", body, sm_line))
    }
}

pub fn quick_parse_robots(raw: &str) -> RobotsFile {
    parse_robots(raw)
}
