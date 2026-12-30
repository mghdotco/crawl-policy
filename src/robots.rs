//! RFC 9309 compliant `robots.txt` parser, linear-time matcher, and rule tracer.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Allow,
    Disallow,
}

impl RuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleKind::Allow => "Allow",
            RuleKind::Disallow => "Disallow",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: RuleKind,
    pub pattern: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Group {
    pub user_agents: Vec<String>,
    pub rules: Vec<Rule>,
    pub crawl_delay: Option<(f64, usize)>,
    pub start_line: usize,
}

#[derive(Debug, Clone)]
pub struct SyntaxIssue {
    pub line: usize,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RobotsFile {
    pub groups: Vec<Group>,
    pub sitemaps: Vec<(String, usize)>,
    pub issues: Vec<SyntaxIssue>,
    pub byte_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchDecision {
    pub allowed: bool,
    pub bot: String,
    pub path: String,
    pub matched_group: Option<String>,
    pub winning_rule: Option<Rule>,
    pub tie_broken_by_allow: bool,
    pub crawl_delay_secs: Option<String>,
}

/// Parses a `robots.txt` document following RFC 9309 grouping and comment semantics.
pub fn parse_robots(input: &str) -> RobotsFile {
    let byte_len = input.len();
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);

    let mut groups: Vec<Group> = Vec::new();
    let mut sitemaps: Vec<(String, usize)> = Vec::new();
    let mut issues: Vec<SyntaxIssue> = Vec::new();

    let mut current_idx: Option<usize> = None;
    let mut in_user_agent_header = false;
    let mut seen_agents: HashSet<String> = HashSet::new();

    for (idx, raw_line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = match raw_line.find('#') {
            Some(pos) => &raw_line[..pos],
            None => raw_line,
        };
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some(colon) = trimmed.find(':') else {
            issues.push(SyntaxIssue {
                line: line_no,
                code: "robots-invalid-line",
                message: format!("Missing ':' delimiter in directive {:?}.", trimmed),
            });
            continue;
        };

        let field = trimmed[..colon].trim().to_ascii_lowercase();
        let value = trimmed[colon + 1..].trim();

        match field.as_str() {
            "user-agent" => {
                if value.is_empty() {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-empty-user-agent",
                        message: "User-agent value is empty.".to_string(),
                    });
                    continue;
                }
                let lower = value.to_ascii_lowercase();
                if seen_agents.contains(&lower) {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-duplicate-user-agent-group",
                        message: format!(
                            "User-agent {:?} appears in multiple groups; merge rules into one block for clarity.",
                            value
                        ),
                    });
                } else {
                    seen_agents.insert(lower);
                }

                if in_user_agent_header {
                    if let Some(gi) = current_idx {
                        groups[gi].user_agents.push(value.to_string());
                    }
                } else {
                    groups.push(Group {
                        user_agents: vec![value.to_string()],
                        rules: Vec::new(),
                        crawl_delay: None,
                        start_line: line_no,
                    });
                    current_idx = Some(groups.len() - 1);
                    in_user_agent_header = true;
                }
            }
            "allow" | "disallow" => {
                let Some(gi) = current_idx else {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-rule-before-user-agent",
                        message: format!("{} directive appears before any User-agent.", field),
                    });
                    continue;
                };
                in_user_agent_header = false;
                if value.is_empty() {
                    // Empty Disallow means allow all; empty Allow is a no-op per RFC 9309.
                    continue;
                }
                if !value.starts_with('/') && !value.starts_with('*') {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-pattern-missing-slash",
                        message: format!(
                            "Rule pattern {:?} should start with '/' or '*' per RFC 9309.",
                            value
                        ),
                    });
                }
                let kind = if field == "allow" {
                    RuleKind::Allow
                } else {
                    RuleKind::Disallow
                };
                groups[gi].rules.push(Rule {
                    kind,
                    pattern: value.to_string(),
                    line: line_no,
                });
            }
            "sitemap" => {
                if value.is_empty() {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-empty-sitemap",
                        message: "Sitemap directive URL is empty.".to_string(),
                    });
                } else {
                    sitemaps.push((value.to_string(), line_no));
                }
            }
            "crawl-delay" => {
                let Some(gi) = current_idx else {
                    issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-rule-before-user-agent",
                        message: "Crawl-delay appears before any User-agent.".to_string(),
                    });
                    continue;
                };
                in_user_agent_header = false;
                match value.parse::<f64>() {
                    Ok(secs) if secs >= 0.0 => groups[gi].crawl_delay = Some((secs, line_no)),
                    _ => issues.push(SyntaxIssue {
                        line: line_no,
                        code: "robots-invalid-crawl-delay",
                        message: format!("Invalid Crawl-delay value {:?}.", value),
                    }),
                }
            }
            "host" | "clean-param" => {
                in_user_agent_header = false;
                issues.push(SyntaxIssue {
                    line: line_no,
                    code: "robots-nonstandard-directive",
                    message: format!(
                        "Non-RFC-9309 directive {:?} is ignored by Google and most AI crawlers.",
                        field
                    ),
                });
            }
            _ => {
                if current_idx.is_some() {
                    in_user_agent_header = false;
                }
                issues.push(SyntaxIssue {
                    line: line_no,
                    code: "robots-unknown-directive",
                    message: format!("Unknown directive {:?} in robots.txt.", field),
                });
            }
        }
    }

    RobotsFile {
        groups,
        sitemaps,
        issues,
        byte_len,
    }
}

/// Extracts the path + query component of a URL or normalizes a bare path.
pub fn normalize_path(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let after_scheme = if let Some(pos) = trimmed.find("://") {
        let rest = &trimmed[pos + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return format!("/{}", trimmed);
    };
    let no_frag = match after_scheme.find('#') {
        Some(pos) => &after_scheme[..pos],
        None => after_scheme,
    };
    if no_frag.is_empty() {
        "/".to_string()
    } else {
        no_frag.to_string()
    }
}

/// Linear-time wildcard matcher supporting RFC 9309 `*` (any sequence) and trailing `$` anchor.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let (pat, anchored) = match pattern.strip_suffix('$') {
        Some(stripped) => (stripped, true),
        None => (pattern, false),
    };
    let p_bytes = pat.as_bytes();
    let t_bytes = path.as_bytes();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == t_bytes[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }

        // Prefix match succeeds as soon as the entire unanchored pattern is consumed.
        if !anchored && pi == p_bytes.len() {
            return true;
        }
    }

    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }

    pi == p_bytes.len()
}

/// Returns the effective match score (RFC 9309 specifies longest matching pattern length).
fn effective_match_len(pattern: &str) -> usize {
    pattern.len()
}

impl RobotsFile {
    /// Evaluates whether `bot` may fetch `url_or_path` according to RFC 9309 precedence.
    pub fn evaluate(&self, bot: &str, url_or_path: &str) -> MatchDecision {
        let path = normalize_path(url_or_path);
        let bot_lower = bot.to_ascii_lowercase();

        let mut best_specific_len = 0usize;
        let mut selected_indices: Vec<usize> = Vec::new();
        let mut matched_group_label: Option<String> = None;
        let mut using_wildcard = false;

        for (gi, g) in self.groups.iter().enumerate() {
            for ua in &g.user_agents {
                let ua_lower = ua.to_ascii_lowercase();
                if ua_lower == "*" {
                    continue;
                }
                if bot_lower.contains(&ua_lower) || ua_lower == bot_lower {
                    let len = ua_lower.len();
                    if len > best_specific_len {
                        best_specific_len = len;
                        selected_indices = vec![gi];
                        matched_group_label = Some(ua.clone());
                    } else if len == best_specific_len {
                        selected_indices.push(gi);
                    }
                }
            }
        }

        if selected_indices.is_empty() {
            for (gi, g) in self.groups.iter().enumerate() {
                if g.user_agents.iter().any(|ua| ua.trim() == "*") {
                    selected_indices.push(gi);
                    matched_group_label = Some("*".to_string());
                    using_wildcard = true;
                }
            }
        }

        let _ = using_wildcard;

        let mut best_rule: Option<Rule> = None;
        let mut best_len = 0usize;
        let mut tie_broken_by_allow = false;
        let mut crawl_delay_secs: Option<String> = None;

        for gi in selected_indices {
            let group = &self.groups[gi];
            if crawl_delay_secs.is_none() {
                if let Some((secs, _)) = group.crawl_delay {
                    crawl_delay_secs = Some(format!("{}", secs));
                }
            }
            for rule in &group.rules {
                if pattern_matches(&rule.pattern, &path) {
                    let len = effective_match_len(&rule.pattern);
                    if best_rule.is_none() || len > best_len {
                        best_len = len;
                        best_rule = Some(rule.clone());
                        tie_broken_by_allow = false;
                    } else if len == best_len {
                        if let Some(prev) = &best_rule {
                            if prev.kind == RuleKind::Disallow && rule.kind == RuleKind::Allow {
                                best_rule = Some(rule.clone());
                                tie_broken_by_allow = true;
                            } else if prev.kind == RuleKind::Allow
                                && rule.kind == RuleKind::Disallow
                            {
                                tie_broken_by_allow = true;
                            }
                        }
                    }
                }
            }
        }

        let allowed = match &best_rule {
            Some(r) => r.kind == RuleKind::Allow,
            None => true,
        };

        MatchDecision {
            allowed,
            bot: bot.to_string(),
            path,
            matched_group: matched_group_label,
            winning_rule: best_rule,
            tie_broken_by_allow,
            crawl_delay_secs,
        }
    }

    /// Returns true if any `Disallow` and `Allow` pair in the same group has identical pattern length.
    pub fn find_exact_ties(&self) -> Vec<(String, Rule, Rule)> {
        let mut ties = Vec::new();
        for g in &self.groups {
            let label = g.user_agents.join(", ");
            for a in &g.rules {
                if a.kind != RuleKind::Allow {
                    continue;
                }
                for d in &g.rules {
                    if d.kind == RuleKind::Disallow && a.pattern == d.pattern {
                        ties.push((label.clone(), a.clone(), d.clone()));
                    }
                }
            }
        }
        ties
    }
}
