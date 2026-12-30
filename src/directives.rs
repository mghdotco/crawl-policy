//! Parser for page-level `meta robots` and `X-Robots-Tag` fixture CSV files.
//!
//! Expected CSV columns (with optional header row):
//! `url,source,content`
//!
//! Example:
//! `https://example.com/private/,meta,"noindex, nofollow"`
//! `https://example.com/report.pdf,x-robots-tag,"googlebot: noindex, noarchive"`

#[derive(Debug, Clone)]
pub struct PageDirective {
    pub url: String,
    pub source: String,
    pub agent: Option<String>,
    pub raw_content: String,
    pub tokens: Vec<String>,
    pub line: usize,
}

impl PageDirective {
    pub fn is_noindex(&self) -> bool {
        self.tokens.iter().any(|t| t == "noindex" || t == "none")
    }

    pub fn is_nofollow(&self) -> bool {
        self.tokens.iter().any(|t| t == "nofollow" || t == "none")
    }

    pub fn is_noai(&self) -> bool {
        self.tokens.iter().any(|t| t == "noai" || t == "noimageai")
    }
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// Parses page-level robots directives from CSV lines.
pub fn parse_directives_csv(input: &str) -> Vec<PageDirective> {
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut out = Vec::new();

    for (idx, raw) in stripped.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols = split_csv_row(trimmed);
        if cols.len() < 3 {
            continue;
        }
        if idx == 0 && cols[0].eq_ignore_ascii_case("url") {
            continue;
        }
        let url = cols[0].clone();
        let source = cols[1].to_ascii_lowercase();
        let raw_content = cols[2].clone();

        // Support optional bot prefix in X-Robots-Tag (e.g., "googlebot: noindex, nofollow").
        let (agent, directive_part) = if let Some(colon) = raw_content.find(':') {
            let prefix = raw_content[..colon].trim();
            if !prefix.is_empty()
                && !prefix.contains(',')
                && !prefix.contains(' ')
                && !matches!(
                    prefix.to_ascii_lowercase().as_str(),
                    "max-snippet" | "max-image-preview" | "max-video-preview" | "unavailable_after"
                )
            {
                (Some(prefix.to_ascii_lowercase()), &raw_content[colon + 1..])
            } else {
                (None, raw_content.as_str())
            }
        } else {
            (None, raw_content.as_str())
        };

        let tokens = directive_part
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        out.push(PageDirective {
            url,
            source,
            agent,
            raw_content,
            tokens,
            line: idx + 1,
        });
    }

    out
}
