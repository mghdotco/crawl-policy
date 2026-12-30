//! Zero-dependency streaming XML sitemap and sitemapindex parser & validator.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SitemapKind {
    UrlSet,
    SitemapIndex,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct HreflangLink {
    pub lang: String,
    pub href: String,
}

#[derive(Debug, Clone)]
pub struct SitemapUrl {
    pub loc: String,
    pub lastmod: Option<String>,
    pub changefreq: Option<String>,
    pub priority: Option<String>,
    pub alternates: Vec<HreflangLink>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct SitemapDocument {
    pub kind: SitemapKind,
    pub urls: Vec<SitemapUrl>,
    pub child_sitemaps: Vec<(String, Option<String>, usize)>,
    pub byte_len: usize,
    pub parse_error: Option<String>,
}

const VALID_CHANGEFREQ: &[&str] = &[
    "always", "hourly", "daily", "weekly", "monthly", "yearly", "never",
];

pub fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            let replacement = match ent {
                "amp" => Some("&"),
                "lt" => Some("<"),
                "gt" => Some(">"),
                "quot" => Some("\""),
                "apos" => Some("'"),
                _ => None,
            };
            if let Some(r) = replacement {
                out.push_str(r);
                rest = &after[semi + 1..];
                continue;
            }
            if let Some(num) = ent.strip_prefix("#x") {
                if let Ok(code) = u32::from_str_radix(num, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        rest = &after[semi + 1..];
                        continue;
                    }
                }
            } else if let Some(num) = ent.strip_prefix('#') {
                if let Ok(code) = num.parse::<u32>() {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        rest = &after[semi + 1..];
                        continue;
                    }
                }
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn line_at(src: &str, byte_offset: usize) -> usize {
    src[..byte_offset.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    let mut rest = attrs;
    while !rest.is_empty() {
        rest = rest.trim_start();
        let eq = rest.find('=')?;
        let key = rest[..eq].trim();
        rest = rest[eq + 1..].trim_start();
        let quote = rest.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        rest = &rest[quote.len_utf8()..];
        let end = rest.find(quote)?;
        let val = &rest[..end];
        rest = &rest[end + quote.len_utf8()..];
        if key.eq_ignore_ascii_case(name) {
            return Some(decode_xml_entities(val.trim()));
        }
    }
    None
}

fn local_tag_name(raw: &str) -> &str {
    match raw.rfind(':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    }
}

/// Parses an XML `<urlset>` or `<sitemapindex>` document without external dependencies.
pub fn parse_sitemap(input: &str) -> SitemapDocument {
    let byte_len = input.len();
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut doc = SitemapDocument {
        kind: SitemapKind::Unknown,
        urls: Vec::new(),
        child_sitemaps: Vec::new(),
        byte_len,
        parse_error: None,
    };

    let mut pos = 0usize;
    let mut in_url = false;
    let mut in_sitemap = false;
    let mut current_url: Option<SitemapUrl> = None;
    let mut current_sm: Option<(String, Option<String>, usize)> = None;
    let mut active_leaf: Option<String> = None;
    let mut leaf_buf = String::new();

    while pos < src.len() {
        let Some(rel_lt) = src[pos..].find('<') else {
            if active_leaf.is_some() {
                leaf_buf.push_str(&src[pos..]);
            }
            break;
        };
        let lt = pos + rel_lt;
        if active_leaf.is_some() {
            leaf_buf.push_str(&src[pos..lt]);
        }

        if src[lt..].starts_with("<!--") {
            let Some(end) = src[lt + 4..].find("-->") else {
                doc.parse_error = Some("Unclosed XML comment.".to_string());
                return doc;
            };
            pos = lt + 4 + end + 3;
            continue;
        }
        if src[lt..].starts_with("<![CDATA[") {
            let Some(end) = src[lt + 9..].find("]]>") else {
                doc.parse_error = Some("Unclosed CDATA section.".to_string());
                return doc;
            };
            if active_leaf.is_some() {
                leaf_buf.push_str(&src[lt + 9..lt + 9 + end]);
            }
            pos = lt + 9 + end + 3;
            continue;
        }
        if src[lt..].starts_with("<?") {
            let Some(end) = src[lt + 2..].find("?>") else {
                doc.parse_error = Some("Unclosed XML processing instruction.".to_string());
                return doc;
            };
            pos = lt + 2 + end + 2;
            continue;
        }

        let Some(rel_gt) = src[lt + 1..].find('>') else {
            doc.parse_error = Some("Unclosed XML tag.".to_string());
            return doc;
        };
        let gt = lt + 1 + rel_gt;
        let inner = src[lt + 1..gt].trim();
        pos = gt + 1;

        if inner.is_empty() {
            continue;
        }

        if let Some(close_raw) = inner.strip_prefix('/') {
            let name = local_tag_name(close_raw.trim()).to_ascii_lowercase();
            if let Some(leaf) = active_leaf.take() {
                let text = decode_xml_entities(leaf_buf.trim());
                leaf_buf.clear();
                if in_url {
                    if let Some(u) = current_url.as_mut() {
                        match leaf.as_str() {
                            "loc" => u.loc = text,
                            "lastmod" => u.lastmod = Some(text),
                            "changefreq" => u.changefreq = Some(text),
                            "priority" => u.priority = Some(text),
                            _ => {}
                        }
                    }
                } else if in_sitemap {
                    if let Some(sm) = current_sm.as_mut() {
                        match leaf.as_str() {
                            "loc" => sm.0 = text,
                            "lastmod" => sm.1 = Some(text),
                            _ => {}
                        }
                    }
                }
            }
            if name == "url" && in_url {
                in_url = false;
                if let Some(u) = current_url.take() {
                    doc.urls.push(u);
                }
            } else if name == "sitemap" && in_sitemap {
                in_sitemap = false;
                if let Some(sm) = current_sm.take() {
                    doc.child_sitemaps.push(sm);
                }
            }
            continue;
        }

        let self_closing = inner.ends_with('/');
        let tag_body = inner.strip_suffix('/').unwrap_or(inner).trim();
        let (raw_name, attrs) = match tag_body.find(|c: char| c.is_whitespace()) {
            Some(ws) => (&tag_body[..ws], &tag_body[ws..]),
            None => (tag_body, ""),
        };
        let local = local_tag_name(raw_name).to_ascii_lowercase();
        let full_lower = raw_name.to_ascii_lowercase();

        match local.as_str() {
            "urlset" if doc.kind == SitemapKind::Unknown => doc.kind = SitemapKind::UrlSet,
            "sitemapindex" if doc.kind == SitemapKind::Unknown => {
                doc.kind = SitemapKind::SitemapIndex
            }
            "url" if !self_closing => {
                in_url = true;
                current_url = Some(SitemapUrl {
                    loc: String::new(),
                    lastmod: None,
                    changefreq: None,
                    priority: None,
                    alternates: Vec::new(),
                    line: line_at(src, lt),
                });
            }
            "sitemap" if !self_closing => {
                in_sitemap = true;
                current_sm = Some((String::new(), None, line_at(src, lt)));
            }
            "link" if in_url && (full_lower == "xhtml:link" || full_lower.ends_with(":link")) => {
                let rel = extract_attr(attrs, "rel").unwrap_or_default();
                let lang = extract_attr(attrs, "hreflang").unwrap_or_default();
                let href = extract_attr(attrs, "href").unwrap_or_default();
                if rel.eq_ignore_ascii_case("alternate") && !lang.is_empty() && !href.is_empty() {
                    if let Some(u) = current_url.as_mut() {
                        u.alternates.push(HreflangLink { lang, href });
                    }
                }
            }
            "loc" | "lastmod" | "changefreq" | "priority"
                if (in_url || in_sitemap) && !self_closing =>
            {
                // Only capture direct child fields (ignore nested image:loc / video:loc).
                if !raw_name.contains(':') {
                    active_leaf = Some(local);
                    leaf_buf.clear();
                }
            }
            _ => {}
        }
    }

    if doc.kind == SitemapKind::Unknown {
        doc.parse_error = Some("Root element is neither <urlset> nor <sitemapindex>.".to_string());
    }
    doc
}

/// Validates ISO 8601 sitemap date/datetime formats (`YYYY-MM-DD` or `YYYY-MM-DDThh:mm...`).
pub fn is_valid_lastmod(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() < 10 {
        return false;
    }
    let digits = |slice: &[u8]| slice.iter().all(|c| c.is_ascii_digit());
    if !digits(&b[0..4]) || b[4] != b'-' || !digits(&b[5..7]) || b[7] != b'-' || !digits(&b[8..10])
    {
        return false;
    }
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    // Accept full W3C datetime with T separator and timezone (Z or +/-hh:mm).
    if b.len() >= 19 && (b[10] == b'T' || b[10] == b't') && b[13] == b':' && b[16] == b':' {
        let hour: u32 = value[11..13].parse().unwrap_or(99);
        let min: u32 = value[14..16].parse().unwrap_or(99);
        let sec: u32 = value[17..19].parse().unwrap_or(99);
        return hour <= 23 && min <= 59 && sec <= 60;
    }
    false
}

pub fn is_valid_changefreq(value: &str) -> bool {
    VALID_CHANGEFREQ.contains(&value.trim().to_ascii_lowercase().as_str())
}

pub fn is_valid_priority(value: &str) -> bool {
    matches!(value.trim().parse::<f64>(), Ok(p) if (0.0..=1.0).contains(&p))
}
