# crawl-policy

[![CI](https://github.com/mghdotco/crawl-policy/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/crawl-policy/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20edition-orange?logo=rust)](https://www.rust-lang.org/)
[![Zero Dependencies](https://img.shields.io/badge/crates-0-brightgreen)](#development)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Rust CLI and library to audit, simulate, diff, and visualize **RFC 9309 `robots.txt`**, **XML sitemaps (`<urlset>` / `<sitemapindex>`)**, **AI crawlers (GEO/AEO)**, and **page-level `meta robots` / `X-Robots-Tag`** directives as one unified cross-layer policy.

## Why crawl-policy?

Most tools validate `robots.txt` or `sitemap.xml` in isolation. Real SEO and AI-search outages happen *between* layers:

- Allowing `GPTBot` (training) while accidentally blocking `OAI-SearchBot` (ChatGPT search citations).
- Listing URLs in `sitemap.xml` that are blocked by `robots.txt` or marked `noindex`.
- Blocking a URL in `robots.txt` that carries `meta robots: noindex`, preventing Googlebot from ever seeing the `noindex` directive.
- Subtle RFC 9309 mistakes: duplicate `User-agent` groups, `Allow`/`Disallow` equal-length ties, `$` end-anchors, missing `hreflang` reciprocity, invalid `<lastmod>` dates, or `Crawl-delay` ignored by Googlebot and AI bots.

`crawl-policy` catches all of them in a single fast native binary with **zero external crates**.

## Features

- **RFC 9309 `robots.txt` engine** — UTF-8 BOM, CRLF/LF, inline comments, merged `User-agent` blocks, linear-time `*` / `$` wildcard matcher (no regex backtracking), longest-match precedence, `Allow` tie-break reporting, `500 KiB` cap, `Crawl-delay` & `Host` checks.
- **18-bot Search & AI Registry** — `Googlebot`, `Bingbot`, `Applebot`, `DuckDuckBot`, `OAI-SearchBot`, `Claude-SearchBot`, `PerplexityBot`, `DuckAssistBot`, `ChatGPT-User`, `Claude-User`, `GPTBot`, `ClaudeBot`, `Google-Extended`, `Applebot-Extended`, `CCBot`, `Bytespider`, `Meta-ExternalAgent`, and `Amazonbot`.
- **Zero-dependency XML Sitemap parser** — Supports `<urlset>`, `<sitemapindex>`, CDATA, XML entities, `50,000` URL & `50 MiB` limits, duplicate/insecure/relative/fragment URL checks, W3C `lastmod`, `changefreq`, `priority`, and bidirectional `xhtml:link hreflang` validation.
- **Cross-layer Contradiction Detector** — Compares `robots.txt` × `sitemap.xml` × `meta robots` / `X-Robots-Tag` CSV fixtures.
- **Interactive HTML Matrix Report & SARIF v2.1.0** — Self-contained zero-CDN HTML report with SVG score gauge and 18-bot × URL path matrix (hover each cell for winning rule & line number), plus `text`, `json`, `github`, and `sarif`.
- **CI Regression Diff Gate (`diff`)** — Compares `base` vs `head` policies and fails on newly blocked bots, score drops, or new errors.
- **Preset Generator (`preset`)** — Emits clean `robots.txt` templates for `open`, `balanced-ai`, `block-training-allow-search`, and `strict-private`.

## Installation

Build from source (requires Rust 1.74+):

```bash
git clone https://github.com/mghdotco/crawl-policy.git
cd crawl-policy
cargo build --release
./target/release/crawl-policy --help
```

## Quick Start

### Unified cross-layer audit

```bash
# Healthy policy (strict mode exits 0 with 100/100 A+)
crawl-policy audit \
  --robots examples/healthy-robots.txt \
  --sitemap examples/healthy-sitemap.xml \
  --origin https://example.com \
  --paths /,/blog/seo-guide/ \
  --strict

# Misconfigured policy -> HTML matrix report
crawl-policy audit \
  --robots examples/broken-robots.txt \
  --sitemap examples/broken-sitemap.xml \
  --directives examples/directives.csv \
  --paths /,/admin/,/public/page,/secret/page/ \
  --format html \
  --output report.html

# GitHub Code Scanning (SARIF v2.1.0)
crawl-policy audit \
  --robots examples/broken-robots.txt \
  --sitemap examples/broken-sitemap.xml \
  --format sarif \
  --output audit.sarif
```

### Simulate a single crawler decision

```bash
crawl-policy simulate \
  --robots examples/healthy-robots.txt \
  --bot OAI-SearchBot \
  --path https://example.com/blog/seo-guide/
```

### Render the 18-bot access matrix

```bash
crawl-policy matrix \
  --robots examples/healthy-robots.txt \
  --paths /,/blog/,/admin/,/api/
```

### CI diff gate

```bash
crawl-policy diff \
  --base-robots examples/healthy-robots.txt \
  --head-robots examples/broken-robots.txt \
  --base-sitemap examples/healthy-sitemap.xml \
  --head-sitemap examples/broken-sitemap.xml \
  --paths /,/blog/ \
  --fail-on-regression
```

### Generate a GEO/AI `robots.txt` preset

```bash
crawl-policy preset block-training-allow-search --sitemap-url https://example.com/sitemap.xml
```

### List supported crawlers

```bash
crawl-policy bots
crawl-policy bots --format json
```

## CLI Reference

| Command | Description |
| --- | --- |
| `audit` | Audit `robots.txt`, `sitemap.xml`, and/or `directives.csv` (`--format text\|json\|github\|sarif\|html`, `--strict`, `--fail-below <score>`) |
| `simulate` | Explain the exact RFC 9309 `ALLOW`/`BLOCK` decision, group, rule, line, and tie-break for one bot & URL |
| `matrix` | Generate an 18-bot × path access matrix (`text`, `json`, `html`) |
| `diff` | Compare `base` vs `head` robots/sitemap snapshots and exit `1` on regression (`--fail-on-regression`) |
| `preset` | Emit annotated RFC 9309 `robots.txt` presets (`open`, `balanced-ai`, `block-training-allow-search`, `strict-private`) |
| `bots` | Print the built-in crawler registry (`text`, `json`) |

Exit codes: `0` pass / allowed, `1` audit failed / blocked / regression detected, `2` CLI usage or I/O error.

## Page Directives CSV Format

Pass `--directives <file.csv>` with columns `url,source,content` (header optional):

```csv
url,source,content
https://example.com/private-draft/,meta,"noindex, nofollow"
https://example.com/secret/page/,x-robots-tag,"googlebot: noindex, noarchive"
```

## Architecture

- `src/bots.rs` — Built-in 18-crawler search & AI registry
- `src/robots.rs` — RFC 9309 parser, linear-time wildcard matcher, precedence & tie-break tracer
- `src/sitemap.rs` — Streaming XML `<urlset>` / `<sitemapindex>` & `hreflang` parser
- `src/directives.rs` — `meta robots` / `X-Robots-Tag` CSV parser
- `src/audit.rs` — Rule engine, scoring (`0–100`, `A+`–`F`), matrix builder, diff engine, and preset generator
- `src/format.rs` — `text`, `json`, `github`, `sarif`, and zero-CDN `html` formatters
- `src/main.rs` — CLI entry point

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

MIT License © 2026 [MGH.CO](https://mghdotco.ir). Built as part of the open-source technical SEO and AI-search (GEO/AEO) toolkit at [MGH.CO](https://mghdotco.ir).
