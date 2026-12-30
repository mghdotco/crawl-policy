# Changelog

All notable changes to `crawl-policy` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Zero-dependency Rust 2021 RFC 9309 `robots.txt` parser, linear-time `*`/`$` wildcard matcher, and longest-match/tie-break rule tracer.
- Built-in registry of 18 search, AI-search (GEO/AEO), AI-assistant, and AI-training crawlers.
- Streaming XML `<urlset>` and `<sitemapindex>` parser with `50,000` URL / `50 MiB` cap, W3C `lastmod`, `changefreq`, `priority`, and `hreflang` checks.
- Page-level `meta robots` / `X-Robots-Tag` CSV parser and cross-layer contradiction detector.
- `audit`, `simulate`, `matrix`, `diff`, `preset`, and `bots` CLI subcommands with `text`, `json`, `github`, `sarif` v2.1.0, and zero-CDN `html` matrix report outputs.
