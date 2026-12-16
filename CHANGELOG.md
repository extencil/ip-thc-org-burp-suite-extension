# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-16

### Added
- Dedicated `IP.THC.ORG` Burp Suite tab (Community and Professional, Light and Dark themes) with Subdomain, Reverse DNS (rDNS), and Reverse CNAME lookups.
- Pre-filled example targets (`microsoft.com`, `1.1.1.1`, `hashnode.network`), input placeholders, mode hints, and an in-tab `? Help` quick guide.
- Right-click context menu across Proxy History, Site Map, Target, Repeater, and HTTP message editor selections, with disabled `Invalid` entries when targets are not valid.
- Strict offline input validation backed by a bundled Mozilla Public Suffix List (ICANN section) and IPv4/CIDR/IPv6 parsers (accepting multi-label ICANN suffixes such as `net.br` and `co.uk`, and blocking private/reserved IPs, unsupported CIDR masks, single-label TLDs, and local/nonexistent TLDs).
- Sequential rate-limit pacing (`<= 0.5 req/s`), live quota telemetry, adaptive cooldowns, retry with backoff honoring `Retry-After`, bounded batch mode (max 25 targets), and a 15-minute session cache with **Force Refresh**.
- Pagination (**Load Next Page**) and direct-to-disk **Bulk CSV Export** (up to 50,000 rows).
- 3-column **Lookup History** (`Target`, `Type`, `Lookup Time`) with unread orange-dot markers, **Mark All Read**, and Montoya `Persistence` support (capped at 50 runs / 10,000 rows).
- Results table with mode-specific default columns, a **Columns** toggle menu, live filtering, in-table pivoting, **Add to Target Scope**, **Send to Repeater**, **Burp Status** column, and copy/export (TXT, CSV, JSON, JSONL).
- Native **Settings > Extensions** panel and structured timestamped logging under **Extensions > Output / Errors**.
- `BappDescription.html` and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
