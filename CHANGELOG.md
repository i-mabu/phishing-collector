# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- 構成最適化: 巨大化した `collect_phishing_worldwide.py`（約42KB）を `worldwide_core` / `worldwide_feeds` / `worldwide_store` / `worldwide_report` へ分割し、本体は従来の名前の再公開とCLIだけにした。あわせて `build_site.py`（約46KB）のHTMLテンプレートを `build_site_template.py` へ分けた。テスト29件通過、両CLIの起動確認済み。

- Made the previously English-only SECURITY Japanese-first (new Japanese `SECURITY.md`, English moved to `SECURITY.en.md`).

- Documentation: made the Japanese README primary (`README.md`) and moved the English version to `README.en.md`, updating the language-switch links.

## [0.12.0] - 2026-12-29

### Added

- Five public domain-list sources: Phishing Army, CERT Polska, Phishing.Database domains, Dandelion Sprout, and HaGeZi TIF.

## [0.11.0] - 2026-12-29

### Added

- Overhauled site UI and expanded classification so no records remain unclassified.

## [0.10.1] - 2026-12-29

### Fixed

- Source fetch times are shown in JST, URL pattern labels are Japanese, and kit analysis gained brand-title, external-script, button, and input indicators.

## [0.10.0] - 2026-12-29

### Added

- Per-site code analysis on each URL page (static-fetch indicators,
  script hosts, form actions, hash), accumulated hourly.

## [0.9.0] - 2026-12-29

### Added

- Detailed explanations on every page (how to read, what numbers mean,
  caveats, next steps), tailored per target kind.

## [0.8.0] - 2026-12-29

### Added

- Countermeasures: `check_site.py` static safety checker,
  `countermeasures.html`, and published `detection-rules.json`.

## [0.7.0] - 2026-12-29

### Added

- Original kit code analysis (`kits.html`) from static-only fetching
  with safeguards: no JS execution, size cap, no credentials, raw code
  never stored or published, hashes and structural indicators only.

## [0.6.0] - 2026-12-29

### Added

- Numbering for every list item (recent URLs, malicious IPs, /24
  subnets, pages.dev projects, extracted phone numbers) with a
  per-number analysis page linked from the lists.

## [0.5.1] - 2026-12-29

### Fixed

- Infrastructure enrichment INSERT now names columns explicitly, so it
  no longer fails after RDAP columns were added to `domain_intel`.

## [0.5.0] - 2026-12-29

### Added

- Social media identifier aggregation (`social.html`) for Discord,
  Twitter/X, Telegram, Instagram, Facebook, YouTube, Steam, WhatsApp,
  TikTok, and Reddit, preferring immutable IDs and labeling mutable
  handles, with per-identifier numbered self-analysis pages.

### Added

- Stable numbering for every target (BR/PL/TLD/CAT/PAT/DOM/SRC/ASN/CTY/
  INF/REG/PH prefixes) with a persistent registry, per-number
  self-analysis pages at `detail/no/<number>.html`, and a searchable
  number index.

## [0.4.0] - 2026-12-29

### Added

- Per-item detail pages (brand/platform/TLD/category/pattern/domain/
  source/ASN/country/infrastructure/registrar/phone), an automated
  self-analysis report, and a technique encyclopedia with real-scan
  structure analysis from urlscan.io metadata.
- Phone/SMS scam category, phone-number extraction (masked), smishing
  and tech-support-scam urlscan queries, and RDAP enrichment
  (registrar, domain creation/expiry).

## [0.3.0] - 2026-12-29

### Added

- Infrastructure and email enrichment (`enrich_infrastructure.py`):
  ASN/organization/country, Tor exit-node matching, VPN /
  bulletproof-hosting / datacenter classification, malicious-IP and
  /24 rankings, and MX/SPF/DMARC checks, shown on the reference site
  and in lookup details.

## [0.2.0] - 2026-12-29

### Added

- Reference site generator (`build_site.py`): Safe Browsing-style
  URL/domain lookup with detailed analysis, classification, rankings,
  and searchable lists, published at https://phishing-collector.pages.dev/.

### Fixed

- Platform-hosted records now use the site (project) domain instead of
  the platform suffix as their registrable domain, so lookups and
  aggregation work per site.

## [0.1.0] - 2026-12-29

### Added

- Worldwide phishing collector (`collect_phishing_worldwide.py`) covering
  all domains, with optional `--suffix` narrowing.
- pages.dev abuse collector (`collect_pages_dev_abuse.py`).
- Sources: OpenPhish, Phishing.Database, and urlscan.io by default;
  PhishTank, CertStream (self-hosted endpoint supported), URLhaus, and
  PhishStats as opt-in sources.
- SQLite storage with URL deduplication and first-seen tracking.
- Classification (credential theft, wallet drainers, malware downloads,
  scams, generic/suspected phishing), 0–100 risk scoring with reasons,
  and aggregate reports in Markdown, JSON, and CSV with defanged URLs.
- Offline unit tests (21 tests) and CI.

[Unreleased]: https://github.com/i-mabu/phishing-collector/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/i-mabu/phishing-collector/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/i-mabu/phishing-collector/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/i-mabu/phishing-collector/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/i-mabu/phishing-collector/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/i-mabu/phishing-collector/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/i-mabu/phishing-collector/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/i-mabu/phishing-collector/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/i-mabu/phishing-collector/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/i-mabu/phishing-collector/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/i-mabu/phishing-collector/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/i-mabu/phishing-collector/releases/tag/v0.1.0
