# phishing-collector

[English](README.en.md) | [日本語](README.md)

Collect phishing URLs — and early signs of them — across **all domains
worldwide**, store them in SQLite, and produce aggregate reports.
Pure Python 3.10+ standard library; no dependencies.

The collector **never visits the malicious URLs themselves**. It only reads
public threat-intelligence feeds and domain names from certificate logs.
URLs in reports and CSV output are defanged (`hxxps://bad[.]example[.]com/`).

## Two scripts

| Script | Scope | Default output |
|---|---|---|
| `collect_phishing_worldwide.py` | All domains worldwide | `data/phishing_worldwide.sqlite3`, `data/worldwide/` |
| `collect_pages_dev_abuse.py` | `*.pages.dev` only | `data/pages_dev_abuse.sqlite3`, `data/` |

The worldwide script can also be narrowed with `--suffix pages.dev`.

## Usage

```bash
# One collection run with the default sources, then aggregate
python3 collect_phishing_worldwide.py collect

# Include PhishTank (keyless downloads are rate-limited; run at most a few times a day)
python3 collect_phishing_worldwide.py collect --sources openphish,phishingdb,phishtank,urlscan

# Repeat hourly (Ctrl+C to stop)
python3 collect_phishing_worldwide.py collect --interval-minutes 60

# Re-aggregate only the last 7 days from stored data
python3 collect_phishing_worldwide.py report --since-days 7

# pages.dev only
python3 collect_pages_dev_abuse.py collect
```

Outputs are `summary.md` (aggregate report), `summary.json`, and
`records.csv` (all records, defanged). Repeated runs deduplicate by URL and
keep the first-seen date, so daily trends get more accurate over time.

Example cron setup (hourly, with PhishTank once a day):

```cron
0 * * * * cd /path/to/phishing-collector && python3 collect_phishing_worldwide.py collect >> data/collect.log 2>&1
30 6 * * * cd /path/to/phishing-collector && python3 collect_phishing_worldwide.py collect --sources phishtank >> data/collect.log 2>&1
```

## Sources

| Source | Content | Key | Default |
|---|---|---|---|
| OpenPhish | Currently active phishing URLs (community feed, ~300) | none | on |
| Phishing.Database | ACTIVE phishing links (~60k) | none | on |
| urlscan.io | Public scans tagged `phishing` plus `certstream-suspicious` scans | none (`URLSCAN_API_KEY` raises limits) | on |
| PhishTank | Verified, online phishing (~40k, with target brand) | none, but rate-limited (`PHISHTANK_APP_KEY` supported) | off |
| CertStream | Early detection of lookalike domains from Certificate Transparency logs | none | off |
| URLhaus | Malware-distribution URLs (last 3 days) | `ABUSECH_AUTH_KEY` (free) | off |
| PhishStats | Latest 500 phishing records | `PHISHSTATS_API_KEY` | off |

Notes:

- The OpenPhish community feed is for personal/research use; commercial use
  requires a subscription.
- The public CertStream endpoint (`wss://certstream.calidog.io/`) accepted
  connections but delivered no data when checked on 2026-12-29. Point
  `--certstream-url` at a self-hosted certstream-server-go instance if you
  want the early-detection stream. The urlscan `certstream-suspicious`
  source covers much of the same ground and works out of the box.
- Pass keys via environment variables. They are never stored.

## Classification and scoring

- Categories: credential theft (the entry point to account takeover),
  crypto wallet drainers, malware downloads, scams/fake shops, and generic
  phishing. CertStream-derived records are marked as *suspected* because
  they are not yet judged by any feed.
- Risk score 0–100: source confidence plus signals such as brand names,
  credential-lure words, wallet words, shared-hosting platforms,
  random-looking names, punycode, IP-literal hosts, and frequently abused
  TLDs. It measures signal strength, not guilt.
- Aggregation axes: source, category, score band, estimated target brand,
  shared platform (pages.dev, vercel.app, github.io, …), TLD, name pattern,
  registrable domain, and daily first-seen counts.

Being listed in a feed means that source judged the URL abusive. The feeds
cannot tell whether a legitimate site was compromised or the attacker
created the site from scratch.

## Reference site

A public reference site generated from the collected data is live at
https://phishing-collector.pages.dev/ — Safe Browsing-style URL/domain
lookup with detailed analysis (verdict, risk score and reasons, source
evidence, related URLs), plus classification, rankings, and searchable
lists. Regenerate it locally with:

```bash
python3 build_site.py   # writes site_dist/ (index.html, data.json, shards/)
```

The lookup index is split into 256 shards by domain hash so the browser
only downloads the shard it needs. All URLs on the site are defanged.

## Infrastructure and email enrichment

```bash
python3 enrich_infrastructure.py --domain-limit 3000
```

Adds ASN/organization/country (iptoasn.com, PDDL), Tor exit-node matching
(Tor Project bulk list), VPN / bulletproof-hosting / datacenter
classification (external ASN list, MIT, plus provider-name heuristics),
and MX/SPF/DMARC checks via Cloudflare DoH. Results are stored in
`ip_intel` / `domain_intel` tables and shown on the reference site and in
lookup details. Classification is an estimate, not a definitive finding.

## Detail pages, self-analysis, and methods

```bash
python3 analyze_structure.py   # urlscan.io real-scan structure metadata
python3 build_detail_pages.py  # per-item detail pages + analysis + methods
```

Generates individual detail pages for brands, platforms, TLDs, categories,
patterns, domains, sources, ASNs, countries, infrastructure classes,
registrars, and phone/SMS scams (559 pages at first build), an automated
self-analysis report (`analysis.html`), and a technique encyclopedia with
real-scan structure analysis (`methods.html`): server, TLS issuer/age,
redirects, domain age, request counts, and ASNs from urlscan.io scans.
Phone numbers found in URLs/titles are masked. RDAP enrichment adds
registrar and domain creation/expiry dates.

## Numbering

Every target (brand/platform/TLD/category/pattern/domain/source/ASN/
country/infrastructure/registrar/phone) gets a stable number such as
`BR-0001`, assigned once from a persistent registry and never reused.
Each number has its own self-analysis page at `detail/no/<number>.html`,
with a searchable index at `detail/numbers.html`.

## Social media identifier aggregation

`social.html` aggregates identifiers appearing in abusive URLs for major
social platforms (Discord, Twitter/X, Telegram, Instagram, Facebook,
YouTube, Steam, WhatsApp, TikTok, Reddit), preferring immutable IDs
(Discord Snowflakes, numeric user IDs, SteamID64, channel IDs) and
labeling mutable handles/invite codes as such. Each identifier gets a
stable `SOC-` number and its own self-analysis page. Appearance in an
abusive URL does not prove the account owner committed misconduct.

## Numbering every list item

Every item shown in site lists is numbered the same way: recent URLs
(`URL-`), malicious IPs (`IP-`), /24 subnets (`NET-`), pages.dev
projects (`PD-`), and extracted phone numbers (`TEL-`, masked), in
addition to the target numbers above. Each number has its own analysis
page at `detail/no/<number>.html`, linked from the lists and indexed in
the searchable number index.

## Original kit code analysis

`analyze_kits.py` fetches abusive pages statically only (no JavaScript
execution, size cap, no credentials/cookies, raw code never stored or
published) and extracts structural indicators: input fields, exfiltration
channels, obfuscation, anti-analysis, CAPTCHA reuse, and redirects.
`kits.html` presents the original analysis findings.

## Countermeasures

`check_site.py` statically checks a suspicious URL without opening it
(no JS execution) and scores it from the structural indicators found by
the original analysis. `countermeasures.html` lists concrete measures
per technique, and `detection-rules.json` publishes the scoring weights.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. Feed data remains subject to each provider's terms.
