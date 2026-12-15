# Changelog

## v1.1.0 — 2026-12-15

### New
- **More email security checks** in the DNS section, all through the same public DoH resolver: MTA-STS (`_mta-sts`), TLS-RPT (`_smtp._tls`), BIMI (`default._bimi`) and a DKIM key probe across 18 common selectors (Google, Microsoft 365, Zoho, Proton, Fastmail, Mandrill…). Shown under "Transport & signing" and included in copies and exports.
- **DNSSEC validation** flag from the resolver's AD bit.
- **Copy names** button in Certificate transparency: copies the (filtered) subdomain list, one per line.
- **Keyboard shortcut** `Alt+Shift+R` opens the lens for the current tab (change it at `chrome://extensions/shortcuts`).
- Version number in the popup footer; 8 new unit tests (63 total).

### Fixed
- Right-click → **Recon this domain** on a sentence ("see example.com for details") failed with "Invalid hostname". It now finds the first domain in the selected text.
- RDAP gave the same message for "unregistered" and "this TLD has no RDAP" (e.g. `.io`). They are now told apart.
- `homepage_url` in the manifest pointed to a repo that doesn't exist (`site-recon-lens`).
- README install steps referred to a zip/folder name that doesn't match the GitHub download.

## v1.0.0
- First release: RDAP, DNS + SPF/DMARC verdict, hosting/ASN, certificate transparency, Wayback, quick links, JSON/Markdown export.
