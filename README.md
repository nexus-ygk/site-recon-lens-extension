# Site Recon Lens

**Passive, public-record intel about a domain — right from your toolbar.**
A Manifest V3 extension for Chrome and Brave by **w8eyzzz** ([github.com/nexus-ygk](https://github.com/nexus-ygk)).

**Download:** [latest release](https://github.com/nexus-ygk/site-recon-lens-extension/releases/latest) → *Source code (zip)*. What's new: [CHANGELOG.md](CHANGELOG.md).

Click the icon on any site (or type a domain, or right-click a link/selection → **Recon this domain**) and get one dark, crimson-accented panel with six sections that load in parallel, each with its own loading/error state, timing and **Copy** button.

| # | Section | Source | What you get |
|---|---------|--------|--------------|
| 1 | Registration | `rdap.org/domain/DOMAIN` (redirects to the registry's RDAP server) | Registrar + IANA ID, created / updated / expiry dates, domain age, days to expiry, EPP status, nameservers, DNSSEC. "New domain" badge if < 90 days old. |
| 2 | DNS & email security | `cloudflare-dns.com/dns-query` (DoH JSON) | A, AAAA, MX, NS, TXT, CAA + `_dmarc` TXT. SPF and DMARC are parsed (all-qualifier, includes, 10-lookup limit, `+all`, `ptr`, multiple records, p/sp/pct/rua…) into a one-line verdict: **Strong / Moderate / Weak / Locked down** (null SPF + null MX + DMARC reject). Also checks MTA-STS, TLS-RPT, BIMI, DKIM keys at 18 common selectors, and whether the resolver validated DNSSEC. |
| 3 | Hosting | first A record → `ipwho.is/IP` | Country, city, ISP, org, ASN. |
| 4 | Certificate transparency | `crt.sh/?q=%.DOMAIN&output=json` | Cert count, unique subdomains (wildcards stripped, lower-cased, deduped, out-of-scope/look-alike names and e-mail SANs dropped, capped at 200, filterable, **Copy names**), newest cert issuer + date. Falls back to `&exclude=expired` if the full query keeps failing. |
| 5 | Wayback Machine | `archive.org/wayback/available` + `web.archive.org/cdx/search/cdx` | First and latest capture with links, archive span. |
| 6 | Quick links | — | Wayback calendar, crt.sh, VirusTotal, URLScan, Shodan, SecurityTrails (each opens in a new tab). |

**Export report** as JSON or Markdown (works even while a slow section is still loading; it tells you which). Recent domains are kept as one-click chips.

### Domain handling
Input can be a URL, a hostname, an e-mail address or a messy selection (the first domain in the selected text is used). The extension reduces it to the **registrable domain** using a built-in subset of the Public Suffix List:
- multi-part ccTLD suffixes such as `co.uk`, `com.au`, `co.jp`, `com.br`, `co.in`, `co.za` …
- hosting-platform suffixes such as `github.io`, `pages.dev`, `netlify.app`, `vercel.app`, `herokuapp.com` … — `nexus-ygk.github.io` stays the target for DNS/CT/Wayback, while RDAP is asked about `github.io`.
- IDNs are converted to punycode; IPs, `localhost`, internal TLDs and bare public suffixes are rejected (the tool is domain-level only).

It is not the full PSL; rare suffixes fall back to "last label = TLD".

## Install (unpacked)
1. Open [Releases](https://github.com/nexus-ygk/site-recon-lens-extension/releases/latest) and download **Source code (zip)**, then unzip it (or clone the repo).
2. Open `chrome://extensions` (Brave: `brave://extensions`) and enable **Developer mode**.
3. **Load unpacked** → select the unzipped folder (the one containing `manifest.json`).
4. Pin it and click the lens on any site, or press `Alt+Shift+R`.

To update: download the new zip, replace the folder, and click ↻ on the extension card.

## Permissions — and why

| Permission | Why it is needed |
|------------|------------------|
| `activeTab` | Read the URL of the tab you are on when you click the icon, so the popup can pre-fill its domain. |
| `tabs` | `tabs.query` for the active tab's URL, and `tabs.create` to open quick links and the full-page report from the context menu. No tab content is read. |
| `contextMenus` | The **Recon this domain** item on links and selected text. |
| `storage` | Remembers your last 8 searched domains locally (`chrome.storage.local`). Nothing else is stored. |
| `host_permissions` — `rdap.org`, `cloudflare-dns.com`, `ipwho.is`, `crt.sh`, `archive.org`, `web.archive.org` | Exactly the six public APIs listed above, so the popup can call them directly. No other hosts, and no access to the pages you browse. |

No content scripts, no remote code, no analytics. CSP is `script-src 'self'`. All network calls are made with `credentials: 'omit'`.

`rdap.org` replies with a redirect to the authoritative registry RDAP server (e.g. `rdap.verisign.com`). Those servers send `Access-Control-Allow-Origin: *`, so the redirected request succeeds under normal CORS without granting the extension extra host permissions. A handful of ccTLDs (e.g. `.de`) publish no RDAP; the section then says so.

## Ethics & intended use
Site Recon Lens is a **passive** tool: it only reads data that is already public — registry RDAP records, public DNS, IP-registry/ASN data, Certificate Transparency logs and the Internet Archive. It never touches the target's own servers, never scans ports, never sends traffic beyond normal public-API lookups, and does **no people lookups** (registrant/contact details are not shown, even when present).

Use it for authorized security research, bug-bounty scoping within programme rules, phishing/brand-abuse triage, defending your own domains and learning. Respect each data source's terms of service and rate limits (crt.sh in particular is a free community service — please don't hammer it). You are responsible for how you use the information.

## Development
```bash
node tests.js          # 63 unit tests: domain extraction, TXT/DoH parsing, SPF/DMARC + verdicts, MTA-STS/TLS-RPT/BIMI/DKIM, crt.sh dedupe, RDAP, Wayback, report
node --check *.js
```
Files: `manifest.json`, `background.js` (context menu), `popup.html/.css/.js` (UI), `lib.js` (pure helpers shared by popup, service worker and tests), icons, docs.

## License
MIT © 2026 w8eyzzz — see [LICENSE](LICENSE).
