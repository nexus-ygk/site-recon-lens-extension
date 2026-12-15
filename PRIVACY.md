# Privacy Policy — Site Recon Lens

_Last updated: December 2026_

Site Recon Lens is built to keep your browsing private.

**What leaves your browser.** Only when you run a lookup, the domain name you are researching (and, for the hosting section, its first IPv4 address) is sent to these public services, each of which has its own privacy policy:

- rdap.org and the registry RDAP server it redirects to — registration data
- cloudflare-dns.com — DNS-over-HTTPS queries (including `_dmarc`, `_mta-sts`, `_smtp._tls`, `default._bimi` and common `<selector>._domainkey` names under the domain)
- ipwho.is — IP location / ASN
- crt.sh — Certificate Transparency search
- archive.org / web.archive.org — Wayback Machine availability and first capture

Requests are sent without cookies or credentials. Full page URLs, page content, your browsing history and any personal data are never sent.

**What is stored.** Your last 8 searched domains, in `chrome.storage.local` on your device, to show as shortcuts. Reports you export are saved only where you choose. Remove everything by removing the extension.

**What is not collected.** No accounts, analytics, telemetry, tracking, ads or remote code. The developer receives no data at all.

**Quick links** open third-party websites (VirusTotal, URLScan, Shodan, SecurityTrails, crt.sh, Wayback) in a new tab only when you click them.

Questions: open an issue at https://github.com/nexus-ygk.
