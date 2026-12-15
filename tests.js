#!/usr/bin/env node
/* Site Recon Lens — unit tests (no deps). Run: node tests.js */
'use strict';
const assert = require('assert');
const L = require('./lib.js');

let pass = 0, fail = 0;
function t(name, fn) {
  try { fn(); pass++; console.log('  ok   ' + name); }
  catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + e.message); }
}

console.log('extractDomain');
const dom = s => { const r = L.extractDomain(s); return r.ok ? r.domain : 'ERR'; };
t('plain domain', () => assert.strictEqual(dom('example.com'), 'example.com'));
t('full URL with path/query', () => assert.strictEqual(dom('https://www.Example.com/a/b?c=1#x'), 'example.com'));
t('deep subdomain', () => assert.strictEqual(dom('a.b.c.github.com'), 'github.com'));
t('co.uk', () => assert.strictEqual(dom('https://www.bbc.co.uk/news'), 'bbc.co.uk'));
t('com.au', () => assert.strictEqual(dom('shop.woolworths.com.au'), 'woolworths.com.au'));
t('co.jp', () => assert.strictEqual(dom('www.sony.co.jp'), 'sony.co.jp'));
t('github.io keeps user site', () => {
  const r = L.extractDomain('https://nexus-ygk.github.io/project/');
  assert.strictEqual(r.domain, 'nexus-ygk.github.io');
  assert.strictEqual(r.rdapDomain, 'github.io');
  assert.strictEqual(r.privateSuffix, true);
});
t('bare github.io', () => assert.strictEqual(dom('github.io'), 'github.io'));
t('port and userinfo stripped', () => assert.strictEqual(dom('http://user:pw@login.example.org:8443/x'), 'example.org'));
t('trailing dot', () => assert.strictEqual(dom('example.net.'), 'example.net'));
t('email address -> domain', () => assert.strictEqual(dom('someone@mail.example.com'), 'example.com'));
t('selection with junk', () => assert.strictEqual(dom('  "https://news.ycombinator.com/item?id=1",  '), 'ycombinator.com'));
t('IDN -> punycode', () => assert.strictEqual(dom('https://bücher.de/'), 'xn--bcher-kva.de'));
t('host preserved', () => assert.strictEqual(L.extractDomain('https://api.dev.example.com').host, 'api.dev.example.com'));
t('IPv4 rejected', () => assert.strictEqual(dom('http://192.168.1.1/'), 'ERR'));
t('IPv6 rejected', () => assert.strictEqual(dom('http://[::1]/'), 'ERR'));
t('localhost rejected', () => assert.strictEqual(dom('http://localhost:3000'), 'ERR'));
t('public suffix alone rejected', () => assert.strictEqual(dom('co.uk'), 'ERR'));
t('chrome:// rejected', () => assert.strictEqual(dom('chrome://extensions'), 'ERR'));
t('empty rejected', () => assert.strictEqual(dom('   '), 'ERR'));
t('garbage rejected', () => assert.strictEqual(dom('not a domain'), 'ERR'));

console.log('TXT / DoH parsing');
t('joinTxt concatenates split strings', () => assert.strictEqual(L.joinTxt('"v=spf1 include:a.com " "-all"'), 'v=spf1 include:a.com -all'));
t('joinTxt unescapes quotes', () => assert.strictEqual(L.joinTxt('"a\\"b"'), 'a"b'));
t('dohAnswers MX/CAA', () => {
  const mx = L.dohAnswers({ Answer: [{ type: 15, data: '10 mx1.example.com.' }] }, 'MX');
  assert.deepStrictEqual(mx, [{ pref: 10, host: 'mx1.example.com' }]);
  const caa = L.dohAnswers({ Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] }, 'CAA');
  assert.deepStrictEqual(caa, [{ flags: 0, tag: 'issue', value: 'letsencrypt.org' }]);
});
t('dohAnswers null MX (RFC 7505)', () => {
  assert.deepStrictEqual(L.dohAnswers({ Answer: [{ type: 15, data: '0 .' }] }, 'MX'), [{ pref: 0, host: '.', nullMx: true }]);
});
t('dohAnswers skips CNAME hops', () => {
  const a = L.dohAnswers({ Answer: [{ type: 5, data: 'x.cdn.net.' }, { type: 1, data: '1.2.3.4' }] }, 'A');
  assert.deepStrictEqual(a, ['1.2.3.4']);
});

console.log('SPF / DMARC');
t('SPF strict', () => {
  const s = L.parseSpf(['google-site-verification=x', 'v=spf1 ip4:1.2.3.0/24 include:_spf.google.com -all']);
  assert.ok(s.present); assert.strictEqual(s.all, '-'); assert.deepStrictEqual(s.includes, ['_spf.google.com']);
  assert.strictEqual(s.lookups, 1); assert.strictEqual(s.issues.length, 0);
});
t('SPF softfail + qualifiers', () => assert.strictEqual(L.parseSpf(['v=spf1 a mx ~all']).all, '~'));
t('SPF +all flagged', () => assert.ok(L.parseSpf(['v=spf1 +all']).issues.some(i => /\+all/.test(i))));
t('SPF missing', () => assert.strictEqual(L.parseSpf(['MS=123']).present, false));
t('SPF multiple records', () => assert.ok(L.parseSpf(['v=spf1 -all', 'v=spf1 ~all']).multiple));
t('SPF >10 lookups', () => {
  const s = L.parseSpf(['v=spf1 ' + Array.from({ length: 11 }, (_, i) => 'include:s' + i + '.com').join(' ') + ' -all']);
  assert.strictEqual(s.lookups, 11); assert.ok(s.issues.some(i => /10 DNS/.test(i)));
});
t('SPF redirect', () => { const s = L.parseSpf(['v=spf1 redirect=_spf.example.com']); assert.strictEqual(s.redirect, '_spf.example.com'); });
t('SPF not fooled by prefix', () => assert.strictEqual(L.parseSpf(['v=spf10 -all']).present, false));
t('DMARC parse', () => {
  const d = L.parseDmarc(['v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:a@x.com,mailto:b@x.com; fo=1']);
  assert.strictEqual(d.policy, 'quarantine'); assert.strictEqual(d.subdomainPolicy, 'reject');
  assert.strictEqual(d.pct, 100); assert.strictEqual(d.rua.length, 2); assert.strictEqual(d.issues.length, 0);
});
t('DMARC default pct + no rua', () => {
  const d = L.parseDmarc(['v=DMARC1;p=none']);
  assert.strictEqual(d.pct, 100); assert.ok(d.issues.some(i => /rua/.test(i)));
});
t('DMARC partial pct', () => assert.ok(L.parseDmarc(['v=DMARC1; p=reject; pct=25; rua=mailto:x@y']).issues.some(i => /pct=25/.test(i))));
t('DMARC missing', () => assert.strictEqual(L.parseDmarc([]).present, false));
t('verdict strong', () => assert.strictEqual(L.emailVerdict(L.parseSpf(['v=spf1 mx -all']), L.parseDmarc(['v=DMARC1; p=reject; rua=mailto:a@b']), 1).grade, 'strong'));
t('verdict moderate (p=none)', () => assert.strictEqual(L.emailVerdict(L.parseSpf(['v=spf1 mx ~all']), L.parseDmarc(['v=DMARC1; p=none']), 1).grade, 'moderate'));
t('verdict weak (no DMARC)', () => assert.strictEqual(L.emailVerdict(L.parseSpf(['v=spf1 mx -all']), L.parseDmarc([]), 1).grade, 'weak'));
t('verdict weak (nothing)', () => assert.strictEqual(L.emailVerdict(L.parseSpf([]), L.parseDmarc([]), 0).grade, 'weak'));
t('verdict parked', () => assert.strictEqual(L.emailVerdict(L.parseSpf(['v=spf1 -all']), L.parseDmarc(['v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s']), 0).grade, 'parked'));

console.log('crt.sh summarise / dedupe');
const rows = [
  { id: 1, issuer_name: 'C=US, O=Let\'s Encrypt, CN=R3', common_name: 'example.com', name_value: 'example.com\n*.example.com\nWWW.example.com', not_before: '2024-01-01T00:00:00', not_after: '2024-04-01T00:00:00' },
  { id: 2, issuer_name: 'C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1', common_name: '*.api.example.com', name_value: '*.api.example.com\napi.example.com\nadmin@example.com', not_before: '2025-06-01T12:00:00', not_after: '2026-06-01T12:00:00' },
  { id: 2, issuer_name: 'dup row same cert', common_name: 'mail.example.com', name_value: 'mail.example.com', not_before: '2023-01-01T00:00:00' },
  { id: 3, issuer_name: 'C=US, O=X, CN=Y', common_name: 'evil-example.com', name_value: 'evil-example.com\nexample.com.attacker.net', not_before: '2022-01-01T00:00:00' }
];
const s = L.summarizeCrt(rows, 'example.com', 200);
t('unique cert ids', () => assert.strictEqual(s.certCount, 3));
t('dedupe + wildcard strip + lowercase + scope', () => assert.deepStrictEqual(s.subdomains, ['example.com', 'api.example.com', 'mail.example.com', 'www.example.com']));
t('emails dropped, lookalikes dropped', () => assert.ok(!s.subdomains.some(x => x.includes('@') || x.includes('attacker') || x.startsWith('evil'))));
t('newest cert', () => { assert.strictEqual(s.newest.id, 2); assert.strictEqual(s.newest.notBefore, '2025-06-01'); assert.match(s.newest.issuer, /DigiCert/); });
t('cap enforced', () => {
  const many = Array.from({ length: 450 }, (_, i) => ({ id: i, name_value: 'h' + i + '.example.com\n*.h' + i + '.example.com', not_before: '2024-01-01T00:00:00' }));
  const r = L.summarizeCrt(many, 'example.com', 200);
  assert.strictEqual(r.subdomains.length, 200); assert.strictEqual(r.uniqueNames, 450); assert.ok(r.truncated);
});
t('empty rows', () => { const r = L.summarizeCrt([], 'x.com'); assert.strictEqual(r.certCount, 0); assert.strictEqual(r.newest, null); });

console.log('RDAP / Wayback / misc');
t('parseRdap ISO dates', () => {
  const r = L.parseRdap({
    ldhName: 'EXAMPLE.COM', status: ['client transfer prohibited'],
    entities: [{ roles: ['registrar'], publicIds: [{ type: 'IANA Registrar ID', identifier: '376' }], vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Reg Inc']]] }],
    events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }, { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }, { eventAction: 'last changed', eventDate: '2026-08-14T07:01:34Z' }],
    nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }], secureDNS: { delegationSigned: true }
  }, new Date('2026-12-05T00:00:00Z'));
  assert.strictEqual(r.registrar, 'Reg Inc'); assert.strictEqual(r.registrarIanaId, '376');
  assert.strictEqual(r.created, '1995-08-14'); assert.strictEqual(r.expires, '2027-08-13'); assert.strictEqual(r.updated, '2026-08-14');
  assert.strictEqual(r.age, '31y 3m'); assert.deepStrictEqual(r.nameservers, ['a.iana-servers.net']); assert.strictEqual(r.dnssec, true);
});
t('parseDate loose format', () => assert.strictEqual(L.parseDate('Sun 1995-08-13 11:00 PM EST').toISOString().slice(0, 10), '1995-08-13'));
t('parseWayback', () => {
  const w = L.parseWayback({ archived_snapshots: { closest: { available: true, url: 'http://web.archive.org/web/20261204231529/https://example.com/', timestamp: '20261204231529' } } },
    [['urlkey', 'timestamp', 'original'], ['com,example)/', '20020120142510', 'http://example.com:80/']]);
  assert.strictEqual(w.first, '2002-01-20T14:25:10Z'); assert.strictEqual(w.latest, '2026-12-04T23:15:29Z');
  assert.ok(w.latestUrl.startsWith('https://'));
  assert.strictEqual(w.firstUrl, 'https://web.archive.org/web/20020120142510/http://example.com:80/');
});
t('parseWayback empty', () => { const w = L.parseWayback({ archived_snapshots: {} }, []); assert.strictEqual(w.first, null); assert.strictEqual(w.latest, null); });
t('quickLinks', () => {
  const q = L.quickLinks('example.com');
  assert.strictEqual(q.length, 6);
  assert.ok(q.every(x => x.url.startsWith('https://')));
  assert.strictEqual(q.find(x => x.id === 'crtsh').url, 'https://crt.sh/?q=%25.example.com');
});
t('reportMarkdown renders every section', () => {
  const md = L.reportMarkdown({ domain: 'example.com', generatedAt: 'now', version: '1.0.0', sections: { rdap: { error: 'boom' }, ct: s } });
  ['Registration (RDAP)', 'DNS & email security', 'Hosting', 'Certificate transparency', 'Wayback Machine', 'Quick links', '_error: boom_', 'api.example.com'].forEach(x => assert.ok(md.includes(x), x));
});


console.log('v1.1 — selections, MTA-STS / TLS-RPT / BIMI / DKIM');
t('domain inside free text', () => assert.strictEqual(dom('please check out shop.example.co.uk, thanks'), 'example.co.uk'));
t('free text without a domain', () => assert.strictEqual(L.extractDomain('hello there friend').ok, false));
t('URL inside free text', () => assert.strictEqual(dom('login at https://login.evil-example.com/x now'), 'evil-example.com'));
t('parseTagRecord MTA-STS', () => {
  const r = L.parseTagRecord(['google-site-verification=x', 'v=STSv1; id=20240101T000000'], 'STSv1');
  assert.strictEqual(r.tags.id, '20240101T000000');
  assert.strictEqual(L.parseTagRecord(['v=spf1 -all'], 'STSv1'), null);
});
t('parseDkim key + revoked', () => {
  assert.strictEqual(L.parseDkim(['v=DKIM1; k=rsa; p=MIGfMA0']).keyType, 'rsa');
  assert.strictEqual(L.parseDkim(['v=DKIM1; k=ed25519; p=abc']).keyType, 'ed25519');
  assert.strictEqual(L.parseDkim(['v=DKIM1; p=']).revoked, true);
  assert.strictEqual(L.parseDkim(['v=spf1 -all']), null);
});
t('emailExtras notes', () => {
  const x = L.emailExtras({ mtaSts: ['v=STSv1; id=1'], tlsRpt: ['v=TLSRPTv1; rua=mailto:t@example.com'], bimi: [],
    dkim: [{ selector: 'google', record: L.parseDkim(['v=DKIM1; p=abc']) }, { selector: 'k1', record: null }] });
  assert.ok(x.notes.some(n => /MTA-STS published/.test(n)));
  assert.ok(x.notes.some(n => /mailto:t@example.com/.test(n)));
  assert.deepStrictEqual(x.dkim.map(d => d.selector), ['google']);
  const none = L.emailExtras({});
  assert.ok(none.notes.some(n => /No DKIM key/.test(n)));
});
t('DKIM selector list is clean', () => L.DKIM_SELECTORS.forEach(s => assert.match(s, /^[a-z0-9-]+$/)));
t('manifest homepage points at this repo', () => {
  const m = JSON.parse(require('fs').readFileSync(__dirname + '/manifest.json', 'utf8'));
  assert.strictEqual(m.homepage_url, 'https://github.com/nexus-ygk/site-recon-lens-extension');
  assert.ok(require('fs').readFileSync(__dirname + '/CHANGELOG.md', 'utf8').includes(m.version));
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
