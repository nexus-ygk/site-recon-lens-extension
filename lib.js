/*
 * Site Recon Lens — shared pure helpers (no DOM, no chrome.* APIs).
 * Loaded by popup.html, importScripts()'d by background.js, and require()'d by tests.js.
 * (c) 2026 w8eyzzz — MIT
 */
(function (root) {
  'use strict';

  // ---------------------------------------------------------------------------
  // Registrable-domain extraction (simplified public-suffix handling)
  // ---------------------------------------------------------------------------

  // Common multi-part ICANN suffixes. Not the full PSL — enough for everyday recon.
  const ICANN_MULTI = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk', 'sch.uk', 'nhs.uk', 'police.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
    'co.nz', 'org.nz', 'net.nz', 'ac.nz', 'govt.nz', 'geek.nz',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'gr.jp',
    'co.kr', 'or.kr', 'ac.kr', 'go.kr',
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
    'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
    'com.ar', 'gob.ar', 'org.ar',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
    'com.tw', 'org.tw', 'edu.tw', 'gov.tw',
    'com.hk', 'org.hk', 'edu.hk', 'gov.hk',
    'com.sg', 'org.sg', 'edu.sg', 'gov.sg',
    'com.my', 'org.my', 'edu.my', 'gov.my',
    'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'edu.in', 'firm.in',
    'co.za', 'org.za', 'gov.za', 'ac.za', 'web.za',
    'com.tr', 'org.tr', 'gov.tr', 'edu.tr',
    'co.il', 'org.il', 'ac.il', 'gov.il',
    'com.ua', 'org.ua', 'gov.ua',
    'com.pl', 'net.pl', 'org.pl',
    'co.id', 'or.id', 'ac.id', 'go.id',
    'com.ph', 'com.vn', 'com.pk', 'com.ng', 'com.eg', 'com.sa', 'com.co', 'com.pe', 'com.ve',
    'co.th', 'ac.th', 'go.th', 'in.th',
    'co.ke', 'co.ug', 'co.tz',
    'gc.ca', 'qc.ca', 'on.ca', 'bc.ca'
  ]);

  // Common "private" suffixes (hosting platforms where each customer gets a subdomain).
  const PRIVATE_SUFFIXES = new Set([
    'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'web.app',
    'firebaseapp.com', 'herokuapp.com', 'blogspot.com', 'appspot.com', 'azurewebsites.net',
    'cloudfront.net', 'fly.dev', 'onrender.com', 'glitch.me', 'repl.co', 'replit.app',
    'wordpress.com', 'tumblr.com', 'neocities.org', 'surge.sh', 'ngrok.io', 'ngrok-free.app',
    's3.amazonaws.com', 'elasticbeanstalk.com', 'myshopify.com', 'wixsite.com', 'carrd.co'
  ]);

  const IPV4_RE = /^(\d{1,3})(\.\d{1,3}){3}$/;
  const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

  function longestSuffix(labels, set) {
    for (let n = Math.min(3, labels.length); n >= 2; n--) {
      const s = labels.slice(-n).join('.');
      if (set.has(s)) return s;
    }
    return null;
  }

  /**
   * Turn a URL, hostname, or loose user input into recon targets.
   * Returns { ok:true, host, domain, rdapDomain, suffix, privateSuffix } or { ok:false, error }.
   *  - domain:      registrable domain used for DNS / CT / Wayback (e.g. user.github.io, bbc.co.uk)
   *  - rdapDomain:  ICANN-registrable domain used for RDAP (e.g. github.io, bbc.co.uk)
   */
  function extractDomain(input) {
    if (input == null) return { ok: false, error: 'No input' };
    let s = String(input).trim().toLowerCase();
    if (!s) return { ok: false, error: 'No input' };
    // A messy selection ("see example.com for details"): use the first token that is a valid domain.
    if (/\s/.test(s)) {
      let firstErr = null;
      for (const tok of s.split(/\s+/)) {
        if (!/[a-z0-9-]\.[a-z]/.test(tok)) continue;
        const r = extractDomain(tok.replace(/[.,;:!?]+$/, ''));
        if (r.ok) return r;
        firstErr = firstErr || r;
      }
      return firstErr || { ok: false, error: 'No domain found in the selected text' };
    }
    s = s.replace(/^[\s"'<(\[]+|[\s"'>)\],;]+$/g, '');
    if (/^(mailto:)/.test(s)) s = s.replace(/^mailto:/, '').split('@').pop();
    else if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s) && s.includes('@') && !s.includes('/')) s = s.split('@').pop();

    let host;
    try {
      const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(s) ? s : 'http://' + s);
      if (!/^(https?|ftp|wss?):$/.test(url.protocol)) return { ok: false, error: 'Not a web URL (' + url.protocol + ')' };
      host = url.hostname;
    } catch (e) {
      return { ok: false, error: 'Could not parse a hostname' };
    }
    host = host.replace(/\.+$/, '');
    if (!host) return { ok: false, error: 'Empty hostname' };
    if (host.startsWith('[') || host.includes(':') || IPV4_RE.test(host)) {
      return { ok: false, error: 'IP addresses are out of scope — enter a domain name' };
    }
    const labels = host.split('.');
    if (labels.length < 2) return { ok: false, error: 'Not a public domain (' + host + ')' };
    if (!labels.every(l => LABEL_RE.test(l))) return { ok: false, error: 'Invalid hostname (' + host + ')' };
    if (/^\d+$/.test(labels[labels.length - 1])) return { ok: false, error: 'Invalid top-level domain' };
    if (['localhost', 'local', 'internal', 'lan', 'home', 'test', 'invalid', 'example.local'].includes(labels[labels.length - 1])) {
      return { ok: false, error: 'Not a public domain (' + host + ')' };
    }

    const icannSuffix = longestSuffix(labels, ICANN_MULTI) || labels[labels.length - 1];
    const privSuffix = longestSuffix(labels, PRIVATE_SUFFIXES);
    const icannN = icannSuffix.split('.').length;
    if (labels.length <= icannN) return { ok: false, error: '"' + host + '" is a public suffix, not a registrable domain' };
    const rdapDomain = labels.slice(-(icannN + 1)).join('.');

    let domain = rdapDomain;
    let suffix = icannSuffix;
    let privateSuffix = false;
    if (privSuffix) {
      const pN = privSuffix.split('.').length;
      privateSuffix = true;
      suffix = privSuffix;
      domain = labels.length > pN ? labels.slice(-(pN + 1)).join('.') : privSuffix;
    }
    return { ok: true, host, domain, rdapDomain, suffix, privateSuffix };
  }

  // ---------------------------------------------------------------------------
  // Dates
  // ---------------------------------------------------------------------------

  /** Parse RDAP / CT / misc dates. Accepts ISO 8601 and loose "YYYY-MM-DD ..." strings. */
  function parseDate(v) {
    if (!v) return null;
    const s = String(v).trim();
    if (/^\d{4}-\d{2}-\d{2}(T|$)/.test(s)) {
      const iso = /T/.test(s) && !/(Z|[+-]\d{2}:?\d{2})$/.test(s) ? s + 'Z' : s; // crt.sh has no zone: it's UTC
      const t = Date.parse(iso);
      if (!isNaN(t)) return new Date(t);
    }
    const m = s.match(/(\d{4})-(\d{2})-(\d{2})/);
    if (m) return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
    const t = Date.parse(s);
    return isNaN(t) ? null : new Date(t);
  }

  function ymd(d) { return d ? d.toISOString().slice(0, 10) : null; }

  /** Human age like "18y 2m" between d and now. */
  function ageString(d, now) {
    if (!d) return null;
    now = now || new Date();
    let months = (now.getUTCFullYear() - d.getUTCFullYear()) * 12 + (now.getUTCMonth() - d.getUTCMonth());
    if (now.getUTCDate() < d.getUTCDate()) months--;
    if (months < 0) return 'in the future';
    const days = Math.floor((now - d) / 86400000);
    if (months < 1) return days + ' day' + (days === 1 ? '' : 's');
    const y = Math.floor(months / 12), m = months % 12;
    return (y ? y + 'y ' : '') + m + 'm';
  }

  function daysBetween(a, b) { return Math.round((b - a) / 86400000); }

  /** Wayback "20020120142510" -> Date */
  function waybackTs(ts) {
    const m = String(ts || '').match(/^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/);
    if (!m) return null;
    return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)));
  }

  // ---------------------------------------------------------------------------
  // RDAP
  // ---------------------------------------------------------------------------

  function vcardFn(entity) {
    const arr = entity && entity.vcardArray && entity.vcardArray[1];
    if (!Array.isArray(arr)) return null;
    const fn = arr.find(p => p[0] === 'fn');
    return fn && fn[3] ? String(fn[3]) : null;
  }

  function parseRdap(j, now) {
    if (!j || typeof j !== 'object') throw new Error('Empty RDAP response');
    const ents = Array.isArray(j.entities) ? j.entities : [];
    const reg = ents.find(e => (e.roles || []).includes('registrar'));
    let registrar = reg ? vcardFn(reg) : null;
    let ianaId = null;
    if (reg && Array.isArray(reg.publicIds)) {
      const p = reg.publicIds.find(x => /iana/i.test(x.type || ''));
      if (p) ianaId = p.identifier;
    }
    const ev = {};
    for (const e of (j.events || [])) ev[(e.eventAction || '').toLowerCase()] = parseDate(e.eventDate);
    const created = ev['registration'] || null;
    const updated = ev['last changed'] || ev['last update'] || null;
    const expires = ev['expiration'] || null;
    now = now || new Date();
    return {
      domain: (j.ldhName || '').toLowerCase() || null,
      registrar: registrar || null,
      registrarIanaId: ianaId,
      created: ymd(created),
      updated: ymd(updated),
      expires: ymd(expires),
      age: ageString(created, now),
      daysToExpiry: expires ? daysBetween(now, expires) : null,
      status: (j.status || []).map(String),
      nameservers: (j.nameservers || []).map(n => (n.ldhName || '').toLowerCase()).filter(Boolean),
      dnssec: j.secureDNS ? !!j.secureDNS.delegationSigned : null,
      source: (j.links || []).map(l => l.href || l.value).find(Boolean) || null
    };
  }

  // ---------------------------------------------------------------------------
  // DNS (Cloudflare DoH JSON)
  // ---------------------------------------------------------------------------

  const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

  /** Join a DNS TXT presentation string: "\"part1\" \"part2\"" -> "part1part2". */
  function joinTxt(data) {
    const s = String(data == null ? '' : data);
    const parts = [];
    const re = /"((?:[^"\\]|\\.)*)"/g;
    let m;
    while ((m = re.exec(s))) parts.push(m[1].replace(/\\(.)/g, '$1'));
    return parts.length ? parts.join('') : s;
  }

  /** Extract answer data for a given qtype from a DoH JSON response (ignores CNAME chain hops). */
  function dohAnswers(json, type) {
    const code = DNS_TYPES[type];
    if (!json || !Array.isArray(json.Answer)) return [];
    return json.Answer.filter(a => a.type === code).map(a => {
      let d = String(a.data);
      if (type === 'TXT') return joinTxt(d);
      if (type === 'NS' || type === 'CNAME') return d.replace(/\.$/, '').toLowerCase();
      if (type === 'MX') {
        const [pref, host] = d.split(/\s+/);
        const hn = (host || '').replace(/\.$/, '').toLowerCase();
        // RFC 7505 "null MX" (0 .) means the domain accepts no mail.
        return hn ? { pref: +pref, host: hn } : { pref: +pref, host: '.', nullMx: true };
      }
      if (type === 'CAA') {
        // presentation form: 0 issue "letsencrypt.org"
        const m = d.match(/^(\d+)\s+(\S+)\s+"?(.*?)"?$/);
        return m ? { flags: +m[1], tag: m[2], value: m[3] } : { raw: d };
      }
      return d;
    });
  }

  // ---------------------------------------------------------------------------
  // SPF / DMARC
  // ---------------------------------------------------------------------------

  /** Parse SPF from a list of TXT strings. */
  function parseSpf(txts) {
    const recs = (txts || []).filter(t => /^v=spf1(\s|$)/i.test(String(t).trim()));
    if (!recs.length) return { present: false };
    const raw = String(recs[0]).trim();
    const out = { present: true, raw, multiple: recs.length > 1, mechanisms: [], includes: [], all: null, redirect: null, lookups: 0, issues: [] };
    const terms = raw.split(/\s+/).slice(1);
    for (const t of terms) {
      if (!t) continue;
      const lt = t.toLowerCase();
      if (lt.startsWith('redirect=')) { out.redirect = t.slice(9); out.lookups++; continue; }
      if (lt.startsWith('exp=')) continue;
      const m = lt.match(/^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:[:/](.*))?$/);
      if (!m) { out.issues.push('Unknown term: ' + t); continue; }
      const q = m[1] || '+', mech = m[2];
      out.mechanisms.push({ qualifier: q, mechanism: mech, value: m[3] || null });
      if (mech === 'include') out.includes.push(t.slice(t.indexOf(':') + 1));
      if (['include', 'a', 'mx', 'ptr', 'exists'].includes(mech)) out.lookups++;
      if (mech === 'ptr') out.issues.push('Uses deprecated "ptr" mechanism');
      if (mech === 'all') out.all = q;
    }
    if (out.multiple) out.issues.push('Multiple SPF records (permerror)');
    if (out.lookups > 10) out.issues.push('More than 10 DNS-lookup terms at top level (' + out.lookups + ') — likely permerror');
    if (out.all === '+') out.issues.push('"+all" authorises every host to send');
    if (out.all === null && !out.redirect) out.issues.push('No "all" mechanism — defaults to neutral');
    const map = { '-': 'fail (strict)', '~': 'softfail', '?': 'neutral', '+': 'pass (open!)' };
    out.policy = out.all ? map[out.all] : (out.redirect ? 'via redirect=' + out.redirect : 'neutral (implicit)');
    return out;
  }

  /** Parse DMARC from TXT strings at _dmarc.<domain>. */
  function parseDmarc(txts) {
    const recs = (txts || []).filter(t => /^v=DMARC1\s*(;|$)/i.test(String(t).trim()));
    if (!recs.length) return { present: false };
    const raw = String(recs[0]).trim();
    const tags = {};
    raw.split(';').forEach(p => {
      const i = p.indexOf('=');
      if (i > 0) tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim();
    });
    const out = {
      present: true, raw, multiple: recs.length > 1, tags,
      policy: (tags.p || '').toLowerCase() || null,
      subdomainPolicy: (tags.sp || '').toLowerCase() || null,
      pct: tags.pct != null && tags.pct !== '' ? Number(tags.pct) : 100,
      rua: tags.rua ? tags.rua.split(',').map(s => s.trim()) : [],
      ruf: tags.ruf ? tags.ruf.split(',').map(s => s.trim()) : [],
      adkim: (tags.adkim || 'r').toLowerCase(),
      aspf: (tags.aspf || 'r').toLowerCase(),
      issues: []
    };
    if (out.multiple) out.issues.push('Multiple DMARC records (invalid)');
    if (!['none', 'quarantine', 'reject'].includes(out.policy)) out.issues.push('Missing/invalid p= tag');
    if (isNaN(out.pct) || out.pct < 0 || out.pct > 100) out.issues.push('Invalid pct');
    else if (out.pct < 100) out.issues.push('pct=' + out.pct + ' — policy applied to only part of mail');
    if (!out.rua.length) out.issues.push('No aggregate reporting (rua)');
    return out;
  }

  /**
   * Short email-security verdict.
   * @returns {{grade:'strong'|'moderate'|'weak'|'parked', summary:string, notes:string[]}}
   */
  function emailVerdict(spf, dmarc, mxCount) {
    spf = spf || { present: false }; dmarc = dmarc || { present: false };
    const notes = [];
    const spfStrict = spf.present && !spf.multiple && (spf.all === '-' || spf.all === '~');
    const dmarcEnforced = dmarc.present && !dmarc.multiple && (dmarc.policy === 'reject' || dmarc.policy === 'quarantine') && dmarc.pct === 100;

    if (!mxCount && spf.present && spf.all === '-' && spf.mechanisms.length === 1 && dmarc.present && dmarc.policy === 'reject') {
      return { grade: 'parked', summary: 'Non-sending domain, locked down (null SPF + DMARC reject)', notes };
    }
    if (!spf.present) notes.push('No SPF record');
    else notes.push('SPF ' + spf.policy);
    if (!dmarc.present) notes.push('No DMARC record');
    else notes.push('DMARC p=' + (dmarc.policy || '?') + (dmarc.pct !== 100 ? ' pct=' + dmarc.pct : ''));
    (spf.issues || []).concat(dmarc.issues || []).forEach(i => notes.push(i));

    let grade, summary;
    if (spf.all === '+' || (!spf.present && !dmarc.present)) {
      grade = 'weak'; summary = 'Spoofable — no meaningful sender authentication';
    } else if (spfStrict && dmarcEnforced && dmarc.policy === 'reject') {
      grade = 'strong'; summary = 'Strong — SPF + DMARC reject enforced';
    } else if (spfStrict && dmarcEnforced) {
      grade = 'strong'; summary = 'Good — SPF + DMARC quarantine enforced';
    } else if (dmarc.present && dmarc.policy === 'none') {
      grade = 'moderate'; summary = 'Monitoring only — DMARC p=none does not block spoofing';
    } else if (!dmarc.present) {
      grade = 'weak'; summary = 'Spoofable — SPF without DMARC enforcement';
    } else {
      grade = 'moderate'; summary = 'Partial — authentication present but not fully enforced';
    }
    if (!mxCount) notes.push('No usable MX records (domain does not receive mail)');
    return { grade, summary, notes };
  }

  // ---------------------------------------------------------------------------
  // Extra email-security records: MTA-STS, TLS-RPT, BIMI, DKIM selectors
  // ---------------------------------------------------------------------------

  /** Parse a "k=v; k=v" TXT record whose v= tag matches `version` (e.g. STSv1). Null if absent. */
  function parseTagRecord(txts, version) {
    const re = new RegExp('^v=' + version + '\\s*(;|$)', 'i');
    const recs = (txts || []).map(t => String(t).trim()).filter(t => re.test(t));
    if (!recs.length) return null;
    const tags = {};
    recs[0].split(';').forEach(p => {
      const i = p.indexOf('=');
      if (i > 0) tags[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim();
    });
    return { raw: recs[0], tags, multiple: recs.length > 1 };
  }

  /** Common DKIM selectors used by big mail providers. Only the public DNS name is queried. */
  const DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'default', 'k1', 'k2', 's1', 's2',
    'dkim', 'mail', 'smtp', 'mxvault', 'zoho', 'protonmail', 'fm1', 'mandrill', 'everlytickey1', 'sig1'];

  /** True when a TXT list contains a DKIM public key (v=DKIM1 or a p= tag). Empty p= means revoked. */
  function parseDkim(txts) {
    const rec = (txts || []).map(t => String(t).trim()).find(t => /(^|;)\s*(v=DKIM1|p=)/i.test(t));
    if (!rec) return null;
    const p = (rec.match(/(?:^|;)\s*p=([^;]*)/i) || [])[1];
    const k = (rec.match(/(?:^|;)\s*k=([^;]*)/i) || [])[1];
    return { raw: rec, keyType: (k || 'rsa').trim().toLowerCase(), revoked: p != null && p.trim() === '' };
  }

  /** Summarise MTA-STS / TLS-RPT / BIMI / DKIM findings into notes. */
  function emailExtras(x) {
    x = x || {};
    const notes = [];
    const mta = parseTagRecord(x.mtaSts, 'STSv1');
    const tls = parseTagRecord(x.tlsRpt, 'TLSRPTv1');
    const bimi = parseTagRecord(x.bimi, 'BIMI1');
    notes.push(mta ? 'MTA-STS published (id=' + (mta.tags.id || '?') + ')' : 'No MTA-STS (inbound TLS not enforced)');
    notes.push(tls ? 'TLS-RPT reports to ' + (tls.tags.rua || '?') : 'No TLS-RPT reporting');
    if (bimi) notes.push('BIMI logo published' + (bimi.tags.a ? ' with VMC certificate' : ''));
    const dkim = (x.dkim || []).filter(d => d && d.record);
    if (dkim.length) notes.push('DKIM keys found for selector' + (dkim.length > 1 ? 's ' : ' ') + dkim.map(d => d.selector + (d.record.revoked ? ' (revoked)' : '')).join(', '));
    else notes.push('No DKIM key at common selectors (the domain may use a custom selector)');
    return { mtaSts: mta, tlsRpt: tls, bimi, dkim: dkim.map(d => ({ selector: d.selector, keyType: d.record.keyType, revoked: d.record.revoked })), notes };
  }

  // ---------------------------------------------------------------------------
  // Certificate transparency (crt.sh)
  // ---------------------------------------------------------------------------

  function issuerShort(issuer) {
    const s = String(issuer || '');
    const cn = s.match(/CN=([^,]+)/), o = s.match(/O=("[^"]+"|[^,]+)/);
    const on = o ? o[1].replace(/"/g, '').trim() : null, cnn = cn ? cn[1].trim() : null;
    if (on && cnn && on !== cnn) return on + ' — ' + cnn;
    return cnn || on || s || null;
  }

  /**
   * Summarise crt.sh JSON rows for a domain.
   * name_value may hold several newline-separated names; wildcards are stripped, names lower-cased,
   * deduped, filtered to the domain, sorted, and capped.
   */
  function summarizeCrt(rows, domain, cap) {
    cap = cap || 200;
    domain = String(domain || '').toLowerCase();
    rows = Array.isArray(rows) ? rows : [];
    const ids = new Set();
    const names = new Set();
    let newest = null, newestKey = '';
    for (const r of rows) {
      if (r && r.id != null) ids.add(r.id);
      const vals = String((r && r.name_value) || '').split(/\n+/).concat(r && r.common_name ? [r.common_name] : []);
      for (let n of vals) {
        n = n.trim().toLowerCase().replace(/^(\*\.)+/, '').replace(/\.$/, '');
        if (!n || n.includes('@') || n.includes(' ')) continue;
        if (!/^[a-z0-9.-]+$/.test(n)) continue;
        if (domain && !(n === domain || n.endsWith('.' + domain))) continue;
        names.add(n);
      }
      const key = r && String(r.not_before || r.entry_timestamp || '');
      if (key && (!newest || key > newestKey)) { newest = r; newestKey = key; }
    }
    const all = Array.from(names).sort((a, b) => {
      const da = a.split('.').length, db = b.split('.').length;
      return a === domain ? -1 : b === domain ? 1 : (da - db) || a.localeCompare(b);
    });
    return {
      certCount: ids.size || rows.length,
      uniqueNames: all.length,
      subdomains: all.slice(0, cap),
      truncated: all.length > cap,
      newest: newest ? {
        issuer: issuerShort(newest.issuer_name),
        notBefore: ymd(parseDate(newest.not_before)),
        notAfter: ymd(parseDate(newest.not_after)),
        commonName: newest.common_name || null,
        id: newest.id
      } : null
    };
  }

  // ---------------------------------------------------------------------------
  // Wayback
  // ---------------------------------------------------------------------------

  function parseWayback(availableJson, cdxJson) {
    const out = { latest: null, latestUrl: null, first: null, firstUrl: null };
    const c = availableJson && availableJson.archived_snapshots && availableJson.archived_snapshots.closest;
    if (c && c.available !== false) {
      const d = waybackTs(c.timestamp);
      out.latest = d ? d.toISOString().replace('.000Z', 'Z') : null;
      out.latestUrl = c.url ? String(c.url).replace(/^http:/, 'https:') : null;
    }
    if (Array.isArray(cdxJson) && cdxJson.length > 1) {
      const head = cdxJson[0], row = cdxJson[1];
      const ti = head.indexOf('timestamp'), oi = head.indexOf('original');
      const ts = row[ti >= 0 ? ti : 1], orig = row[oi >= 0 ? oi : 2];
      const d = waybackTs(ts);
      out.first = d ? d.toISOString().replace('.000Z', 'Z') : null;
      out.firstUrl = ts ? 'https://web.archive.org/web/' + ts + '/' + orig : null;
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Quick links & report
  // ---------------------------------------------------------------------------

  function quickLinks(domain) {
    const d = encodeURIComponent(domain);
    return [
      { id: 'wayback', label: 'Wayback calendar', url: 'https://web.archive.org/web/*/' + domain },
      { id: 'crtsh', label: 'crt.sh', url: 'https://crt.sh/?q=%25.' + d },
      { id: 'virustotal', label: 'VirusTotal', url: 'https://www.virustotal.com/gui/domain/' + d },
      { id: 'urlscan', label: 'URLScan', url: 'https://urlscan.io/search/#domain%3A' + d },
      { id: 'shodan', label: 'Shodan', url: 'https://www.shodan.io/search?query=hostname%3A' + d },
      { id: 'securitytrails', label: 'SecurityTrails', url: 'https://securitytrails.com/domain/' + d + '/dns' }
    ];
  }

  function mdEsc(s) { return String(s == null ? '—' : s).replace(/\|/g, '\\|'); }

  /** Per-section plain text/markdown, used by copy buttons and the Markdown export. */
  function sectionMarkdown(key, data) {
    if (!data) return '_not loaded_';
    if (data.error) return '_error: ' + data.error + '_';
    const L = [];
    const row = (k, v) => L.push('- **' + k + ':** ' + (v == null || v === '' || (Array.isArray(v) && !v.length) ? '—' : (Array.isArray(v) ? v.join(', ') : v)));
    switch (key) {
      case 'rdap':
        row('Registrar', data.registrar + (data.registrarIanaId ? ' (IANA ' + data.registrarIanaId + ')' : ''));
        row('Created', data.created); row('Age', data.age); row('Updated', data.updated);
        row('Expires', data.expires + (data.daysToExpiry != null ? ' (' + data.daysToExpiry + ' days)' : ''));
        row('Status', data.status); row('Nameservers', data.nameservers);
        row('DNSSEC', data.dnssec == null ? null : (data.dnssec ? 'signed' : 'unsigned'));
        if (data.queried && data.queried !== data.domain) row('Queried as', data.queried);
        break;
      case 'dns': {
        const r = data.records || {};
        row('A', r.A); row('AAAA', r.AAAA);
        row('MX', (r.MX || []).map(m => m.pref + ' ' + m.host + (m.nullMx ? ' (null MX)' : '')));
        row('NS', r.NS);
        row('CAA', (r.CAA || []).map(c => c.raw || (c.tag + ' ' + c.value)));
        L.push('- **TXT:**'); (r.TXT || []).forEach(t => L.push('  - `' + t.replace(/`/g, "'") + '`'));
        if (data.email) {
          L.push('', '**Email security: ' + data.email.verdict.grade.toUpperCase() + '** — ' + data.email.verdict.summary);
          if (data.email.spf && data.email.spf.raw) L.push('- SPF: `' + data.email.spf.raw + '`');
          if (data.email.dmarc && data.email.dmarc.raw) L.push('- DMARC: `' + data.email.dmarc.raw + '`');
          data.email.verdict.notes.forEach(n => L.push('- ' + n));
          if (data.email.extras) data.email.extras.notes.forEach(n => L.push('- ' + n));
        }
        if (data.dnssecValidated != null) row('DNSSEC validated (AD bit)', data.dnssecValidated ? 'yes' : 'no');
        break;
      }
      case 'hosting':
        row('IP', data.ip); row('Country', data.country ? data.country + (data.countryCode ? ' (' + data.countryCode + ')' : '') : null);
        row('City', data.city); row('ISP', data.isp); row('Org', data.org); row('ASN', data.asn ? 'AS' + data.asn : null);
        break;
      case 'ct':
        row('Certificates', data.certCount + (data.scope ? ' (' + data.scope + ')' : '')); row('Unique names', data.uniqueNames + (data.truncated ? ' (showing first ' + data.subdomains.length + ')' : ''));
        if (data.newest) row('Newest cert', data.newest.notBefore + ' — ' + data.newest.issuer);
        L.push('- **Names:**'); data.subdomains.forEach(s => L.push('  - ' + s));
        break;
      case 'wayback':
        row('First capture', data.first ? data.first + ' ' + data.firstUrl : null);
        row('Latest capture', data.latest ? data.latest + ' ' + data.latestUrl : null);
        break;
      default:
        L.push('```json', JSON.stringify(data, null, 2), '```');
    }
    return L.join('\n');
  }

  const SECTION_TITLES = { rdap: 'Registration (RDAP)', dns: 'DNS & email security', hosting: 'Hosting', ct: 'Certificate transparency', wayback: 'Wayback Machine' };

  function reportMarkdown(report) {
    const L = ['# Site Recon Lens report: ' + report.domain, '',
      '- Generated: ' + report.generatedAt,
      '- Input host: ' + (report.host || report.domain),
      '- Tool: Site Recon Lens v' + (report.version || '?') + ' (passive, public records only)', ''];
    for (const k of ['rdap', 'dns', 'hosting', 'ct', 'wayback']) {
      L.push('## ' + SECTION_TITLES[k], '', sectionMarkdown(k, report.sections[k]), '');
    }
    L.push('## Quick links', '');
    quickLinks(report.domain).forEach(q => L.push('- [' + q.label + '](' + q.url + ')'));
    L.push('');
    return L.join('\n');
  }

  const api = {
    ICANN_MULTI, PRIVATE_SUFFIXES, DNS_TYPES, SECTION_TITLES,
    extractDomain, parseDate, ageString, waybackTs, parseRdap, joinTxt, dohAnswers,
    parseSpf, parseDmarc, emailVerdict, parseTagRecord, parseDkim, emailExtras, DKIM_SELECTORS, issuerShort, summarizeCrt, parseWayback,
    quickLinks, sectionMarkdown, reportMarkdown, mdEsc
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SRL = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
