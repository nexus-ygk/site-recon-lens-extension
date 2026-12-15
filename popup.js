/* Site Recon Lens — popup controller. (c) 2026 w8eyzzz — MIT */
(function () {
  'use strict';
  const SRL = window.SRL;
  const VERSION = chrome.runtime.getManifest().version;
  const KEYS = ['rdap', 'dns', 'hosting', 'ct', 'wayback'];
  const RECENT_KEY = 'srl.recent';

  const $ = (sel, el) => (el || document).querySelector(sel);
  const params = new URLSearchParams(location.search);
  if (params.has('q') || params.has('error')) document.body.classList.add('tab');

  let report = null;
  let runId = 0;

  // ---------------------------------------------------------------- DOM helper
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.appendChild(typeof kid === 'string' || typeof kid === 'number' ? document.createTextNode(String(kid)) : kid);
    }
    return el;
  }
  const dash = v => (v == null || v === '' ? '—' : v);
  function kv(rows) {
    return h('dl', { class: 'kv' }, rows.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v instanceof Node ? v : dash(v))]));
  }
  function list(title, items, render, cls) {
    return h('div', { class: 'rr' + (cls ? ' ' + cls : '') }, h('h3', null, title + (items && items.length > 3 ? ' (' + items.length + ')' : '')),
      h('ul', null, items && items.length ? items.map(i => h('li', null, render ? render(i) : i)) : h('li', { class: 'empty' }, 'none')));
  }

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove('show'), 1400);
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); }
    catch (e) {
      const ta = h('textarea', { style: 'position:fixed;opacity:0' }); ta.value = text;
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast('Copied');
  }

  // ---------------------------------------------------------------- fetching
  async function fetchJSON(url, opts) {
    opts = opts || {};
    const tries = (opts.retries || 0) + 1;
    let lastErr;
    for (let i = 0; i < tries; i++) {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), opts.timeout || 15000);
      try {
        const res = await fetch(url, { headers: opts.headers || { Accept: 'application/json' }, signal: ctl.signal, credentials: 'omit', cache: 'no-store' });
        if (!res.ok) {
          const err = new Error('HTTP ' + res.status + (res.statusText ? ' ' + res.statusText : ''));
          err.status = res.status;
          try { err.body = (await res.text()).slice(0, 2000); } catch (_) { /* ignore */ }
          throw err;
        }
        const txt = await res.text();
        try { return JSON.parse(txt); }
        catch (e) { throw new Error('Unexpected non-JSON response'); }
      } catch (e) {
        lastErr = e.name === 'AbortError' ? new Error('Timed out') : e;
        if (e.status && e.status < 500 && e.status !== 429) break; // don't retry client errors
        if (i + 1 < tries) await new Promise(r => setTimeout(r, opts.retryDelay || 1200));
      } finally { clearTimeout(timer); }
    }
    throw lastErr;
  }

  function doh(name, type) {
    return fetchJSON('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(name) + '&type=' + type,
      { headers: { Accept: 'application/dns-json' }, timeout: 10000, retries: 1 });
  }

  // ---------------------------------------------------------------- loaders
  async function loadRdap(t) {
    try {
      const j = await fetchJSON('https://rdap.org/domain/' + encodeURIComponent(t.rdapDomain), { headers: { Accept: 'application/rdap+json, application/json' }, timeout: 20000, retries: 1 });
      const r = SRL.parseRdap(j);
      r.queried = t.rdapDomain;
      return r;
    } catch (e) {
      if (e.status === 404) {
        // rdap.org answers 404 itself when the TLD has no RDAP server; the registry answers 404 when the name is free.
        let title = '';
        try { title = String(JSON.parse(e.body || '{}').title || ''); } catch (_) { /* ignore */ }
        if (/no rdap service/i.test(title)) throw new Error('The .' + t.rdapDomain.split('.').pop() + ' registry publishes no RDAP service — try the registry\'s own WHOIS site');
        throw new Error('No RDAP record — the domain looks unregistered');
      }
      throw e;
    }
  }

  async function loadDns(t) {
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA'];
    const settled = await Promise.allSettled(types.map(ty => doh(t.domain, ty)).concat([doh('_dmarc.' + t.domain, 'TXT')]));
    // Extra email-security records, queried in parallel through the same public DoH resolver.
    const txtOf = name => doh(name, 'TXT').then(j => SRL.dohAnswers(j, 'TXT'), () => []);
    const extrasP = Promise.all([
      txtOf('_mta-sts.' + t.domain), txtOf('_smtp._tls.' + t.domain), txtOf('default._bimi.' + t.domain),
      Promise.all(SRL.DKIM_SELECTORS.map(sel => txtOf(sel + '._domainkey.' + t.domain).then(txts => ({ selector: sel, record: SRL.parseDkim(txts) }))))
    ]);
    const ok = settled.filter(s => s.status === 'fulfilled');
    if (!ok.length) throw settled[0].reason || new Error('DNS lookups failed');
    const first = ok[0].value;
    if (first && first.Status === 3) throw new Error('NXDOMAIN — the domain does not resolve');
    const records = {}, errors = {};
    types.forEach((ty, i) => {
      const s = settled[i];
      if (s.status === 'fulfilled') records[ty] = SRL.dohAnswers(s.value, ty);
      else { records[ty] = []; errors[ty] = s.reason.message; }
    });
    records.MX.sort((a, b) => a.pref - b.pref);
    const dmarcSettled = settled[types.length];
    const dmarcTxt = dmarcSettled.status === 'fulfilled' ? SRL.dohAnswers(dmarcSettled.value, 'TXT') : [];
    const spf = SRL.parseSpf(records.TXT);
    const dmarc = SRL.parseDmarc(dmarcTxt);
    const verdict = SRL.emailVerdict(spf, dmarc, records.MX.filter(m => !m.nullMx).length);
    if (records.MX.some(m => m.nullMx)) verdict.notes.push('Null MX published (RFC 7505) — explicitly accepts no mail');
    const [mtaSts, tlsRpt, bimi, dkim] = await extrasP;
    const extras = SRL.emailExtras({ mtaSts, tlsRpt, bimi, dkim });
    // AD flag = Cloudflare validated the DNSSEC chain for this answer.
    const dnssecValidated = typeof first.AD === 'boolean' ? first.AD : null;
    return { name: t.domain, records, errors, dnssecValidated, email: { spf, dmarc, verdict, extras } };
  }

  async function loadHosting(t, dnsPromise) {
    let ips = [];
    try { ips = ((await dnsPromise).records.A || []).filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip)); } catch (e) { /* fall through */ }
    let via = t.domain;
    if (!ips.length && t.host !== t.domain) {
      try { ips = SRL.dohAnswers(await doh(t.host, 'A'), 'A'); via = t.host; } catch (e) { /* ignore */ }
    }
    if (!ips.length) throw new Error('No A record to look up');
    const j = await fetchJSON('https://ipwho.is/' + encodeURIComponent(ips[0]), { timeout: 12000, retries: 1 });
    if (j.success === false) throw new Error(j.message || 'ipwho.is lookup failed');
    const c = j.connection || {};
    return {
      ip: j.ip || ips[0], via, otherIps: ips.slice(1),
      country: j.country || null, countryCode: j.country_code || null, flag: (j.flag && j.flag.emoji) || null,
      region: j.region || null, city: j.city || null,
      isp: c.isp || null, org: c.org || null, asn: c.asn || null, asDomain: c.domain || null
    };
  }

  async function loadCt(t) {
    // crt.sh is a free community service and often answers 502/timeout under load.
    // Try the full history first; if it keeps failing, fall back to unexpired certs only.
    const base = 'https://crt.sh/?q=' + encodeURIComponent('%.' + t.domain) + '&output=json';
    let rows, scope = 'all logged certificates';
    try {
      rows = await fetchJSON(base, { timeout: 45000, retries: 1, retryDelay: 3000 });
    } catch (e) {
      if (e.status && e.status < 500 && e.status !== 429) throw e;
      try {
        rows = await fetchJSON(base + '&exclude=expired', { timeout: 30000, retries: 1, retryDelay: 3000 });
        scope = 'unexpired only — full-history query failed (' + e.message + ')';
      } catch (e2) {
        throw new Error('crt.sh unavailable (' + e.message + ') — it is often overloaded; retry in a minute');
      }
    }
    if (!Array.isArray(rows)) throw new Error('Unexpected crt.sh response');
    const out = SRL.summarizeCrt(rows, t.domain, 200);
    out.scope = scope;
    return out;
  }

  async function loadWayback(t) {
    const [avail, cdx] = await Promise.allSettled([
      fetchJSON('https://archive.org/wayback/available?url=' + encodeURIComponent(t.domain), { timeout: 20000, retries: 1 }),
      fetchJSON('https://web.archive.org/cdx/search/cdx?url=' + encodeURIComponent(t.domain) + '&limit=1&output=json', { timeout: 25000, retries: 1 })
    ]);
    if (avail.status === 'rejected' && cdx.status === 'rejected') throw avail.reason;
    const w = SRL.parseWayback(avail.status === 'fulfilled' ? avail.value : null, cdx.status === 'fulfilled' ? cdx.value : null);
    w.partial = avail.status === 'rejected' || cdx.status === 'rejected';
    return w;
  }

  // ---------------------------------------------------------------- renderers
  const pillFor = s => {
    const v = String(s).toLowerCase();
    let cls = 'pill';
    if (/hold|redemption|pending delete|inactive/.test(v)) cls += ' bad';
    else if (/prohibited|^active$|^ok$/.test(v)) cls += ' good';
    return h('span', { class: cls }, s);
  };

  const RENDER = {
    rdap(d) {
      let exp = d.expires;
      if (exp && d.daysToExpiry != null) {
        const cls = d.daysToExpiry < 0 ? 'pill bad' : d.daysToExpiry < 30 ? 'pill warn' : 'muted';
        exp = h('span', null, d.expires + ' ', h('span', { class: cls }, d.daysToExpiry < 0 ? 'expired' : 'in ' + d.daysToExpiry + 'd'));
      }
      let age = d.age;
      if (d.created) {
        const young = (Date.now() - Date.parse(d.created)) < 90 * 86400000;
        age = h('span', null, d.age || '—', young ? h('span', { class: 'pill warn', style: 'margin-left:6px' }, 'new domain') : null);
      }
      return [
        kv([
          ['Registrar', d.registrar ? d.registrar + (d.registrarIanaId ? ' · IANA ' + d.registrarIanaId : '') : null],
          ['Created', d.created], ['Age', age], ['Updated', d.updated], ['Expires', exp],
          ['DNSSEC', d.dnssec == null ? null : d.dnssec ? 'signed' : 'unsigned'],
          d.queried && report && report.domain !== d.queried ? ['Queried as', d.queried] : null
        ]),
        h('div', { class: 'rr' }, h('h3', null, 'Status'), d.status.length ? h('div', { class: 'pills' }, d.status.map(pillFor)) : h('span', { class: 'muted' }, 'none')),
        list('Nameservers', d.nameservers)
      ];
    },
    dns(d) {
      const r = d.records, v = d.email.verdict;
      const label = { strong: 'Strong', moderate: 'Moderate', weak: 'Weak', parked: 'Locked down' }[v.grade];
      return [
        h('div', { class: 'verdict ' + v.grade }, h('b', null, 'Email security: ' + label), h('span', null, v.summary),
          v.notes.length ? h('ul', null, v.notes.map(n => h('li', null, n))) : null),
        d.email.extras ? list('Transport & signing', d.email.extras.notes) : null,
        d.dnssecValidated != null ? kv([['DNSSEC', d.dnssecValidated ? 'validated by resolver (AD)' : 'not validated']]) : null,
        list('A', r.A), list('AAAA', r.AAAA),
        list('MX', r.MX, m => m.pref + '  ' + m.host + (m.nullMx ? '  (null MX — accepts no mail)' : '')),
        list('NS', r.NS),
        list('TXT', r.TXT.slice().sort((a, b) => /^v=spf1/i.test(b) - /^v=spf1/i.test(a)), null, 'scroll'),
        list('CAA', r.CAA, c => c.raw || (c.flags + ' ' + c.tag + ' "' + c.value + '"')),
        list('DMARC (_dmarc.' + d.name + ')', d.email.dmarc.present ? [d.email.dmarc.raw] : []),
        Object.keys(d.errors).length ? h('p', { class: 'err-msg' }, 'Some lookups failed: ' + Object.entries(d.errors).map(([k, e]) => k + ' (' + e + ')').join(', ')) : null
      ];
    },
    hosting(d) {
      return kv([
        ['IP', d.ip + (d.via !== (report && report.domain) ? '  (via ' + d.via + ')' : '')],
        ['Country', d.country ? (d.flag ? d.flag + ' ' : '') + d.country + (d.countryCode ? ' (' + d.countryCode + ')' : '') : null],
        ['Location', [d.city, d.region].filter(Boolean).join(', ') || null],
        ['ISP', d.isp], ['Org', d.org],
        ['ASN', d.asn ? 'AS' + d.asn + (d.asDomain ? ' · ' + d.asDomain : '') : null],
        d.otherIps.length ? ['Other A', d.otherIps.join(', ')] : null
      ]);
    },
    ct(d) {
      const ul = h('ul');
      const fill = f => {
        ul.textContent = '';
        const items = f ? d.subdomains.filter(s => s.includes(f)) : d.subdomains;
        (items.length ? items : ['(no match)']).forEach(s => ul.appendChild(h('li', null, s)));
      };
      fill('');
      const filter = h('input', { class: 'subfilter', type: 'search', placeholder: 'filter ' + d.subdomains.length + ' names…', spellcheck: 'false', 'aria-label': 'Filter names' });
      filter.addEventListener('input', () => fill(filter.value.trim().toLowerCase()));
      const copyNames = h('button', { type: 'button', class: 'copy', title: 'Copy the (filtered) names, one per line', onclick: () => {
        const f = filter.value.trim().toLowerCase();
        copyText(d.subdomains.filter(s => !f || s.includes(f)).join('\n'));
      } }, 'Copy names');
      return [
        kv([
          ['Certificates', d.certCount.toLocaleString() + (d.scope && d.scope !== 'all logged certificates' ? ' · unexpired only' : '')],
          ['Unique names', d.uniqueNames.toLocaleString() + (d.truncated ? ' (showing 200)' : '')],
          ['Newest cert', d.newest ? d.newest.notBefore + ' · ' + d.newest.issuer : null],
          d.newest ? ['Newest CN', d.newest.commonName] : null
        ]),
        d.subdomains.length ? [h('div', { class: 'subrow' }, filter, copyNames), h('div', { class: 'subs' }, ul)] : h('p', { class: 'muted' }, 'No names logged in CT.')
      ];
    },
    wayback(d) {
      const link = (txt, url) => url ? h('a', { href: url, target: '_blank', rel: 'noopener' }, txt) : null;
      return [
        kv([
          ['First capture', d.first ? link(d.first.slice(0, 10), d.firstUrl) : 'none found'],
          ['Latest capture', d.latest ? link(d.latest.slice(0, 10), d.latestUrl) : 'none found'],
          ['Archive span', d.first && d.latest ? SRL.ageString(new Date(d.first), new Date(d.latest)) : null]
        ]),
        d.partial ? h('p', { class: 'muted' }, 'One Wayback endpoint did not answer; results may be partial.') : null
      ];
    }
  };

  // ---------------------------------------------------------------- section state
  function card(key) { return document.querySelector('.card[data-key="' + key + '"]'); }
  function setLoading(key) {
    const c = card(key);
    c.className = 'card loading';
    $('.state', c).textContent = 'loading';
    $('.copy', c).disabled = true;
    const b = $('.body', c); b.textContent = '';
    b.append(h('div', { class: 'skeleton' }), h('div', { class: 'skeleton short' }), h('div', { class: 'skeleton' }));
  }
  function setResult(key, data, ms) {
    const c = card(key);
    c.className = 'card ok';
    $('.state', c).textContent = (ms / 1000).toFixed(1) + 's';
    $('.copy', c).disabled = false;
    const b = $('.body', c); b.textContent = '';
    try { [RENDER[key](data)].flat(2).filter(Boolean).forEach(n => b.appendChild(n)); }
    catch (e) { b.appendChild(h('p', { class: 'err-msg' }, 'Render error: ' + e.message)); }
  }
  function setError(key, err) {
    const c = card(key);
    c.className = 'card error';
    $('.state', c).textContent = 'error';
    $('.copy', c).disabled = false;
    const b = $('.body', c); b.textContent = '';
    let msg = err && err.message ? err.message : String(err);
    if (/Failed to fetch|NetworkError/i.test(msg)) msg = 'Network error — the source may be down or blocked';
    b.append(h('p', { class: 'err-msg' }, msg),
      h('button', { class: 'copy', onclick: () => runSection(key) }, 'Retry'));
  }

  const LOADERS = {
    rdap: t => loadRdap(t),
    dns: t => loadDns(t),
    hosting: t => loadHosting(t, report._dnsPromise || loadDns(t)),
    ct: t => loadCt(t),
    wayback: t => loadWayback(t)
  };

  function runSection(key) {
    const my = runId, t = report.target, t0 = performance.now();
    setLoading(key);
    const p = LOADERS[key](t);
    if (key === 'dns') report._dnsPromise = p;
    p.then(data => {
      if (my !== runId) return;
      report.sections[key] = data;
      setResult(key, data, performance.now() - t0);
    }, err => {
      if (my !== runId) return;
      report.sections[key] = { error: (err && err.message) || String(err) };
      setError(key, err);
    });
    return p;
  }

  // ---------------------------------------------------------------- main flow
  function showNotice(msg, isErr) {
    const n = $('#notice');
    n.textContent = msg; n.className = 'notice' + (isErr ? ' err' : ''); n.hidden = false;
  }

  async function saveRecent(domain) {
    try {
      const got = await chrome.storage.local.get(RECENT_KEY);
      const arr = [domain].concat((got[RECENT_KEY] || []).filter(d => d !== domain)).slice(0, 8);
      await chrome.storage.local.set({ [RECENT_KEY]: arr });
      renderRecent(arr);
    } catch (e) { /* storage optional */ }
  }
  function renderRecent(arr) {
    const r = $('#recent'); r.textContent = '';
    (arr || []).forEach(d => r.appendChild(h('button', { type: 'button', title: 'Recon ' + d, onclick: () => { $('#q').value = d; run(d); } }, d)));
    r.hidden = !(arr && arr.length);
  }

  function run(input) {
    const t = SRL.extractDomain(input);
    if (!t.ok) {
      showNotice(t.error, true);
      return;
    }
    runId++;
    $('#notice').hidden = true;
    $('#q').value = t.domain;
    report = { tool: 'Site Recon Lens', version: VERSION, domain: t.domain, host: t.host, rdapDomain: t.rdapDomain, generatedAt: new Date().toISOString(), target: t, sections: {} };
    $('#t-domain').textContent = t.domain;
    const meta = [];
    if (t.host !== t.domain) meta.push('from ' + t.host);
    meta.push('suffix .' + t.suffix + (t.privateSuffix ? ' (hosting platform — RDAP uses ' + t.rdapDomain + ')' : ''));
    $('#t-meta').textContent = meta.join(' · ');
    $('#target').hidden = false;
    $('#sections').hidden = false;
    $('#foot').hidden = false;

    const links = $('#links'); links.textContent = '';
    SRL.quickLinks(t.domain).forEach(q => links.appendChild(h('button', { type: 'button', title: q.url, onclick: () => chrome.tabs.create({ url: q.url }) }, q.label)));

    // DNS first so hosting can chain on its A records; everything else in parallel.
    report._dnsPromise = null;
    runSection('dns');
    ['rdap', 'hosting', 'ct', 'wayback'].forEach(runSection);
    saveRecent(t.domain);
  }

  // ---------------------------------------------------------------- export
  function exportable() {
    const { _dnsPromise, target, ...rest } = report;
    return Object.assign({}, rest, { suffix: target.suffix, privateSuffix: target.privateSuffix, quickLinks: SRL.quickLinks(report.domain) });
  }
  function download(name, mime, text) {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const a = h('a', { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }
  function stamp() { return new Date().toISOString().slice(0, 19).replace(/[-:T]/g, ''); }
  function pendingWarning() {
    const pending = KEYS.filter(k => !report.sections[k]);
    if (pending.length) toast('Exporting — still loading: ' + pending.join(', '));
  }

  // ---------------------------------------------------------------- wiring
  $('#search').addEventListener('submit', e => { e.preventDefault(); run($('#q').value); });
  $('#btn-refresh').addEventListener('click', () => { if (report) run(report.host); else run($('#q').value); });
  document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', () => {
    const k = b.getAttribute('data-copy');
    if (!report) return;
    copyText('## ' + SRL.SECTION_TITLES[k] + ' — ' + report.domain + '\n\n' + SRL.sectionMarkdown(k, report.sections[k]));
  }));
  $('#exp-json').addEventListener('click', () => {
    if (!report) return; pendingWarning();
    download('recon-' + report.domain + '-' + stamp() + '.json', 'application/json', JSON.stringify(exportable(), null, 2));
  });
  $('#exp-md').addEventListener('click', () => {
    if (!report) return; pendingWarning();
    download('recon-' + report.domain + '-' + stamp() + '.md', 'text/markdown', SRL.reportMarkdown(exportable()));
  });

  $('#ver').textContent = 'v' + VERSION;
  (async function init() {
    try { const got = await chrome.storage.local.get(RECENT_KEY); renderRecent(got[RECENT_KEY]); } catch (e) { /* ignore */ }
    if (params.has('error')) { showNotice('Context menu: ' + params.get('error'), true); return; }
    if (params.has('q')) { run(params.get('q')); return; }
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const t = tab && tab.url ? SRL.extractDomain(tab.url) : { ok: false };
      if (t.ok) { run(tab.url); return; }
    } catch (e) { /* ignore */ }
    showNotice('This tab has no public domain. Type a domain or URL above.');
    $('#q').focus();
  })();
})();
