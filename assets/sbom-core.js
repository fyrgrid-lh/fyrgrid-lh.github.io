window.FyrgridCore = (() => {
  const RESTRICTIVE = ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'SSPL-1.0'];

  function esc(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function parseDeps(fmt, raw) {
    const deps = new Map();
    if (fmt === 'requirements') {
      for (const l of raw.split(/\r?\n/)) {
        const clean = l.split('#')[0].trim();
        const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)/.exec(clean);
        if (m) {
          const purl = `pkg:pypi/${encodeURIComponent(m[1].toLowerCase())}@${encodeURIComponent(m[2])}`;
          deps.set(purl, { name: m[1], version: m[2], purl });
        }
      }
    } else if (fmt === 'gomod') {
      let inBlock = false;
      for (const l of raw.split(/\r?\n/)) {
        const c = l.split('//')[0].trim();
        if (c.startsWith('require (')) { inBlock = true; continue; }
        if (inBlock && c === ')') { inBlock = false; continue; }
        const t = c.startsWith('require ') ? c.slice(8).trim() : (inBlock ? c : '');
        const m = /^([^\s]+)\s+(v[0-9][^\s]*)/.exec(t);
        if (m) {
          const purl = `pkg:golang/${m[1]}@${encodeURIComponent(m[2])}`;
          deps.set(purl, { name: m[1], version: m[2], purl });
        }
      }
    } else if (fmt === 'cargo') {
      for (const blk of raw.split('[[package]]').slice(1)) {
        const n = /^name\s*=\s*"([^"]+)"/m.exec(blk);
        const v = /^version\s*=\s*"([^"]+)"/m.exec(blk);
        if (n && v) {
          const purl = `pkg:cargo/${encodeURIComponent(n[1])}@${encodeURIComponent(v[1])}`;
          deps.set(purl, { name: n[1], version: v[1], purl });
        }
      }
    } else if (fmt === 'npm') {
      const json = JSON.parse(raw);
      for (const [k, meta] of Object.entries(json.packages || {})) {
        if (!k || !meta.version) continue;
        const idx = k.lastIndexOf('node_modules/');
        if (idx === -1) continue;
        const name = meta.name || k.slice(idx + 13);
        const purl = name.startsWith('@') && name.includes('/')
          ? `pkg:npm/${encodeURIComponent(name.split('/')[0])}/${encodeURIComponent(name.split('/')[1])}@${encodeURIComponent(meta.version)}`
          : `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(meta.version)}`;
        deps.set(purl, { name, version: meta.version, purl, license: meta.license });
      }
    }
    return Array.from(deps.values()).sort((a, b) => a.purl.localeCompare(b.purl));
  }

  function buildCycloneDx(deps, toolName = 'Fyrgrid Web Tool') {
    return {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'Fyrgrid', name: toolName, version: '1.0.0' }],
      },
      components: deps.map((d) => ({
        type: 'library',
        'bom-ref': d.purl,
        name: d.name,
        version: d.version,
        purl: d.purl,
        ...(d.license ? { licenses: [{ license: { id: d.license } }] } : {}),
      })),
    };
  }

  async function scanOsv(deps) {
    if (!deps.length) return [];
    const resp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: deps.slice(0, 500).map((d) => ({ package: { purl: d.purl } })),
      }),
    });
    if (!resp.ok) throw new Error(`OSV API returned HTTP ${resp.status}`);
    const data = await resp.json();
    const matches = [];
    (data.results || []).forEach((r, i) => {
      (r.vulns || []).forEach((v) => matches.push({ dep: deps[i], id: v.id }));
    });
    return matches;
  }

  function validateCycloneDx(raw) {
    const errors = [];
    const warnings = [];
    let bom;
    try {
      bom = JSON.parse(raw);
    } catch (e) {
      return { valid: false, errors: [`Invalid JSON: ${e.message}`], warnings, components: [], restrictive: [] };
    }
    if (bom.bomFormat !== 'CycloneDX') errors.push('Missing or invalid "bomFormat": expected "CycloneDX".');
    if (!bom.specVersion) errors.push('Missing "specVersion" (recommended: "1.6").');
    if (!Array.isArray(bom.components)) errors.push('Missing "components" array.');

    const components = Array.isArray(bom.components) ? bom.components : [];
    const restrictive = [];
    let missingPurl = 0;

    for (const c of components) {
      if (!c.purl) missingPurl++;
      const lics = (c.licenses || []).map((l) => l.license?.id || l.expression || '').join(' ');
      if (RESTRICTIVE.some((r) => lics.toUpperCase().includes(r))) {
        restrictive.push({ name: c.name || 'unknown', version: c.version || '', license: lics });
      }
    }
    if (missingPurl > 0) warnings.push(`${missingPurl} component(s) are missing a Package URL (purl), which prevents OSV.dev matching.`);
    if (!bom.metadata?.timestamp) warnings.push('Missing metadata.timestamp.');

    return { valid: errors.length === 0, errors, warnings, components, restrictive, specVersion: bom.specVersion || 'unknown' };
  }

  function diffCycloneDx(baseRaw, nextRaw) {
    const base = JSON.parse(baseRaw);
    const next = JSON.parse(nextRaw);
    const stripVer = (p) => (p.includes('@') ? p.slice(0, p.lastIndexOf('@')) : p);
    const bMap = new Map((base.components || []).map((c) => [stripVer(c.purl || c.name), c]));
    const nMap = new Map((next.components || []).map((c) => [stripVer(c.purl || c.name), c]));
    const added = [], removed = [], updated = [];
    for (const [k, c] of nMap.entries()) {
      if (!bMap.has(k)) added.push(c);
      else if (bMap.get(k).version !== c.version) updated.push({ name: c.name, from: bMap.get(k).version, to: c.version });
    }
    for (const [k, c] of bMap.entries()) {
      if (!nMap.has(k)) removed.push(c);
    }
    return { added, removed, updated };
  }

  function lintJql(jql) {
    const issues = [];
    const trimmed = jql.trim();
    if (!trimmed) return [{ severity: 'bad', rule: 'empty-query', msg: 'JQL query is empty.' }];

    const cfMatches = [...trimmed.matchAll(/\bcf\[(\d+)\]/gi)];
    if (cfMatches.length > 0) {
      issues.push({
        severity: 'warn',
        rule: 'hardcoded-cf-id',
        msg: `Hardcoded custom field ID(s) detected (${cfMatches.map((m) => m[0]).join(', ')}). If any field is trashed or renamed across sites, boards using this filter will break silently.`,
      });
    }

    const openParens = (trimmed.match(/\(/g) || []).length;
    const closeParens = (trimmed.match(/\)/g) || []).length;
    if (openParens !== closeParens) {
      issues.push({ severity: 'bad', rule: 'unbalanced-parens', msg: `Unbalanced parentheses: ${openParens} "(" vs ${closeParens} ")".` });
    }

    const quotes = (trimmed.match(/"/g) || []).length;
    if (quotes % 2 !== 0) {
      issues.push({ severity: 'bad', rule: 'unclosed-quote', msg: 'Unclosed double quote (") in JQL string.' });
    }

    if (/\bAND\b/i.test(trimmed) && /\bOR\b/i.test(trimmed) && !/[()]/.test(trimmed)) {
      issues.push({
        severity: 'warn',
        rule: 'ambiguous-precedence',
        msg: 'Mixes AND and OR without parentheses — Jira operator precedence may return unexpected issues on shared boards.',
      });
    }

    if (!/\bproject\s*(=|in)\b/i.test(trimmed)) {
      issues.push({
        severity: 'warn',
        rule: 'unscoped-project',
        msg: 'No explicit project filter found. Unbounded JQL filters slow down large Jira Cloud instances and can leak cross-project issues.',
      });
    }

    if (/\b(status|resolution)\s*=\s*["']?Closed["']?/i.test(trimmed) && !/\bstatusCategory\b/i.test(trimmed)) {
      issues.push({
        severity: 'warn',
        rule: 'fragile-status-name',
        msg: 'Filtering directly on status = "Closed" breaks if workflows rename Done statuses; prefer statusCategory = Done where appropriate.',
      });
    }

    return issues;
  }

  function downloadJson(obj, filename) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  }

  return { esc, parseDeps, buildCycloneDx, scanOsv, validateCycloneDx, diffCycloneDx, lintJql, downloadJson };
})();
