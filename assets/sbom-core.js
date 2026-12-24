window.FyrgridCore = (() => {
  const RESTRICTIVE = ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'SSPL-1.0', 'BSL-1.1'];

  const SPDX_MATRIX = {
    'MIT': { risk: 'low', copyleft: 'None', commercial: 'Yes', notes: 'Permissive; preserve copyright & license notice.' },
    'Apache-2.0': { risk: 'low', copyleft: 'None', commercial: 'Yes', notes: 'Permissive with explicit patent grant; keep NOTICE file.' },
    'BSD-3-Clause': { risk: 'low', copyleft: 'None', commercial: 'Yes', notes: 'Permissive; no endorsement clause.' },
    'ISC': { risk: 'low', copyleft: 'None', commercial: 'Yes', notes: 'Functionally equivalent to MIT.' },
    'MPL-2.0': { risk: 'medium', copyleft: 'File-level', commercial: 'Yes', notes: 'Weak copyleft; modified MPL files must remain MPL-2.0.' },
    'LGPL-3.0': { risk: 'medium', copyleft: 'Library-level', commercial: 'Conditional', notes: 'Dynamic linking generally allows proprietary apps.' },
    'GPL-2.0': { risk: 'high', copyleft: 'Strong', commercial: 'Review', notes: 'Distributed derivative works must disclose source under GPL-2.0.' },
    'GPL-3.0': { risk: 'high', copyleft: 'Strong', commercial: 'Review', notes: 'Strong copyleft plus patent/anti-tivoization provisions.' },
    'AGPL-3.0': { risk: 'high', copyleft: 'Network', commercial: 'Review', notes: 'Triggers source disclosure for SaaS / network-accessible modifications.' },
    'SSPL-1.0': { risk: 'high', copyleft: 'Service', commercial: 'Review', notes: 'Requires open-sourcing surrounding management stack for SaaS offerings.' },
  };

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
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
    } else if (fmt === 'poetry' || fmt === 'uv') {
      for (const blk of raw.split('[[package]]').slice(1)) {
        const n = /^name\s*=\s*"([^"]+)"/m.exec(blk);
        const v = /^version\s*=\s*"([^"]+)"/m.exec(blk);
        if (n && v) {
          const purl = `pkg:pypi/${encodeURIComponent(n[1].toLowerCase())}@${encodeURIComponent(v[1])}`;
          deps.set(purl, { name: n[1], version: v[1], purl });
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
    } else if (fmt === 'pnpm') {
      const rx = /^\s{2,4}['"]?\/?(@?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)@([0-9]+\.[0-9]+\.[0-9][^:('"\s]*)/gm;
      let m;
      while ((m = rx.exec(raw)) !== null) {
        const name = m[1], version = m[2];
        const purl = name.startsWith('@') && name.includes('/')
          ? `pkg:npm/${encodeURIComponent(name.split('/')[0])}/${encodeURIComponent(name.split('/')[1])}@${encodeURIComponent(version)}`
          : `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
        deps.set(purl, { name, version, purl });
      }
    } else if (fmt === 'yarn') {
      for (const blk of raw.split(/\r?\n(?=["']?@?[a-zA-Z0-9._-])/)) {
        const h = /^["']?(@?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)@/.exec(blk.trim());
        const v = /^\s+version:?\s+["']?([0-9][^\s"']+)["']?/m.exec(blk);
        if (h && v) {
          const name = h[1], version = v[1];
          const purl = name.startsWith('@') && name.includes('/')
            ? `pkg:npm/${encodeURIComponent(name.split('/')[0])}/${encodeURIComponent(name.split('/')[1])}@${encodeURIComponent(version)}`
            : `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
          deps.set(purl, { name, version, purl });
        }
      }
    } else if (fmt === 'pom') {
      const rx = /<dependency>([\s\S]*?)<\/dependency>/gi;
      let m;
      while ((m = rx.exec(raw)) !== null) {
        const g = /<groupId>\s*([^<\s]+)\s*<\/groupId>/i.exec(m[1]);
        const a = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/i.exec(m[1]);
        const v = /<version>\s*([^<\s]+)\s*<\/version>/i.exec(m[1]);
        if (g && a && v && !v[1].startsWith('${')) {
          const purl = `pkg:maven/${encodeURIComponent(g[1])}/${encodeURIComponent(a[1])}@${encodeURIComponent(v[1])}`;
          deps.set(purl, { name: `${g[1]}:${a[1]}`, version: v[1], purl });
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
        tools: [{ vendor: 'Fyrgrid', name: toolName, version: '1.1.0' }],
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
      body: JSON.stringify({ queries: deps.slice(0, 500).map((d) => ({ package: { purl: d.purl } })) }),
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
    const errors = [], warnings = [];
    let bom;
    try { bom = JSON.parse(raw); } catch (e) {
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
    const base = JSON.parse(baseRaw), next = JSON.parse(nextRaw);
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
    if (cfMatches.length > 0) issues.push({ severity: 'warn', rule: 'hardcoded-cf-id', msg: `Hardcoded custom field ID(s) detected (${cfMatches.map((m) => m[0]).join(', ')}).` });
    const openP = (trimmed.match(/\(/g) || []).length, closeP = (trimmed.match(/\)/g) || []).length;
    if (openP !== closeP) issues.push({ severity: 'bad', rule: 'unbalanced-parens', msg: `Unbalanced parentheses: ${openP} "(" vs ${closeP} ")".` });
    if (((trimmed.match(/"/g) || []).length) % 2 !== 0) issues.push({ severity: 'bad', rule: 'unclosed-quote', msg: 'Unclosed double quote (") in JQL string.' });
    if (/\bAND\b/i.test(trimmed) && /\bOR\b/i.test(trimmed) && !/[()]/.test(trimmed)) issues.push({ severity: 'warn', rule: 'ambiguous-precedence', msg: 'Mixes AND and OR without parentheses.' });
    if (!/\bproject\s*(=|in)\b/i.test(trimmed)) issues.push({ severity: 'warn', rule: 'unscoped-project', msg: 'No explicit project filter found; unbounded JQL slows down large Jira Cloud sites.' });
    if (/\b(status|resolution)\s*=\s*["']?Closed["']?/i.test(trimmed) && !/\bstatusCategory\b/i.test(trimmed)) issues.push({ severity: 'warn', rule: 'fragile-status-name', msg: 'Prefer statusCategory = Done where appropriate.' });
    return issues;
  }

  function lintActionsWorkflow(yaml) {
    const issues = [];
    if (/pull_request_target/i.test(yaml) && /github\.event\.pull_request\.head\.sha/i.test(yaml)) {
      issues.push({ severity: 'bad', rule: 'pwn-request', msg: 'pull_request_target checking out PR head SHA can expose repository secrets to untrusted forks.' });
    }
    if (/\$\{\{\s*github\.event\.(issue|pull_request|comment)\.(title|body)/i.test(yaml)) {
      issues.push({ severity: 'bad', rule: 'script-injection', msg: 'Untrusted github.event text interpolated directly into shell run: step; pass via env: instead.' });
    }
    if (!/^\s*permissions:/m.test(yaml)) {
      issues.push({ severity: 'warn', rule: 'missing-permissions', msg: 'No top-level least-privilege `permissions:` block declared (add `permissions: contents: read`).' });
    }
    if (!/timeout-minutes\s*:/i.test(yaml)) {
      issues.push({ severity: 'warn', rule: 'missing-timeout', msg: 'No `timeout-minutes:` set — hung jobs default to 360 minutes (cost spike risk).' });
    }
    const unpinned = [...yaml.matchAll(/uses:\s*([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)@(?!([0-9a-f]{40}))([^\s]+)/g)];
    if (unpinned.length > 0) {
      issues.push({ severity: 'warn', rule: 'unpinned-action-sha', msg: `${unpinned.length} action reference(s) use mutable tags/branches instead of a 40-char commit SHA.` });
    }
    if (/runs-on:\s*macos/i.test(yaml)) {
      issues.push({ severity: 'warn', rule: 'macos-cost-multiplier', msg: 'macOS runners cost ~10x Linux minute rate ($0.062/min vs $0.006/min).' });
    }
    if (/runs-on:\s*windows/i.test(yaml)) {
      issues.push({ severity: 'warn', rule: 'windows-cost-multiplier', msg: 'Windows runners cost ~1.7x Linux minute rate ($0.010/min vs $0.006/min).' });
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

  return { SPDX_MATRIX, esc, parseDeps, buildCycloneDx, scanOsv, validateCycloneDx, diffCycloneDx, lintJql, lintActionsWorkflow, downloadJson };
})();
