import * as fs from 'fs';
import * as path from 'path';

const WATCHED_PACKAGES = [
  { ecosystem: 'npm', name: 'express' },
  { ecosystem: 'npm', name: 'next' },
  { ecosystem: 'npm', name: 'axios' },
  { ecosystem: 'npm', name: 'lodash' },
  { ecosystem: 'npm', name: 'vite' },
  { ecosystem: 'PyPI', name: 'django' },
  { ecosystem: 'PyPI', name: 'fastapi' },
  { ecosystem: 'PyPI', name: 'requests' },
  { ecosystem: 'PyPI', name: 'urllib3' },
  { ecosystem: 'PyPI', name: 'cryptography' },
  { ecosystem: 'Go', name: 'golang.org/x/net' },
  { ecosystem: 'Go', name: 'golang.org/x/crypto' },
  { ecosystem: 'Go', name: 'github.com/gin-gonic/gin' },
  { ecosystem: 'crates.io', name: 'openssl' },
  { ecosystem: 'crates.io', name: 'tokio' },
];

const ECOSYSTEM_PAGES = [
  { slug: 'npm', label: 'npm (Node.js)', match: 'npm' },
  { slug: 'pypi', label: 'PyPI (Python)', match: 'PyPI' },
  { slug: 'go', label: 'Go Modules', match: 'Go' },
  { slug: 'cargo', label: 'Cargo (Rust)', match: 'crates.io' },
];

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function fetchRecentAdvisories() {
  const all = [];
  for (const pkg of WATCHED_PACKAGES) {
    try {
      const res = await fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ package: pkg }),
      });
      if (!res.ok) continue;
      const data = await res.json();
      const vulns = (data.vulns || [])
        .filter((v) => v.published)
        .sort((a, b) => b.published.localeCompare(a.published))
        .slice(0, 5);
      for (const v of vulns) {
        all.push({
          id: v.id,
          ecosystem: pkg.ecosystem,
          pkg: pkg.name,
          published: v.published,
          summary: v.summary || 'Open-source vulnerability advisory',
          url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
        });
      }
    } catch {
      // Skip transient error
    }
  }
  const dedup = new Map();
  for (const item of all) dedup.set(item.id, item);
  return Array.from(dedup.values()).sort((a, b) => b.published.localeCompare(a.published));
}

function renderHtml(title, description, items, updatedAt, rssHref) {
  const rows = items
    .map(
      (i) => `<tr>
      <td><code>${esc(i.published.slice(0, 10))}</code></td>
      <td><span class="tag">${esc(i.ecosystem)}</span></td>
      <td><code>${esc(i.pkg)}</code></td>
      <td><a href="${esc(i.url)}" rel="noopener noreferrer" target="_blank">${esc(i.id)}</a></td>
      <td>${esc(i.summary)}</td>
    </tr>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en"><head>
  <meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="../assets/favicon.svg" />
  <title>${esc(title)} — Fyrgrid</title>
  <meta name="description" content="${esc(description)}" />
  <link rel="alternate" type="application/rss+xml" title="${esc(title)}" href="${esc(rssHref)}" />
  <link rel="stylesheet" href="../assets/style.css" />
</head><body><div class="wrap">
  <header><a class="brand" href="../">FYRGRID</a><nav>
    <a href="../">Home</a>
    <a href="index.html">All</a>
    <a href="npm.html">npm</a>
    <a href="pypi.html">PyPI</a>
    <a href="go.html">Go</a>
    <a href="cargo.html">Cargo</a>
    <a href="${esc(rssHref)}">RSS</a>
  </nav></header>
  <span class="tag">Updated Automatically Daily · OSV.dev Live Data</span>
  <h1>${esc(title)}</h1>
  <p class="lead">${esc(description)} Last refreshed: <code>${esc(updatedAt)}</code> · <a href="${esc(rssHref)}">Subscribe via RSS</a>.</p>
  <section class="tool"><table>
    <thead><tr><th>Published</th><th>Ecosystem</th><th>Package</th><th>Advisory</th><th>Summary</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5">No advisories fetched in this run.</td></tr>'}</tbody>
  </table></section>
  <div class="cta-strip">
    <div><strong>Get automated Slack / Discord / Teams alerts when a new CVE hits your shipped releases</strong><div style="color:var(--muted);font-size:.9rem">Use <code>fyrgrid-lh/sbom-watch@v1</code> — free PR diffs &amp; 1 watched release.</div></div>
    <a class="btn" href="https://fyrgrid-sbom-watch.fyrgrid.workers.dev/setup" rel="noopener noreferrer">Free Setup &rarr;</a>
  </div>
  <footer><span>&copy; 2026 Fyrgrid · Data source: OSV.dev</span><span><a href="../privacy.html">Privacy</a> · <a href="../terms.html">Terms</a></span></footer>
</div></body></html>`;
}

function renderRss(title, link, description, items, updatedAt) {
  const rssItems = items
    .map(
      (i) => `  <item>
    <title>[${esc(i.ecosystem)}] ${esc(i.pkg)}: ${esc(i.id)}</title>
    <link>${esc(i.url)}</link>
    <guid isPermaLink="true">${esc(i.url)}</guid>
    <pubDate>${new Date(i.published).toUTCString()}</pubDate>
    <description>${esc(i.summary)}</description>
  </item>`,
    )
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>${esc(title)}</title>
  <link>${esc(link)}</link>
  <description>${esc(description)}</description>
  <lastBuildDate>${new Date(updatedAt).toUTCString()}</lastBuildDate>
${rssItems}
</channel></rss>`;
}

async function main() {
  const all = await fetchRecentAdvisories();
  const updatedAt = new Date().toISOString();
  fs.mkdirSync(path.resolve('advisories'), { recursive: true });

  const topAll = all.slice(0, 35);
  fs.writeFileSync(
    path.resolve('advisories/index.html'),
    renderHtml(
      'Daily Open-Source Security Advisory Digest',
      'Latest published OSV.dev advisories across npm, PyPI, Go, and Rust (Cargo).',
      topAll,
      updatedAt,
      '../rss.xml',
    ),
    'utf8',
  );
  fs.writeFileSync(
    path.resolve('rss.xml'),
    renderRss(
      'Fyrgrid Daily Open-Source Advisory Digest (OSV.dev)',
      'https://fyrgrid-lh.github.io/advisories/',
      'Automated daily vulnerability advisories across npm, PyPI, Go, and Rust from OSV.dev.',
      topAll,
      updatedAt,
    ),
    'utf8',
  );

  for (const eco of ECOSYSTEM_PAGES) {
    const subset = all.filter((i) => i.ecosystem === eco.match).slice(0, 25);
    fs.writeFileSync(
      path.resolve(`advisories/${eco.slug}.html`),
      renderHtml(
        `${eco.label} Daily OSV Security Advisories`,
        `Latest published OSV.dev advisories for popular ${eco.label} packages.`,
        subset,
        updatedAt,
        `../rss-${eco.slug}.xml`,
      ),
      'utf8',
    );
    fs.writeFileSync(
      path.resolve(`rss-${eco.slug}.xml`),
      renderRss(
        `Fyrgrid ${eco.label} OSV Advisory Feed`,
        `https://fyrgrid-lh.github.io/advisories/${eco.slug}.html`,
        `Daily ${eco.label} vulnerability advisories from OSV.dev.`,
        subset,
        updatedAt,
      ),
      'utf8',
    );
  }

  console.log(`Generated main + 4 ecosystem advisory pages and RSS feeds (${all.length} total advisories).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
