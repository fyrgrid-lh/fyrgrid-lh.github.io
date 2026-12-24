import * as fs from 'fs';
import * as path from 'path';

// High-signal foundational OSS packages tracked daily via official OSV.dev API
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
        .slice(0, 3);
      for (const v of vulns) {
        all.push({
          id: v.id,
          ecosystem: pkg.ecosystem,
          pkg: pkg.name,
          published: v.published,
          summary: v.summary || 'Open-source vulnerability advisory',
          severity: v.database_specific?.severity || 'INFO',
          url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
        });
      }
    } catch {
      // Skip transient package error
    }
  }
  const dedup = new Map();
  for (const item of all) dedup.set(item.id, item);
  return Array.from(dedup.values())
    .sort((a, b) => b.published.localeCompare(a.published))
    .slice(0, 30);
}

async function main() {
  const items = await fetchRecentAdvisories();
  const updatedAt = new Date().toISOString();

  fs.mkdirSync(path.resolve('advisories'), { recursive: true });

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

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Daily Open-Source CVE &amp; OSV.dev Advisory Digest — Fyrgrid</title>
  <meta name="description" content="Automated daily OSV.dev security advisory digest across npm, PyPI, Go, and Rust (Cargo) ecosystems with RSS feed." />
  <link rel="alternate" type="application/rss+xml" title="Fyrgrid Daily OSV Advisory Feed" href="../rss.xml" />
  <link rel="stylesheet" href="../assets/style.css" />
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="../">FYRGRID</a>
      <nav>
        <a href="../">Home</a>
        <a href="../tools/cyclonedx-validator.html">Validator</a>
        <a href="../tools/sbom-diff.html">SBOM Diff</a>
        <a href="../tools/jira-jql-linter.html">Jira JQL Linter</a>
        <a href="../rss.xml">RSS Feed</a>
      </nav>
    </header>
    <span class="tag">Updated Automatically Daily · OSV.dev Live Data</span>
    <h1>Daily Open-Source Security Advisory Digest</h1>
    <p class="lead">Latest published advisories across core npm, PyPI, Go, and Rust dependencies. Last refreshed: <code>${esc(updatedAt)}</code> · <a href="../rss.xml">Subscribe via RSS</a>.</p>
    <section class="tool">
      <table>
        <thead><tr><th>Published</th><th>Ecosystem</th><th>Package</th><th>Advisory</th><th>Summary</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5">No advisories fetched in this run.</td></tr>'}</tbody>
      </table>
    </section>
    <div class="cta-strip">
      <div><strong>Know automatically if a newly disclosed CVE affects your shipped releases</strong><div style="color:var(--muted);font-size:.9rem">Add <code>fyrgrid-lh/sbom-watch@v1</code> to GitHub Actions — free for PR diffs &amp; 1 watched release.</div></div>
      <a class="btn" href="https://github.com/fyrgrid-lh/sbom-watch" rel="noopener noreferrer">Automate Alerts &rarr;</a>
    </div>
    <footer><span>&copy; 2026 Fyrgrid · Data source: OSV.dev</span><span><a href="../privacy.html">Privacy</a> · <a href="../terms.html">Terms</a></span></footer>
  </div>
</body>
</html>`;

  fs.writeFileSync(path.resolve('advisories/index.html'), html, 'utf8');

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

  const rss = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
<channel>
  <title>Fyrgrid Daily Open-Source Advisory Digest (OSV.dev)</title>
  <link>https://fyrgrid-lh.github.io/advisories/</link>
  <description>Automated daily vulnerability advisories across npm, PyPI, Go, and Rust from OSV.dev.</description>
  <lastBuildDate>${new Date(updatedAt).toUTCString()}</lastBuildDate>
${rssItems}
</channel>
</rss>`;

  fs.writeFileSync(path.resolve('rss.xml'), rss, 'utf8');
  console.log(`Updated advisories/index.html and rss.xml with ${items.length} advisories.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
