import type { AuditReport } from '../types.js';

function esc(str: string): string {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function formatHtml(report: AuditReport): string {
  const topPairs = report.ambiguityMatrix.slice(0, 12);
  const findingsRows = report.findings
    .map(
      (f) => `<tr data-sev="${f.severity}">
        <td><span class="pill ${f.severity}">${f.severity.toUpperCase()}</span></td>
        <td><code>${esc(f.ruleId)}</code></td>
        <td><code>${esc(f.filePath)}:${f.line}</code>${f.toolName ? `<div>${esc(f.toolName)}</div>` : ''}</td>
        <td><strong>${esc(f.title)}</strong><div>${esc(f.message)}</div>${f.fix ? `<div class="fix">Fix: ${esc(f.fix)}</div>` : ''}</td>
      </tr>`
    )
    .join('');

  const pairRows = topPairs
    .map((p) => {
      const pct = Math.round(p.similarity * 100);
      const threshold = Math.round((report.appliedConfig?.ambiguityThreshold ?? 0.62) * 100);
      const cls = pct >= threshold ? 'critical' : pct >= Math.round(threshold * 0.65) ? 'medium' : 'low';
      return `<tr><td><code>${esc(p.toolA)}</code></td><td><code>${esc(p.toolB)}</code></td><td><span class="pill ${cls}">${pct}%</span></td><td>${esc(p.sharedTokens.join(', '))}</td></tr>`;
    })
    .join('');

  const scoreText = report.score.total === null ? 'N/A' : `${report.score.total}/100 (${report.score.grade})`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>webmcp-audit Report — ${esc(report.target)}</title>
<style>
  :root { --bg:#0b1020; --card:#131a2e; --text:#e6edf7; --muted:#8fa0bd; --border:#24304f; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:2rem; line-height:1.5; }
  .wrap { max-width:1120px; margin:0 auto; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:1rem; margin:1.5rem 0; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1rem 1.25rem; }
  .big { font-size:2rem; font-weight:800; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; margin-top:1rem; }
  th, td { text-align:left; padding:.75rem 1rem; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-size:.8rem; text-transform:uppercase; letter-spacing:.05em; }
  .pill { padding:.2rem .55rem; border-radius:999px; font-size:.75rem; font-weight:700; display:inline-block; }
  .critical { background:#5c1622; color:#ff8fa3; }
  .high { background:#5c2816; color:#ffb088; }
  .medium { background:#524010; color:#ffe082; }
  .low { background:#123c52; color:#80d8ff; }
  .info { background:#2a3350; color:#b8c4e0; }
  .fix { margin-top:.35rem; color:#7ee787; font-size:.88rem; }
  code { font-family:ui-monospace,SFMono-Regular,monospace; font-size:.86rem; color:#93c5fd; }
</style>
</head>
<body>
<div class="wrap">
  <h1>webmcp-audit Report</h1>
  <p style="color:var(--muted)">Target: <code>${esc(report.target)}</code> · Generated ${esc(report.timestamp)} · Chrome 147–160+ Spec &amp; W3C Threat Model</p>
  <div class="grid">
    <div class="card"><div style="color:var(--muted)">Readiness Score</div><div class="big">${scoreText}</div></div>
    <div class="card"><div style="color:var(--muted)">Discovered Tools</div><div class="big">${report.tools.length}</div></div>
    <div class="card"><div style="color:var(--muted)">Critical / High</div><div class="big">${report.score.counts.critical} / ${report.score.counts.high}</div></div>
    <div class="card"><div style="color:var(--muted)">Medium / Low</div><div class="big">${report.score.counts.medium} / ${report.score.counts.low}</div></div>
  </div>
  <h2>Findings (${report.findings.length})</h2>
  <table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details &amp; Remediation</th></tr></thead>
  <tbody>${findingsRows || '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody></table>
  ${topPairs.length ? `<h2>Pairwise Tool Semantic Collision Matrix</h2><table><thead><tr><th>Tool A</th><th>Tool B</th><th>Similarity</th><th>Shared Tokens</th></tr></thead><tbody>${pairRows}</tbody></table>` : ''}
</div>
</body>
</html>`;
}
