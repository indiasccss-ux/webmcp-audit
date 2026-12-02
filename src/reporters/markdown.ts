import type { AuditReport } from '../types.js';

function mdCell(text: string): string {
  return text.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatMarkdown(report: AuditReport): string {
  const { score } = report;
  const scoreText = score.total === null ? 'N/A (no tools detected)' : `${score.total}/100 (${score.grade})`;
  const rows = report.findings
    .map(
      (f) =>
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${mdCell(f.filePath)}:${f.line}\` | ${mdCell(f.message)} |`
    )
    .join('\n');

  return [
    `## WebMCP Security & Spec-Compliance Audit`,
    ``,
    `**Readiness Score:** **${scoreText}** | **Tools:** ${report.tools.length} | **Critical:** ${score.counts.critical} | **High:** ${score.counts.high} | **Medium:** ${score.counts.medium} | **Low:** ${score.counts.low}`,
    ``,
    report.tools.length === 0 && report.findings.length === 0
      ? `⚠️ No WebMCP tool registrations detected across ${report.scannedFiles} scanned files.`
      : report.findings.length === 0
        ? `✅ No WebMCP issues found across ${report.scannedFiles} scanned files.`
        : `| Severity | Rule | Location | Finding |\n| :--- | :--- | :--- | :--- |\n${rows}`,
    ``,
  ].join('\n');
}
