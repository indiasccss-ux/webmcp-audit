import type { AuditReport } from '../types.js';

export function formatMarkdown(report: AuditReport): string {
  const { score } = report;
  const scoreText = score.total === null ? 'N/A (no tools detected)' : `${score.total}/100 (${score.grade})`;
  const rows = report.findings
    .map(
      (f) =>
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.filePath}:${f.line}\` | ${f.message.replace(/\|/g, '\\|')} |`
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
