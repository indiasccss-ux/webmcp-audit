import { RULE_CATALOG } from '../rules/catalog.js';
import type { AuditReport, Severity } from '../types.js';

function toSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

export function formatSarif(report: AuditReport): string {
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'webmcp-audit',
            version: report.toolVersion,
            informationUri: 'https://github.com/indiasccss-ux/webmcp-audit',
            rules: Object.values(RULE_CATALOG).map((r) => ({
              id: r.id,
              name: r.name.replace(/[^A-Za-z0-9]/g, ''),
              shortDescription: { text: r.name },
              fullDescription: { text: r.summary },
              helpUri: r.docsUrl,
              defaultConfiguration: { level: toSarifLevel(r.defaultSeverity) },
              properties: {
                tags: ['webmcp', r.domain, ...(r.cwe ? [r.cwe] : [])],
                precision: 'high',
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: f.fix ? `${f.message} Fix: ${f.fix}` : f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: { startLine: Math.max(1, f.line), startColumn: Math.max(1, f.column) },
              },
            },
          ],
          properties: {
            severity: f.severity,
            domain: f.domain,
            toolName: f.toolName,
          },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
