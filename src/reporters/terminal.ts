import type { AuditReport, Severity } from '../types.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  magenta: '\x1b[35m',
};
const PLAIN: typeof ANSI = { reset: '', bold: '', dim: '', red: '', yellow: '', cyan: '', green: '', magenta: '' };

export interface TerminalOptions {
  /** Force ANSI colors on/off. Default: on only for an interactive TTY (honors NO_COLOR / FORCE_COLOR). */
  color?: boolean;
}

function shouldUseColor(): boolean {
  if (process.env.NO_COLOR) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

let C: typeof ANSI = ANSI;

function badge(sev: Severity): string {
  switch (sev) {
    case 'critical': return `${C.bold}${C.red}CRITICAL${C.reset}`;
    case 'high': return `${C.red}HIGH${C.reset}`;
    case 'medium': return `${C.yellow}MEDIUM${C.reset}`;
    case 'low': return `${C.cyan}LOW${C.reset}`;
    default: return `${C.dim}INFO${C.reset}`;
  }
}

export function formatTerminal(report: AuditReport, options: TerminalOptions = {}): string {
  // Plain text when piped or written with --output so files and CI logs don't fill up with escape codes.
  C = (options.color ?? shouldUseColor()) ? ANSI : PLAIN;
  const lines: string[] = [];
  const scoreLabel =
    report.score.total === null
      ? `${C.yellow}N/A (no WebMCP tools detected)${C.reset}`
      : `${C.bold}${report.score.total >= 90 ? C.green : report.score.total >= 70 ? C.yellow : C.red}${report.score.total}/100 (${report.score.grade})${C.reset}`;

  lines.push('');
  lines.push(`${C.bold}webmcp-audit v${report.toolVersion}${C.reset}  ${C.dim}target: ${report.target}${C.reset}`);
  lines.push(
    `Readiness Score: ${scoreLabel}  ` +
      `| Tools: ${report.tools.length} | Files: ${report.scannedFiles} | ` +
      `Critical: ${report.score.counts.critical} High: ${report.score.counts.high} Medium: ${report.score.counts.medium} Low: ${report.score.counts.low}`
  );
  lines.push('─'.repeat(88));

  if (report.tools.length === 0 && report.findings.length === 0) {
    lines.push(`${C.yellow}! No WebMCP tool registrations detected in ${report.scannedFiles} scanned files.${C.reset}`);
    return lines.join('\n') + '\n';
  }

  if (report.findings.length === 0) {
    lines.push(`${C.green}✓ Zero WebMCP security, spec-drift, schema, or ambiguity issues detected.${C.reset}`);
    return lines.join('\n') + '\n';
  }

  for (const f of report.findings) {
    lines.push(`${badge(f.severity)}  ${C.bold}${f.ruleId}${C.reset}  ${f.title}`);
    lines.push(`  ${C.dim}at ${f.filePath}:${f.line}:${f.column}${f.toolName ? `  [tool: ${f.toolName}]` : ''}${C.reset}`);
    lines.push(`  ${f.message}`);
    if (f.fix) lines.push(`  ${C.green}Fix:${C.reset} ${f.fix}`);
    lines.push(`  ${C.dim}Docs: ${f.docsUrl}${C.reset}`);
    lines.push('');
  }

  return lines.join('\n');
}
