import fs from 'node:fs/promises';
import path from 'node:path';
import { scanSourceFile } from './scanners/ast-scanner.js';
import { scanHtmlFile } from './scanners/html-scanner.js';
import { loadEvalsSchema } from './scanners/evals-loader.js';
import { evaluateAllRules } from './rules/engine.js';
import { walkFiles } from './utils/file-walker.js';
import { loadAuditConfigFile } from './utils/config-loader.js';
import type { AuditConfig, AuditReport, DiscoveredTool, Finding, ReadinessScore, RuleDomain, Severity, SourcePatternHit } from './types.js';

export const TOOL_VERSION = '0.2.0';

export const DEFAULT_CONFIG: AuditConfig = {
  targetChromeVersion: 160,
  failOn: 'high',
  ambiguityThreshold: 0.62,
  maxRecommendedTools: 15,
  highRiskToolCount: 35,
  exclude: [],
  disabledRules: [],
  severityOverrides: {},
  probe: { timeoutMs: 5000, maxOutputChars: 1500, allowFuzzTools: [] },
};

const PENALTIES: Record<Severity, number> = {
  critical: 22,
  high: 12,
  medium: 5,
  low: 2,
  info: 0,
};

const MAX_PENALTY_PER_RULE: Record<Severity, number> = {
  critical: 30,
  high: 18,
  medium: 8,
  low: 4,
  info: 0,
};

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function computeReadinessScore(findings: Finding[], toolCount?: number): ReadinessScore {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byDomain: Record<RuleDomain, number> = {
    security: 100,
    'spec-drift': 100,
    schema: 100,
    ambiguity: 100,
    declarative: 100,
    runtime: 100,
  };

  if (toolCount === 0 && findings.length === 0) {
    return { total: null, grade: 'N/A', byDomain, counts };
  }

  // Cap total deduction per unique ruleId so repeated warnings across many tools don't zero out a score
  const ruleDeduction = new Map<string, number>();
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity]++;
    const used = ruleDeduction.get(f.ruleId) ?? 0;
    const cap = MAX_PENALTY_PER_RULE[f.severity];
    const step = used === 0 ? PENALTIES[f.severity] : Math.max(1, Math.round(PENALTIES[f.severity] * 0.25));
    const p = Math.min(step, Math.max(0, cap - used));
    ruleDeduction.set(f.ruleId, used + p);
    deduction += p;
    byDomain[f.domain] = Math.max(0, byDomain[f.domain] - p);
  }

  const total = Math.max(0, 100 - deduction);
  const grade: ReadinessScore['grade'] =
    total >= 97 ? 'A+' : total >= 90 ? 'A' : total >= 80 ? 'B' : total >= 70 ? 'C' : total >= 60 ? 'D' : 'F';

  return { total, grade, byDomain, counts };
}

export function shouldFailCi(findings: Finding[], failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

export async function runStaticAudit(
  targetDir: string,
  partialConfig: Partial<AuditConfig> = {},
  explicitConfigPath?: string
): Promise<AuditReport> {
  const absTarget = path.resolve(targetDir);
  const fileConfig = await loadAuditConfigFile(absTarget, explicitConfigPath);
  const config: AuditConfig = {
    ...DEFAULT_CONFIG,
    ...fileConfig,
    ...partialConfig,
    probe: {
      ...DEFAULT_CONFIG.probe,
      ...(fileConfig.probe ?? {}),
      ...(partialConfig.probe ?? {}),
    },
  };
  const codeFiles = await walkFiles(absTarget, new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs']), config.exclude);
  const htmlFiles = await walkFiles(absTarget, new Set(['.html', '.htm']), config.exclude);

  const tools: DiscoveredTool[] = [];
  const patternHits: SourcePatternHit[] = [];

  for (const file of codeFiles) {
    const res = await scanSourceFile(file);
    tools.push(...res.tools);
    patternHits.push(...res.patternHits);
  }
  for (const file of htmlFiles) {
    const res = await scanHtmlFile(file);
    tools.push(...res.tools);
    patternHits.push(...res.patternHits);
  }

  // Auto-discover evals/schema.json unless explicitly passed
  let evalsTools: DiscoveredTool[] | null = null;
  const candidateSchema = config.evalsSchemaPath
    ? path.resolve(config.evalsSchemaPath)
    : path.join(absTarget, 'evals', 'schema.json');
  try {
    await fs.access(candidateSchema);
    evalsTools = await loadEvalsSchema(candidateSchema);
  } catch {
    evalsTools = null;
  }

  // If scanning a schema-only folder (no source tools), audit evals/schema.json directly
  const activeTools = tools.length > 0 ? tools : evalsTools ?? [];
  const { findings, ambiguityMatrix } = evaluateAllRules(
    activeTools,
    patternHits,
    tools.length > 0 ? evalsTools : null,
    config
  );

  // Normalize file paths to relative POSIX paths for clean SARIF & PR reports
  for (const f of findings) {
    if (path.isAbsolute(f.filePath)) {
      f.filePath = path.relative(absTarget, f.filePath).replace(/\\/g, '/') || path.basename(f.filePath);
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId));

  return {
    toolVersion: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    target: targetDir,
    scannedFiles: codeFiles.length + htmlFiles.length,
    tools: activeTools,
    ambiguityMatrix,
    findings,
    score: computeReadinessScore(findings, activeTools.length),
    appliedConfig: config,
  };
}
