#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { DEFAULT_CONFIG, runStaticAudit, shouldFailCi, computeReadinessScore, TOOL_VERSION } from './auditor.js';
import { probeLiveUrl } from './runtime/chrome-prober.js';
import { loadEvalsSchema } from './scanners/evals-loader.js';
import { loadAuditConfigFile } from './utils/config-loader.js';
import { generateSecurityEvals } from './evals/security-eval-generator.js';
import { evaluateAllRules } from './rules/engine.js';
import { RULE_CATALOG } from './rules/catalog.js';
import { formatTerminal } from './reporters/terminal.js';
import { formatSarif } from './reporters/sarif.js';
import { formatMarkdown } from './reporters/markdown.js';
import { formatHtml } from './reporters/html.js';
import type { AuditConfig, AuditReport, OutputFormat, Severity } from './types.js';

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

function renderReport(report: AuditReport, format: OutputFormat): string {
  switch (format) {
    case 'sarif': return formatSarif(report);
    case 'markdown': return formatMarkdown(report);
    case 'html': return formatHtml(report);
    case 'json': return JSON.stringify(report, null, 2);
    default: return formatTerminal(report);
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(`webmcp-audit v${TOOL_VERSION} — Chrome WebMCP Security, Spec-Drift & Failure-Mode Auditor

Commands:
  webmcp-audit scan [dir] [--format terminal|json|sarif|markdown|html] [--output file] [--schema path] [--config path] [--fail-on critical|high|medium|low|none]
  webmcp-audit probe <url> [--fuzz] [--chrome /path/to/chrome] [--schema evals/schema.json] [--config path] [--format ...] [--output file]
  webmcp-audit generate-evals <evals/schema.json> [--output evals/security-evals.json]
  webmcp-audit rules`);
    process.exit(0);
  }

  if (cmd === 'rules') {
    for (const r of Object.values(RULE_CATALOG)) {
      console.log(`${r.id}  [${r.defaultSeverity.toUpperCase()}]  (${r.domain}${r.chromeVersion ? `, Chrome ${r.chromeVersion}` : ''})  ${r.name}`);
      console.log(`  ${r.summary}\n`);
    }
    return;
  }

  if (cmd === 'generate-evals') {
    const schemaPath = args[1];
    if (!schemaPath) {
      console.error('Usage: webmcp-audit generate-evals <evals/schema.json> [--output evals/security-evals.json]');
      process.exit(2);
    }
    const tools = await loadEvalsSchema(path.resolve(schemaPath));
    const cases = generateSecurityEvals(tools);
    const outPath = getArg(args, '--output');
    const json = JSON.stringify(cases, null, 2) + '\n';
    if (outPath) {
      await fs.writeFile(outPath, json, 'utf-8');
      console.log(`Generated ${cases.length} adversarial webmcp-evals cases -> ${outPath}`);
    } else {
      process.stdout.write(json);
    }
    return;
  }

  const format = (getArg(args, '--format') ?? 'terminal') as OutputFormat;
  const outputPath = getArg(args, '--output');
  const configPath = getArg(args, '--config');
  const failOnArg = getArg(args, '--fail-on') as Severity | 'none' | undefined;
  const schemaArg = getArg(args, '--schema');

  if (cmd === 'scan') {
    const target = args[1] && !args[1].startsWith('--') ? args[1] : '.';
    const overrides: Partial<AuditConfig> = {};
    if (failOnArg) overrides.failOn = failOnArg;
    if (schemaArg) overrides.evalsSchemaPath = schemaArg;

    const report = await runStaticAudit(target, overrides, configPath);
    const rendered = renderReport(report, format);
    if (outputPath) await fs.writeFile(outputPath, rendered, 'utf-8');
    else process.stdout.write(rendered);
    const effectiveFailOn = failOnArg ?? report.appliedConfig?.failOn ?? 'high';
    if (shouldFailCi(report.findings, effectiveFailOn)) process.exit(1);
    return;
  }

  if (cmd === 'probe') {
    const url = args[1];
    if (!url) {
      console.error('Usage: webmcp-audit probe <url> [--fuzz] [--chrome /path/to/chrome]');
      process.exit(2);
    }
    const fileConfig = await loadAuditConfigFile(process.cwd(), configPath);
    const failOn = failOnArg ?? fileConfig.failOn ?? DEFAULT_CONFIG.failOn;
    const schemaPath = schemaArg ?? fileConfig.evalsSchemaPath;
    const config: AuditConfig = {
      ...DEFAULT_CONFIG,
      ...fileConfig,
      failOn,
      evalsSchemaPath: schemaPath,
      probe: { ...DEFAULT_CONFIG.probe, ...(fileConfig.probe ?? {}) },
    };
    const probeRes = await probeLiveUrl({
      url,
      fuzz: args.includes('--fuzz'),
      chromePath: getArg(args, '--chrome'),
      config,
    });
    const evalsTools = schemaPath ? await loadEvalsSchema(path.resolve(schemaPath)) : null;
    const staticCheck = evaluateAllRules(probeRes.tools, [], evalsTools, config);
    const allFindings = [...probeRes.findings, ...staticCheck.findings];
    const report: AuditReport = {
      toolVersion: TOOL_VERSION,
      timestamp: new Date().toISOString(),
      target: url,
      scannedFiles: 1,
      tools: probeRes.tools,
      ambiguityMatrix: staticCheck.ambiguityMatrix,
      findings: allFindings,
      score: computeReadinessScore(allFindings, probeRes.tools.length),
      appliedConfig: config,
    };
    const rendered = renderReport(report, format);
    if (outputPath) await fs.writeFile(outputPath, rendered, 'utf-8');
    else process.stdout.write(rendered);
    if (shouldFailCi(report.findings, failOn)) process.exit(1);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  process.exit(2);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(2);
});
