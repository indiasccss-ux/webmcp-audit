#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { DEFAULT_CONFIG, FAIL_ON_VALUES, runStaticAudit, shouldFailCi, computeReadinessScore, TOOL_VERSION } from './auditor.js';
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

const VALUE_FLAGS = new Set(['--format', '--output', '--config', '--fail-on', '--schema', '--chrome']);
const BOOLEAN_FLAGS = new Set(['--fuzz', '--help', '-h']);
const FORMATS: readonly OutputFormat[] = ['terminal', 'json', 'sarif', 'markdown', 'html'];

class UsageError extends Error {}

interface ParsedArgs {
  positionals: string[];
  flags: Map<string, string | true>;
}

/** Parses `--flag value`, `--flag=value` and boolean flags; positionals may appear anywhere. */
function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!arg.startsWith('-') || arg === '-') {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq > 0 ? arg.slice(0, eq) : arg;
    if (BOOLEAN_FLAGS.has(name)) {
      flags.set(name, true);
    } else if (VALUE_FLAGS.has(name)) {
      const value = eq > 0 ? arg.slice(eq + 1) : argv[++i];
      if (value === undefined || (eq < 0 && value.startsWith('--'))) {
        throw new UsageError(`Flag ${name} requires a value`);
      }
      flags.set(name, value);
    } else {
      throw new UsageError(`Unknown option: ${arg}`);
    }
  }
  return { positionals, flags };
}

function getArg(parsed: ParsedArgs, flag: string): string | undefined {
  const v = parsed.flags.get(flag);
  return typeof v === 'string' ? v : undefined;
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

async function emit(rendered: string, outputPath: string | undefined): Promise<void> {
  if (outputPath) await fs.writeFile(outputPath, rendered, 'utf-8');
  else process.stdout.write(rendered.endsWith('\n') ? rendered : `${rendered}\n`);
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  const [cmd, ...rest] = parsed.positionals;

  if (!cmd || parsed.flags.has('--help') || parsed.flags.has('-h')) {
    console.log(`webmcp-audit v${TOOL_VERSION} — Chrome WebMCP Security, Spec-Drift & Failure-Mode Auditor

Commands:
  webmcp-audit scan [dir] [--format terminal|json|sarif|markdown|html] [--output file] [--schema path] [--config path] [--fail-on critical|high|medium|low|none]
  webmcp-audit probe <url> [--fuzz] [--chrome /path/to/chrome] [--schema evals/schema.json] [--config path] [--format ...] [--output file]
  webmcp-audit generate-evals <evals/schema.json> [--output evals/security-evals.json]
  webmcp-audit rules`);
    return;
  }

  if (cmd === 'rules') {
    for (const r of Object.values(RULE_CATALOG)) {
      console.log(`${r.id}  [${r.defaultSeverity.toUpperCase()}]  (${r.domain}${r.chromeVersion ? `, Chrome ${r.chromeVersion}` : ''})  ${r.name}`);
      console.log(`  ${r.summary}\n`);
    }
    return;
  }

  if (cmd === 'generate-evals') {
    const schemaPath = rest[0];
    if (!schemaPath) {
      throw new UsageError('Usage: webmcp-audit generate-evals <evals/schema.json> [--output evals/security-evals.json]');
    }
    const tools = await loadEvalsSchema(path.resolve(schemaPath));
    const cases = generateSecurityEvals(tools);
    const outPath = getArg(parsed, '--output');
    const json = JSON.stringify(cases, null, 2) + '\n';
    if (outPath) {
      await fs.writeFile(outPath, json, 'utf-8');
      console.log(`Generated ${cases.length} adversarial webmcp-evals cases -> ${outPath}`);
    } else {
      process.stdout.write(json);
    }
    return;
  }

  const format = (getArg(parsed, '--format') ?? 'terminal') as OutputFormat;
  if (!FORMATS.includes(format)) {
    throw new UsageError(`Invalid --format "${format}". Expected one of: ${FORMATS.join(', ')}`);
  }
  const outputPath = getArg(parsed, '--output');
  const configPath = getArg(parsed, '--config');
  const failOnArg = getArg(parsed, '--fail-on') as Severity | 'none' | undefined;
  if (failOnArg !== undefined && !(FAIL_ON_VALUES as readonly string[]).includes(failOnArg)) {
    throw new UsageError(`Invalid --fail-on "${failOnArg}". Expected one of: ${FAIL_ON_VALUES.join(', ')}`);
  }
  const schemaArg = getArg(parsed, '--schema');

  if (cmd === 'scan') {
    const target = rest[0] ?? '.';
    const overrides: Partial<AuditConfig> = {};
    if (failOnArg) overrides.failOn = failOnArg;
    if (schemaArg) overrides.evalsSchemaPath = schemaArg;

    const report = await runStaticAudit(target, overrides, configPath);
    await emit(renderReport(report, format), outputPath);
    const effectiveFailOn = failOnArg ?? report.appliedConfig?.failOn ?? 'high';
    // Use exitCode (not process.exit) so large piped output is fully flushed before the process ends.
    if (shouldFailCi(report.findings, effectiveFailOn)) process.exitCode = 1;
    return;
  }

  if (cmd === 'probe') {
    const url = rest[0];
    if (!url) {
      throw new UsageError('Usage: webmcp-audit probe <url> [--fuzz] [--chrome /path/to/chrome]');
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
      fuzz: parsed.flags.has('--fuzz'),
      chromePath: getArg(parsed, '--chrome'),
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
    await emit(renderReport(report, format), outputPath);
    if (shouldFailCi(report.findings, failOn)) process.exitCode = 1;
    return;
  }

  throw new UsageError(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 2;
});
