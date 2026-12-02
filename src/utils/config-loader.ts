import fs from 'node:fs/promises';
import path from 'node:path';
import type { AuditConfig } from '../types.js';

const CONFIG_FILENAMES = ['.webmcp-audit.json', 'webmcp-audit.config.json'];
const SEVERITIES: ReadonlyArray<string> = ['critical', 'high', 'medium', 'low', 'info'];

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

/** Validates a parsed config object; throws a descriptive error instead of silently misbehaving later. */
export function validateAuditConfig(raw: unknown, source: string): Partial<AuditConfig> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid config at ${source}: expected a JSON object`);
  }
  const cfg = raw as Record<string, unknown>;
  const fail = (msg: string): never => {
    throw new Error(`Invalid config at ${source}: ${msg}`);
  };

  if (cfg.failOn !== undefined && cfg.failOn !== 'none' && !SEVERITIES.slice(0, 4).includes(String(cfg.failOn))) {
    fail(`"failOn" must be one of critical|high|medium|low|none (got ${JSON.stringify(cfg.failOn)})`);
  }
  if (cfg.targetChromeVersion !== undefined &&
      (typeof cfg.targetChromeVersion !== 'number' || !Number.isInteger(cfg.targetChromeVersion) || cfg.targetChromeVersion < 100 || cfg.targetChromeVersion > 999)) {
    fail('"targetChromeVersion" must be an integer between 100 and 999');
  }
  if (cfg.ambiguityThreshold !== undefined &&
      (typeof cfg.ambiguityThreshold !== 'number' || !Number.isFinite(cfg.ambiguityThreshold) || cfg.ambiguityThreshold < 0 || cfg.ambiguityThreshold > 1)) {
    fail('"ambiguityThreshold" must be a finite number between 0 and 1');
  }
  for (const key of ['maxRecommendedTools', 'highRiskToolCount']) {
    if (cfg[key] !== undefined &&
        (typeof cfg[key] !== 'number' || !Number.isInteger(cfg[key]) || (cfg[key] as number) < 1)) {
      fail(`"${key}" must be a positive integer`);
    }
  }
  if (cfg.evalsSchemaPath !== undefined && typeof cfg.evalsSchemaPath !== 'string') fail('"evalsSchemaPath" must be a string');
  if (cfg.exclude !== undefined && !isStringArray(cfg.exclude)) fail('"exclude" must be an array of strings');
  if (cfg.disabledRules !== undefined && !isStringArray(cfg.disabledRules)) fail('"disabledRules" must be an array of strings');
  if (cfg.severityOverrides !== undefined) {
    const so = cfg.severityOverrides;
    if (!so || typeof so !== 'object' || Array.isArray(so)) fail('"severityOverrides" must be an object');
    for (const [rule, sev] of Object.entries(so as Record<string, unknown>)) {
      if (typeof sev !== 'string' || !SEVERITIES.includes(sev)) {
        fail(`"severityOverrides.${rule}" must be one of ${SEVERITIES.join('|')} (got ${JSON.stringify(sev)})`);
      }
    }
  }
  if (cfg.probe !== undefined) {
    const pr = cfg.probe as Record<string, unknown> | null;
    if (!pr || typeof pr !== 'object' || Array.isArray(pr)) fail('"probe" must be an object');
    else {
      if (pr.timeoutMs !== undefined &&
          (typeof pr.timeoutMs !== 'number' || !Number.isInteger(pr.timeoutMs) || pr.timeoutMs < 1 || pr.timeoutMs > 300_000)) {
        fail('"probe.timeoutMs" must be an integer between 1 and 300000');
      }
      if (pr.maxOutputChars !== undefined &&
          (typeof pr.maxOutputChars !== 'number' || !Number.isInteger(pr.maxOutputChars) || pr.maxOutputChars < 1 || pr.maxOutputChars > 10_000_000)) {
        fail('"probe.maxOutputChars" must be a positive integer no greater than 10000000');
      }
      if (pr.allowFuzzTools !== undefined && !isStringArray(pr.allowFuzzTools)) {
        fail('"probe.allowFuzzTools" must be an array of strings');
      }
    }
  }
  return cfg as Partial<AuditConfig>;
}

export async function loadAuditConfigFile(
  targetDir: string,
  explicitPath?: string
): Promise<Partial<AuditConfig>> {
  const candidates = explicitPath
    ? [path.resolve(explicitPath)]
    : CONFIG_FILENAMES.map((name) => path.join(path.resolve(targetDir), name));

  for (const candidate of candidates) {
    let raw: string;
    try {
      raw = await fs.readFile(candidate, 'utf-8');
    } catch (err) {
      // A missing auto-discovered config is normal; a missing --config file is a user error.
      if (explicitPath) throw new Error(`Failed to load config file at ${candidate}: ${(err as Error).message}`);
      continue;
    }
    // The file exists: a syntax/shape error must be loud, otherwise CI silently runs with default (weaker) settings.
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Failed to parse config file at ${candidate}: ${(err as Error).message}`);
    }
    return validateAuditConfig(parsed, candidate);
  }
  return {};
}
