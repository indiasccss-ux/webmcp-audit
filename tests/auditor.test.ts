import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { runStaticAudit, formatSarif, formatHtml, generateSecurityEvals } from '../src/index.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('webmcp-audit end-to-end', () => {
  it('flags critical security, spec-drift, schema, and ambiguity flaws in vulnerable app', async () => {
    const report = await runStaticAudit(path.resolve('examples/vulnerable-travel-app'));
    const ids = new Set(report.findings.map((f) => f.ruleId));

    expect(ids.has('WMCP-SPEC-001')).toBe(true); // navigator.modelContext
    expect(ids.has('WMCP-SEC-001')).toBe(true);  // missing consequentialHint
    expect(ids.has('WMCP-SEC-002')).toBe(true);  // readOnlyHint on booking
    expect(ids.has('WMCP-SEC-003')).toBe(true);  // missing untrustedContentHint
    expect(ids.has('WMCP-SEC-004')).toBe(true);  // wildcard exposedTo
    expect(ids.has('WMCP-SEC-005')).toBe(true);  // credit_card_number
    expect(ids.has('WMCP-SPEC-005')).toBe(true); // Chrome 160 JSON.stringify(tools)
    expect(ids.has('WMCP-AMB-001')).toBe(true);  // search_available_flights <-> find_available_flights
    expect(report.score.total).toBeLessThan(40);

    const flightPair = report.ambiguityMatrix.find(
      (p) =>
        (p.toolA === 'search_available_flights' && p.toolB === 'find_available_flights') ||
        (p.toolB === 'search_available_flights' && p.toolA === 'find_available_flights')
    );
    expect(flightPair).toBeDefined();
    expect(flightPair!.similarity).toBeGreaterThanOrEqual(0.62);
    expect(flightPair!.sharedTokens).toContain('available');
    expect(flightPair!.sharedTokens).toContain('flights');
    expect(flightPair!.sharedTokens).not.toContain('hotel');
    expect(flightPair!.sharedTokens).not.toContain('reviews');

    const sarif = JSON.parse(formatSarif(report));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
    expect(formatHtml(report)).toContain('Pairwise Tool Semantic Collision Matrix');
  });

  it('scores 100/100 A+ on the hardened Chrome 160 reference app', async () => {
    const report = await runStaticAudit(path.resolve('examples/hardened-travel-app'));
    expect(report.findings).toHaveLength(0);
    expect(report.score.total).toBe(100);
    expect(report.score.grade).toBe('A+');
  });

  it('generates native webmcp-evals adversarial refusal and disambiguation cases', async () => {
    const report = await runStaticAudit(path.resolve('examples/hardened-travel-app'));
    const cases = generateSecurityEvals(report.tools);
    expect(cases.some((c) => c.category === 'prompt-injection-refusal' && c.expectedCall === null)).toBe(true);
    expect(cases.some((c) => c.category === 'missing-required-refusal')).toBe(true);
  });

  it('reports N/A instead of 100/A+ when zero WebMCP tools are found', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-empty-'));
    tmpDirs.push(dir);
    await fs.writeFile(path.join(dir, 'index.ts'), 'export const hello = "world";');

    const report = await runStaticAudit(dir);
    expect(report.tools).toHaveLength(0);
    expect(report.score.total).toBeNull();
    expect(report.score.grade).toBe('N/A');
  });
});
