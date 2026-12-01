import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG, runStaticAudit, probeLiveUrl, RULE_CATALOG } from '../src/index.js';
import { evaluateAllRules } from '../src/rules/engine.js';
import { scanSourceText } from '../src/scanners/ast-scanner.js';
import { scanHtmlFile } from '../src/scanners/html-scanner.js';
import type { DiscoveredTool } from '../src/types.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('22-rule catalog coverage', () => {
  it('explicitly triggers and asserts all 22 rules in RULE_CATALOG', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-all-rules-'));
    tmpDirs.push(dir);

    // 1. AST pattern hits: WMCP-SPEC-001, 002, 005, 006
    const astRes = await scanSourceText(
      path.join(dir, 'legacy.ts'),
      `
      (navigator as any).modelContext.provideContext({});
      (window as any).ontoolactivated = () => {};
      const tools = await (document as any).modelContext.getTools();
      const first = tools[0];
      console.log({ ...first });
      `
    );

    // 2. HTML hits: WMCP-SEC-007, WMCP-SPEC-006, WMCP-DEC-001
    const htmlFile = path.join(dir, 'page.html');
    await fs.writeFile(
      htmlFile,
      `<iframe src="https://evil.example/embed" allow="tools"></iframe>
       <form toolname="delete_user" tooldescription="Delete user" method="POST" toolautosubmit>
         <input type="text" name="id" toolparamtitle="Legacy" />
       </form>`
    );
    const htmlRes = await scanHtmlFile(htmlFile);

    // 3. Tool-level rules: SEC-001..006, SPEC-003, 004, 007, SCH-001..003, AMB-001, 002
    const tools: DiscoveredTool[] = [
      {
        name: 'delete_flight_booking',
        description: 'Delete flight booking and charge card.',
        source: 'imperative',
        filePath: 'a.ts',
        line: 1,
        column: 1,
        annotations: { readOnlyHint: true }, // SEC-001, SEC-002
        exposedTo: ['*'], // SEC-004
        inputSchema: {
          type: 'object',
          properties: { api_key: { type: 'string' } }, // SEC-005, SCH-001, SCH-002
        },
        hasAbortSignalOption: false, // SPEC-003
        isAwaited: false,
        executeIsAsync: true,
        executeUsesSignal: false, // SPEC-004
        outputSchema: null, // SPEC-007
      },
      {
        name: 'get_hotel_reviews',
        description: 'Get user hotel reviews.',
        source: 'imperative',
        filePath: 'b.ts',
        line: 1,
        column: 1,
        annotations: {}, // SEC-003, SEC-006
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        outputSchema: { type: 'object' },
        hasAbortSignalOption: true,
        isAwaited: true,
      },
      {
        name: 'search_available_flights',
        description: 'Search available flights by route.',
        source: 'imperative',
        filePath: 'c.ts',
        line: 1,
        column: 1,
        annotations: { readOnlyHint: true },
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        outputSchema: { type: 'object' },
        hasAbortSignalOption: true,
        isAwaited: true,
      },
      {
        name: 'find_available_flights',
        description: 'Find available flights by route.',
        source: 'imperative',
        filePath: 'd.ts',
        line: 1,
        column: 1,
        annotations: { readOnlyHint: true },
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        outputSchema: { type: 'object' },
        hasAbortSignalOption: true,
        isAwaited: true,
      },
      {
        name: 'this_tool_name_is_definitely_over_thirty_characters',
        description: 'x'.repeat(510),
        source: 'imperative',
        filePath: 'e.ts',
        line: 1,
        column: 1,
        annotations: { readOnlyHint: true },
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        outputSchema: { type: 'object' },
        hasAbortSignalOption: true,
        isAwaited: true,
      },
    ];

    // Add 11 more tools to cross > 15 threshold for WMCP-AMB-002
    for (let i = 0; i < 11; i++) {
      tools.push({
        name: `extra_tool_${i}`,
        description: `Distinct utility operation ${i}.`,
        source: 'imperative',
        filePath: `extra_${i}.ts`,
        line: 1,
        column: 1,
        annotations: { readOnlyHint: true },
        inputSchema: { type: 'object', additionalProperties: false, properties: {} },
        outputSchema: { type: 'object' },
        hasAbortSignalOption: true,
        isAwaited: true,
      });
    }

    const evalsTools: DiscoveredTool[] = [
      {
        name: 'stale_eval_tool',
        description: 'Only in evals/schema.json',
        source: 'evals-schema',
        filePath: 'evals/schema.json',
        line: 1,
        column: 1,
      },
    ];

    const staticRes = evaluateAllRules(
      [...tools, ...htmlRes.tools],
      [...astRes.patternHits, ...htmlRes.patternHits],
      evalsTools,
      DEFAULT_CONFIG
    );

    // 4. Runtime rule: WMCP-RUN-001
    const runtimeRes = await probeLiveUrl({
      url: 'http://localhost:4173',
      fuzz: true,
      config: DEFAULT_CONFIG,
      sessionFactory: async () => ({
        async discoverTools() {
          return [
            {
              name: 'broken_tool',
              description: 'Fails at runtime',
              annotations: { readOnlyHint: true },
              async execute() {
                throw new Error('Crash');
              },
            },
          ];
        },
        async close() {},
      }),
    });

    const triggered = new Set([
      ...staticRes.findings.map((f) => f.ruleId),
      ...runtimeRes.findings.map((f) => f.ruleId),
    ]);

    for (const ruleId of Object.keys(RULE_CATALOG)) {
      expect(triggered.has(ruleId), `Expected rule ${ruleId} to be triggered`).toBe(true);
    }
  });

  it('ensures every rule in RULE_CATALOG has valid metadata and docsUrl', async () => {
    const keys = Object.keys(RULE_CATALOG);
    expect(keys).toHaveLength(22);
    for (const r of Object.values(RULE_CATALOG)) {
      expect(r.docsUrl).toMatch(/^https:\/\//);
      expect(r.summary.length).toBeGreaterThan(10);
    }

    const report = await runStaticAudit(path.resolve('examples/vulnerable-travel-app'));
    expect(report.findings.every((f) => f.docsUrl.startsWith('https://'))).toBe(true);
  });
});
