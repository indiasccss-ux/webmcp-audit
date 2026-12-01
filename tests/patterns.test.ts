import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { runStaticAudit, DEFAULT_CONFIG } from '../src/index.js';
import { evaluateAllRules } from '../src/rules/engine.js';
import type { DiscoveredTool } from '../src/types.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('patterns-app fixtures & rule calibration', () => {
  it('discovers tools across wrapper.ts, declarative.html, and Widget.tsx', async () => {
    const report = await runStaticAudit(path.resolve('examples/patterns-app'));
    const names = new Set(report.tools.map((t) => t.name));

    expect(names.has('get_sheet_cell')).toBe(true);
    expect(names.has('order_espresso')).toBe(true);
    expect(names.has('check_room_rate')).toBe(true);
    expect(report.score.total).toBeGreaterThanOrEqual(80);
  });

  it('exempts localhost/127.0.0.1 in WMCP-SEC-004 and emits at most one finding per tool', () => {
    const tool: DiscoveredTool = {
      name: 'make_pizza',
      description: 'Order a pizza',
      source: 'imperative',
      filePath: 'pizza.js',
      line: 10,
      column: 1,
      annotations: { readOnlyHint: false, consequentialHint: true },
      inputSchema: { type: 'object', additionalProperties: false, properties: {} },
      exposedTo: ['http://localhost:8080', 'http://127.0.0.1:8080', 'https://chrome.dev'],
      hasAbortSignalOption: true,
      isAwaited: true,
    };

    const { findings } = evaluateAllRules([tool], [], null, DEFAULT_CONFIG);
    const sec004 = findings.filter((f) => f.ruleId === 'WMCP-SEC-004');
    // Only https://chrome.dev on a mutating tool triggers a medium review warning; localhost is exempt
    expect(sec004).toHaveLength(1);
    expect(sec004[0]?.severity).toBe('medium');
  });

  it('deduplicates WMCP-SPEC-003 when multiple tools share one registration line', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-dedup-'));
    tmpDirs.push(dir);
    await fs.writeFile(
      path.join(dir, 'shared.ts'),
      `export function reg() {
         // two tools registered at different lines vs same site
       }`
    );

    const sharedTools: DiscoveredTool[] = Array.from({ length: 10 }, (_, idx) => ({
      name: `tool_${idx}`,
      description: `Unique tool action ${idx}`,
      source: 'imperative',
      filePath: 'wrapper.ts',
      line: 5,
      column: 1,
      annotations: { readOnlyHint: true },
      inputSchema: { type: 'object', additionalProperties: false, properties: {} },
      hasAbortSignalOption: false,
      isAwaited: false,
    }));

    const { findings } = evaluateAllRules(sharedTools, [], null, DEFAULT_CONFIG);
    const spec003 = findings.filter((f) => f.ruleId === 'WMCP-SPEC-003');
    expect(spec003).toHaveLength(1);
  });
});
