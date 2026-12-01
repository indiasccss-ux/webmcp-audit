import { describe, it, expect, afterEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { runStaticAudit } from '../src/auditor.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('.webmcp-audit.json config loader and CLI exit codes', () => {
  it('applies disabledRules and severityOverrides from .webmcp-audit.json', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-cfg-'));
    tmpDirs.push(dir);

    await fs.writeFile(
      path.join(dir, '.webmcp-audit.json'),
      JSON.stringify({
        disabledRules: ['WMCP-SPEC-007', 'WMCP-SCH-001'],
        severityOverrides: { 'WMCP-SEC-006': 'low' },
      })
    );
    await fs.writeFile(
      path.join(dir, 'tool.ts'),
      `export async function reg(ac: AbortController) {
         await (document as any).modelContext.registerTool({
           name: 'get_status',
           description: 'Get status',
           inputSchema: { type: 'object', properties: {} },
           async execute(_i: any, { signal }: { signal: AbortSignal }) { return { ok: !signal.aborted }; }
         }, { signal: ac.signal });
       }`
    );

    const report = await runStaticAudit(dir);
    expect(report.findings.map((f) => f.ruleId)).toEqual(['WMCP-SEC-006']);
    expect(report.findings[0]?.severity).toBe('low');
  });

  it('exits 0 on hardened app and 1 on vulnerable app via CLI', () => {
    const cli = path.resolve('dist/cli.js');
    const okOut = execFileSync(process.execPath, [cli, 'scan', 'examples/hardened-travel-app', '--format', 'json'], {
      encoding: 'utf-8',
    });
    expect(JSON.parse(okOut).score.grade).toBe('A+');

    let exitCode = 0;
    try {
      execFileSync(process.execPath, [cli, 'scan', 'examples/vulnerable-travel-app']);
    } catch (err: unknown) {
      exitCode = (err as { status?: number }).status ?? 0;
    }
    expect(exitCode).toBe(1);
  });
});
