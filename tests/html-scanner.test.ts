import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { scanHtmlFile } from '../src/scanners/html-scanner.js';
import { evaluateAllRules } from '../src/rules/engine.js';
import { DEFAULT_CONFIG } from '../src/auditor.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('html-scanner tokenizer', () => {
  it('handles ">" inside quoted attributes and catches toolautosubmit, iframe allow="tools", and toolparamtitle', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-html-'));
    tmpDirs.push(dir);
    const htmlFile = path.join(dir, 'index.html');

    await fs.writeFile(
      htmlFile,
      `<iframe src="https://evil.example/embed" allow="tools"></iframe>
       <form toolname="delete_account" tooldescription="Delete account > irreversible" method="POST" toolautosubmit>
         <input type="text" name="reason" toolparamtitle="Legacy" />
       </form>`
    );

    const scan = await scanHtmlFile(htmlFile);
    expect(scan.tools).toHaveLength(1);
    expect(scan.tools[0]?.description).toBe('Delete account > irreversible');
    expect(scan.tools[0]?.declarativeAutoSubmit).toBe(true);
    expect(scan.tools[0]?.declarativeUnlabeledInputs).toEqual(['reason']);

    const { findings } = evaluateAllRules(scan.tools, scan.patternHits, null, DEFAULT_CONFIG);
    const ids = new Set(findings.map((f) => f.ruleId));
    expect(ids.has('WMCP-SEC-007')).toBe(true);
    expect(ids.has('WMCP-SPEC-006')).toBe(true);
    expect(ids.has('WMCP-DEC-001')).toBe(true);
  });

  it('scans inline <script> blocks in HTML files for imperative registerTool() calls', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-html-script-'));
    tmpDirs.push(dir);
    const htmlFile = path.join(dir, 'coffee.html');

    await fs.writeFile(
      htmlFile,
      `<html><body><script>
        async function init() {
          await document.modelContext.registerTool({
            name: 'order_coffee',
            description: 'Order a coffee',
            annotations: { readOnlyHint: false, consequentialHint: true },
            inputSchema: { type: 'object', additionalProperties: false, properties: { size: { type: 'string', enum: ['S', 'M', 'L'] } } },
            async execute(input, { signal }) { return { ok: !signal.aborted }; }
          });
        }
      </script></body></html>`
    );

    const scan = await scanHtmlFile(htmlFile);
    expect(scan.tools).toHaveLength(1);
    expect(scan.tools[0]?.name).toBe('order_coffee');
  });
});
