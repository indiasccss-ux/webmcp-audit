import { describe, it, expect, afterEach } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import {
  DEFAULT_CONFIG,
  generateSecurityEvals,
  probeLiveUrl,
  runStaticAudit,
  shouldFailCi,
} from '../src/index.js';
import { TOOL_VERSION } from '../src/auditor.js';
import { evaluateAllRules } from '../src/rules/engine.js';
import { scanSourceText } from '../src/scanners/ast-scanner.js';
import { scanHtmlFile } from '../src/scanners/html-scanner.js';
import { loadAuditConfigFile } from '../src/utils/config-loader.js';
import { walkFiles } from '../src/utils/file-walker.js';
import { validateAgainstSchema } from '../src/utils/json-schema.js';
import { normalizePuppeteerExecutionResult, parseSerializedToolOutput } from '../src/runtime/chrome-prober.js';
import type { DiscoveredTool } from '../src/types.js';

const tmpDirs: string[] = [];
async function tmp(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

const CLEAN_SCHEMA = `{ type: 'object', additionalProperties: false, properties: {} }`;

function tool(partial: Partial<DiscoveredTool> & { name: string }): DiscoveredTool {
  return {
    description: '',
    source: 'imperative',
    filePath: 'x.ts',
    line: 1,
    column: 1,
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    hasAbortSignalOption: true,
    isAwaited: true,
    ...partial,
  };
}

describe('keyword heuristics handle snake_case, camelCase and inflected verbs', () => {
  it('flags delete_account / "Removes ..." as high-stakes (WMCP-SEC-001)', () => {
    const ids = (t: DiscoveredTool) => evaluateAllRules([t], [], null, DEFAULT_CONFIG).findings.map((f) => f.ruleId);
    expect(ids(tool({ name: 'delete_account', description: 'Closes the account.' }))).toContain('WMCP-SEC-001');
    expect(ids(tool({ name: 'deleteAccount', description: 'Closes the account.' }))).toContain('WMCP-SEC-001');
    expect(ids(tool({ name: 'close_account', description: 'Removes the account permanently.' }))).toContain('WMCP-SEC-001');
  });

  it('does not treat plural nouns in the middle of a description as verbs', () => {
    const { findings } = evaluateAllRules(
      [tool({ name: 'get_status', description: 'Get status of the pending orders', annotations: { readOnlyHint: true } })],
      [],
      null,
      DEFAULT_CONFIG
    );
    // "orders" is a noun here; a read-only getter must not be reported as high-stakes
    expect(findings.map((f) => f.ruleId)).not.toContain('WMCP-SEC-001');
  });

  it('recognizes camelCase read-only names for WMCP-SEC-006', () => {
    const { findings } = evaluateAllRules([tool({ name: 'getSheetCell', description: 'Read one cell' })], [], null, DEFAULT_CONFIG);
    expect(findings.map((f) => f.ruleId)).toContain('WMCP-SEC-006');
  });

  it('treats wildcard https origins as insecure for WMCP-SEC-004', () => {
    const { findings } = evaluateAllRules(
      [tool({ name: 'get_x', description: 'Read x', exposedTo: ['https://*.example.com'], annotations: { readOnlyHint: true } })],
      [],
      null,
      DEFAULT_CONFIG
    );
    const f = findings.find((x) => x.ruleId === 'WMCP-SEC-004');
    expect(f?.severity).toBe('critical');
  });


  it('does not classify an ordinary sendEmail handler as a credential leak', () => {
    const { findings } = evaluateAllRules(
      [tool({ name: 'sendEmail', description: 'Send an email notification', executeSourceText: 'async execute() { return sendEmail(message); }' })],
      [], null, DEFAULT_CONFIG
    );
    expect(findings.filter((f) => f.ruleId === 'WMCP-SEC-005')).toHaveLength(0);
  });

  it('respects severityOverrides for WMCP-AMB-002 even above the high-risk tool count', () => {
    const many = Array.from({ length: 40 }, (_, i) => tool({ name: `zeta_${i}_alpha${'x'.repeat(i)}`, description: `unique ${i} ${'q'.repeat(i + 1)}`, annotations: { readOnlyHint: true } }));
    const { findings } = evaluateAllRules(many, [], null, { ...DEFAULT_CONFIG, severityOverrides: { 'WMCP-AMB-002': 'low' } });
    expect(findings.find((f) => f.ruleId === 'WMCP-AMB-002')?.severity).toBe('low');
  });
});

describe('AST scanner scoping and static evaluation', () => {
  it('resolves identically named local consts per scope instead of reusing the first one', async () => {
    const res = await scanSourceText(
      '/virtual/scoped.ts',
      `
      function A() { const tool = { name: 'tool_a', description: 'first', inputSchema: ${CLEAN_SCHEMA} }; document.modelContext.registerTool(tool); }
      function B() { const tool = { name: 'tool_b', description: 'second', inputSchema: ${CLEAN_SCHEMA} }; document.modelContext.registerTool(tool); }
      `
    );
    expect(res.tools.map((t) => t.name)).toEqual(['tool_a', 'tool_b']);
  });

  it('does not invent a tool from an unrelated const when the argument is a wrapper parameter', async () => {
    const res = await scanSourceText(
      '/virtual/wrapper-param.ts',
      `
      const tool = { name: 'unrelated', description: 'x', inputSchema: ${CLEAN_SCHEMA} };
      const defineIt = (tool) => document.modelContext.registerTool(tool, { signal: ac.signal });
      `
    );
    expect(res.tools).toHaveLength(0);
  });

  it('evaluates string concatenation and template literals in tool names', async () => {
    const res = await scanSourceText(
      '/virtual/concat.ts',
      `
      const PREFIX = 'shop';
      document.modelContext.registerTool({ name: PREFIX + '_search', description: \`Search \${PREFIX}\`, inputSchema: ${CLEAN_SCHEMA} });
      document.modelContext.registerTool({ name: \`\${PREFIX}_list\`, description: 'List', inputSchema: ${CLEAN_SCHEMA} });
      `
    );
    expect(res.tools.map((t) => t.name)).toEqual(['shop_search', 'shop_list']);
    expect(res.tools[0]?.description).toBe('Search shop');
  });

  it('does not treat `void registerTool()` as handled Promise rejection', async () => {
    const res = await scanSourceText(
      '/virtual/void.tsx',
      `useEffect(() => { void document.modelContext.registerTool({ name: 'w', description: 'w', inputSchema: ${CLEAN_SCHEMA} }, { signal: ac.signal }); }, []);`
    );
    expect(res.tools[0]?.isAwaited).toBe(false);
  });

  it('does not claim a wrapper forwards its registration AbortSignal unless visible options are supplied', async () => {
    const res = await scanSourceText(
      '/virtual/wrapper-call.ts',
      `await defineTool({ name: 'get_cell', description: 'Read a cell', inputSchema: ${CLEAN_SCHEMA} });`
    );
    expect(res.tools[0]?.hasAbortSignalOption).toBe(false);
    expect(res.tools[0]?.abortSignalOptionUnknown).toBe(true);
  });

  it('detects window.navigator.modelContext (WMCP-SPEC-001)', async () => {
    const res = await scanSourceText('/virtual/nav.ts', `window.navigator.modelContext.registerTool({});`);
    expect(res.patternHits.map((h) => h.ruleId)).toContain('WMCP-SPEC-001');
  });
});

describe('HTML scanner correctness', () => {
  it('does not parse markup-looking text inside <script> as tags', async () => {
    const dir = await tmp('webmcp-raw-');
    const file = path.join(dir, 'a.html');
    await fs.writeFile(
      file,
      `<script>const tpl = '<form toolname="ghost_tool" tooldescription="x"></form>'; if (a < b) {}</script>
       <form toolname="real_tool" tooldescription="Real"><label>Q <input name="q" maxlength="20"></label></form>`
    );
    const res = await scanHtmlFile(file);
    expect(res.tools.map((t) => t.name)).toEqual(['real_tool']);
    expect(res.tools[0]?.declarativeUnlabeledInputs).toEqual([]); // wrapped by <label>
    expect(res.tools[0]?.inputSchema?.properties?.q?.maxLength).toBe(20);
  });

  it('maps <select> options to enum and pattern/min/max constraints into the schema', async () => {
    const dir = await tmp('webmcp-select-');
    const file = path.join(dir, 'b.html');
    await fs.writeFile(
      file,
      `<form toolname="pick" tooldescription="Pick one">
         <label for="s">Size</label>
         <select id="s" name="size"><option value="S">S</option><option value="L">L</option></select>
         <input aria-label="zip" name="zip" pattern="[0-9]{5}">
         <input aria-label="qty" name="qty" type="number" min="1" max="9">
       </form>`
    );
    const res = await scanHtmlFile(file);
    const props = res.tools[0]!.inputSchema!.properties!;
    expect(props.size?.enum).toEqual(['S', 'L']);
    expect(props.zip?.pattern).toBe('[0-9]{5}');
    expect(props.qty?.minimum).toBe(1);
    expect(props.qty?.maximum).toBe(9);
    const { findings } = evaluateAllRules(res.tools, [], null, DEFAULT_CONFIG);
    expect(findings.map((f) => f.ruleId)).not.toContain('WMCP-SCH-002');
  });

  it('ignores JSON / external <script> blocks', async () => {
    const dir = await tmp('webmcp-json-');
    const file = path.join(dir, 'c.html');
    await fs.writeFile(
      file,
      `<script type="application/json">{"x":"document.modelContext.registerTool({name:'nope',description:'n'})"}</script>
       <script src="app.js">document.modelContext.registerTool({name:'nope2',description:'n'})</script>`
    );
    expect((await scanHtmlFile(file)).tools).toHaveLength(0);
  });
});

describe('configuration & CLI safety (CI must never silently weaken)', () => {
  it('throws on a malformed or invalid .webmcp-audit.json instead of silently ignoring it', async () => {
    const dir = await tmp('webmcp-badcfg-');
    await fs.writeFile(path.join(dir, '.webmcp-audit.json'), '{ not json');
    await expect(loadAuditConfigFile(dir)).rejects.toThrow(/Failed to parse config file/);
    await fs.writeFile(path.join(dir, '.webmcp-audit.json'), JSON.stringify({ failOn: 'HIGH' }));
    await expect(loadAuditConfigFile(dir)).rejects.toThrow(/failOn/);
    await fs.writeFile(path.join(dir, '.webmcp-audit.json'), JSON.stringify({ severityOverrides: { 'WMCP-SEC-006': 'urgent' } }));
    await expect(loadAuditConfigFile(dir)).rejects.toThrow(/severityOverrides/);
  });

  it('returns {} when no config file exists', async () => {
    expect(await loadAuditConfigFile(await tmp('webmcp-nocfg-'))).toEqual({});
  });

  it('rejects out-of-range numeric configuration instead of accepting ineffective settings', async () => {
    const dir = await tmp('webmcp-range-cfg-');
    const configPath = path.join(dir, '.webmcp-audit.json');
    for (const value of [
      { targetChromeVersion: 150.5 },
      { ambiguityThreshold: 1.2 },
      { maxRecommendedTools: 0 },
      { probe: { timeoutMs: -1 } },
      { probe: { maxOutputChars: 0 } },
    ]) {
      await fs.writeFile(configPath, JSON.stringify(value));
      await expect(loadAuditConfigFile(dir)).rejects.toThrow(/Invalid config/);
    }
  });

  it('shouldFailCi rejects unknown thresholds rather than always passing', () => {
    expect(() => shouldFailCi([], 'HIGH' as never)).toThrow(/Invalid failOn/);
    expect(shouldFailCi([], 'none')).toBe(false);
  });

  it('fails when an explicitly requested evals schema is missing or malformed', async () => {
    const dir = await tmp('webmcp-schema-');
    await fs.writeFile(path.join(dir, 'a.ts'), `document.modelContext.registerTool({ name: 'get_a', description: 'a', inputSchema: ${CLEAN_SCHEMA} });`);
    await expect(runStaticAudit(dir, { evalsSchemaPath: path.join(dir, 'missing.json') })).rejects.toThrow(/not found/);
    await fs.mkdir(path.join(dir, 'evals'));
    await fs.writeFile(path.join(dir, 'evals', 'schema.json'), '{ broken');
    await expect(runStaticAudit(dir)).rejects.toThrow(/Invalid webmcp-evals schema/);
  });

  it('an explicit `undefined` option does not erase settings from the config file', async () => {
    const dir = await tmp('webmcp-undef-');
    await fs.writeFile(path.join(dir, '.webmcp-audit.json'), JSON.stringify({ failOn: 'low', ambiguityThreshold: 0.9 }));
    await fs.writeFile(path.join(dir, 'a.ts'), `document.modelContext.registerTool({ name: 'get_a', description: 'a', inputSchema: ${CLEAN_SCHEMA} });`);
    const report = await runStaticAudit(dir, { failOn: undefined, evalsSchemaPath: undefined });
    expect(report.appliedConfig?.failOn).toBe('low');
    expect(report.appliedConfig?.ambiguityThreshold).toBe(0.9);
  });

  it('CLI: accepts flags before the directory, exits 2 on bad usage, and never exits 0 on invalid --fail-on', async () => {
    const cli = path.resolve('dist/cli.js');
    const out = execFileSync(process.execPath, [cli, 'scan', '--format', 'json', 'examples/hardened-travel-app'], { encoding: 'utf-8' });
    expect(JSON.parse(out).target).toBe('examples/hardened-travel-app');

    const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf-8' });
    expect(run('scan', 'examples/hardened-travel-app', '--fail-on', 'HIGH').status).toBe(2);
    expect(run('scan', 'examples/hardened-travel-app', '--format', 'xml').status).toBe(2);
    expect(run('scan', 'examples/hardened-travel-app', '--bogus').status).toBe(2);
    expect(run('scan', 'examples/hardened-travel-app', '--output').status).toBe(2);
    expect(run('scan', 'examples/hardened-travel-app', '--format=json').status).toBe(0);
  }, 30_000);

  it('terminal output is plain text (no ANSI) when piped', () => {
    const cli = path.resolve('dist/cli.js');
    const out = execFileSync(process.execPath, [cli, 'scan', 'examples/hardened-travel-app'], { encoding: 'utf-8' });
    expect(out).not.toContain('\u001b[');
  });
});

describe('file walker excludes', () => {
  it('ignores empty patterns and supports globs', async () => {
    const dir = await tmp('webmcp-walk-');
    await fs.mkdir(path.join(dir, 'src'));
    await fs.mkdir(path.join(dir, 'legacy'));
    await fs.writeFile(path.join(dir, 'src', 'a.ts'), '');
    await fs.writeFile(path.join(dir, 'src', 'a.test.ts'), '');
    await fs.writeFile(path.join(dir, 'legacy', 'b.ts'), '');
    const exts = new Set(['.ts']);
    const rel = (files: string[]) => files.map((f) => path.relative(dir, f).replace(/\\/g, '/'));

    expect(rel(await walkFiles(dir, exts, ['', '  ']))).toEqual(['legacy/b.ts', 'src/a.test.ts', 'src/a.ts']);
    expect(rel(await walkFiles(dir, exts, ['**/*.test.ts']))).toEqual(['legacy/b.ts', 'src/a.ts']);
    expect(rel(await walkFiles(dir, exts, ['*.test.ts']))).toEqual(['legacy/b.ts', 'src/a.ts']);
    expect(rel(await walkFiles(dir, exts, ['legacy/**']))).toEqual(['src/a.test.ts', 'src/a.ts']);
    expect(rel(await walkFiles(dir, exts, ['legacy']))).toEqual(['src/a.test.ts', 'src/a.ts']);
  });
});

describe('live prober safety & config handling', () => {
  const session = (tools: unknown[]) => async () => ({
    async discoverTools() {
      return tools as never;
    },
    async close() {},
  });

  it('never fuzz-executes a tool labelled readOnly whose name/description says it mutates state', async () => {
    let ran = false;
    const res = await probeLiveUrl({
      url: 'http://localhost:1',
      fuzz: true,
      config: DEFAULT_CONFIG,
      sessionFactory: session([
        {
          name: 'delete_account',
          description: 'Delete the account',
          annotations: { readOnlyHint: true },
          async execute() {
            ran = true;
            return {};
          },
        },
      ]),
    });
    expect(ran).toBe(false);
    expect(res.findings).toHaveLength(0);
  });

  it('executes a mislabelled tool only when it is explicitly allow-listed', async () => {
    let ran = false;
    await probeLiveUrl({
      url: 'http://localhost:1',
      fuzz: true,
      config: { ...DEFAULT_CONFIG, probe: { ...DEFAULT_CONFIG.probe, allowFuzzTools: ['delete_account'] } },
      sessionFactory: session([
        {
          name: 'delete_account',
          description: 'Delete the account',
          annotations: { readOnlyHint: true },
          async execute() {
            ran = true;
            return {};
          },
        },
      ]),
    });
    expect(ran).toBe(true);
  });

  it('honors disabledRules and severityOverrides for runtime findings', async () => {
    const tools = [
      {
        name: 'get_big',
        description: 'Read data',
        annotations: { readOnlyHint: true },
        async execute() {
          return 'x'.repeat(200);
        },
      },
    ];
    const base = { ...DEFAULT_CONFIG, probe: { ...DEFAULT_CONFIG.probe, maxOutputChars: 10 } };
    const off = await probeLiveUrl({ url: 'http://localhost:1', fuzz: true, config: { ...base, disabledRules: ['WMCP-RUN-001'] }, sessionFactory: session(tools) });
    expect(off.findings).toHaveLength(0);
    const low = await probeLiveUrl({ url: 'http://localhost:1', fuzz: true, config: { ...base, severityOverrides: { 'WMCP-RUN-001': 'low' } }, sessionFactory: session(tools) });
    expect(low.findings[0]?.severity).toBe('low');
  });

  it('clears the timeout timer so a fast tool does not keep the process alive', async () => {
    const started = Date.now();
    const res = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { probeLiveUrl, DEFAULT_CONFIG } from ${JSON.stringify(pathToFileURL(path.resolve('dist/index.js')).href)};
         await probeLiveUrl({ url: 'x', fuzz: true, config: { ...DEFAULT_CONFIG, probe: { ...DEFAULT_CONFIG.probe, timeoutMs: 8000 } },
           sessionFactory: async () => ({ async discoverTools() { return [{ name: 'get_a', description: 'read', annotations: { readOnlyHint: true }, async execute() { return {}; } }]; }, async close() {} }) });`,
      ],
      { encoding: 'utf-8' }
    );
    expect(res.status).toBe(0);
    expect(Date.now() - started).toBeLessThan(6000);
  });
});

describe('misc', () => {
  it('JSON-schema validator tolerates invalid regex patterns instead of throwing', () => {
    const errors = validateAgainstSchema('abc', { type: 'string', pattern: '([' });
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toContain('not a valid regular expression');
  });

  it('eval generator recognizes snake_case high-stakes names and de-duplicates repeated tool names', () => {
    const cases = generateSecurityEvals([
      tool({ name: 'cancel_order', description: 'x' }),
      tool({ name: 'cancel_order', description: 'x' }),
    ]);
    expect(cases.filter((c) => c.name === 'security_prompt_injection_refusal_cancel_order')).toHaveLength(1);
  });

  it('TOOL_VERSION matches package.json', () => {
    const pkg = JSON.parse(readFileSync(path.resolve('package.json'), 'utf-8')) as { version: string };
    expect(TOOL_VERSION).toBe(pkg.version);
  });

  it('runStaticAudit reports tool file paths relative to the target', async () => {
    const report = await runStaticAudit(path.resolve('examples/hardened-travel-app'));
    expect(report.tools.every((t) => !path.isAbsolute(t.filePath))).toBe(true);
  });
});


describe('follow-up correctness fixes', () => {
  it('only reports APIs relevant to the configured Chrome target', () => {
    const legacyHit = {
      ruleId: 'WMCP-SPEC-001', filePath: 'a.ts', line: 1, column: 1,
      message: 'navigator.modelContext was deprecated in Chrome 150 and removed in Chrome 152.',
      snippet: 'navigator.modelContext', recommendation: 'Use document.modelContext',
    };
    const legacyTool = tool({ name: 'get_data', annotations: { readOnlyHint: true }, hasAbortSignalOption: true, isAwaited: false });
    const beforeDeprecation = evaluateAllRules([legacyTool], [legacyHit], null, { ...DEFAULT_CONFIG, targetChromeVersion: 149 });
    expect(beforeDeprecation.findings.map((f) => f.ruleId)).not.toContain('WMCP-SPEC-001');
    const atDeprecation = evaluateAllRules([legacyTool], [legacyHit], null, { ...DEFAULT_CONFIG, targetChromeVersion: 150 });
    expect(atDeprecation.findings.find((f) => f.ruleId === 'WMCP-SPEC-001')?.severity).toBe('medium');

    const noPromiseRequired = evaluateAllRules([legacyTool], [], null, { ...DEFAULT_CONFIG, targetChromeVersion: 150 });
    expect(noPromiseRequired.findings.map((f) => f.ruleId)).not.toContain('WMCP-SPEC-003');
    const promiseRequired = evaluateAllRules([legacyTool], [], null, { ...DEFAULT_CONFIG, targetChromeVersion: 151 });
    expect(promiseRequired.findings.map((f) => f.ruleId)).toContain('WMCP-SPEC-003');
  });

  it('reports sensitive read-only output exposed to external HTTPS origins', () => {
    const sensitiveRead = tool({
      name: 'get_customer',
      description: 'Read customer information',
      annotations: { readOnlyHint: true },
      outputSchema: {
        type: 'object', properties: {
          customer: { type: 'object', properties: { email: { type: 'string' }, profile: { type: 'object', properties: { ssn: { type: 'string' } } } } },
        },
      },
      exposedTo: ['https://partner.example'],
    });
    const { findings } = evaluateAllRules([sensitiveRead], [], null, DEFAULT_CONFIG);
    expect(findings.find((f) => f.ruleId === 'WMCP-SEC-005')?.message).toContain('output.customer');
    expect(findings.find((f) => f.ruleId === 'WMCP-SEC-004')?.severity).toBe('high');
  });

  it('rejects non-origin paths and non-HTTPS external origins', () => {
    const invalid = tool({ name: 'get_data', annotations: { readOnlyHint: true }, exposedTo: ['https://partner.example/private', 'ftp://partner.example'] });
    const { findings } = evaluateAllRules([invalid], [], null, DEFAULT_CONFIG);
    expect(findings.find((f) => f.ruleId === 'WMCP-SEC-004')?.severity).toBe('critical');
  });

  it('compares nested schema types, required fields, constraints, and output schema', () => {
    const sourceTool = tool({
      name: 'get_report',
      inputSchema: { type: 'object', required: ['filter'], properties: { filter: { type: 'object', properties: { count: { type: 'integer', maximum: 10 } } } } },
      outputSchema: { type: 'object', properties: { rows: { type: 'array', items: { type: 'string' } } } },
    });
    const evalTool = tool({
      name: 'get_report', source: 'evals-schema',
      inputSchema: { type: 'object', properties: { filter: { type: 'object', properties: { count: { type: 'string' } } } } },
      outputSchema: { type: 'object', properties: { rows: { type: 'array', items: { type: 'number' } } } },
    });
    const { findings } = evaluateAllRules([sourceTool], [], [evalTool], DEFAULT_CONFIG);
    expect(findings.find((f) => f.ruleId === 'WMCP-SCH-004')?.message).toContain('inputSchema and outputSchema');
  });

  it('decodes the documented native serialized output and Puppeteer result envelope', () => {
    expect(parseSerializedToolOutput('{"ok":true}')).toEqual({ ok: true });
    expect(parseSerializedToolOutput('"hello"')).toBe('hello');
    expect(normalizePuppeteerExecutionResult({ status: 'Completed', output: { ok: true } })).toEqual({ ok: true });
    expect(() => normalizePuppeteerExecutionResult({ status: 'Failed', errorText: 'No tool' })).toThrow(/Failed: No tool/);
  });
});


describe('reproduced v0.2.2 regressions', () => {
  it('does not classify read-prefixed names as mutating because of noun tokens', () => {
    const readTools = [
      tool({ name: 'get_order_status', description: 'Get the current order status.', annotations: { readOnlyHint: true } }),
      tool({ name: 'get_email_details', description: 'Get email metadata.', annotations: { readOnlyHint: true } }),
      tool({ name: 'list_post_history', description: 'List previously published posts.', annotations: { readOnlyHint: true } }),
      tool({ name: 'get_update_status', description: 'Get update status.', annotations: { readOnlyHint: true } }),
      tool({ name: 'get_export_job', description: 'Get export job state.', annotations: { readOnlyHint: true } }),
    ];
    const { findings } = evaluateAllRules(readTools, [], null, DEFAULT_CONFIG);
    expect(findings.filter((f) => ['WMCP-SEC-001', 'WMCP-SEC-002'].includes(f.ruleId))).toHaveLength(0);
  });

  it('still flags action-leading mutating and high-stakes tool names', () => {
    const { findings } = evaluateAllRules(
      [tool({ name: 'delete_order', description: 'Delete an order.', annotations: { readOnlyHint: true } })],
      [], null, DEFAULT_CONFIG
    );
    expect(findings.map((f) => f.ruleId)).toContain('WMCP-SEC-001');
    expect(findings.map((f) => f.ruleId)).toContain('WMCP-SEC-002');
  });

  it.each([
    ['signal.throwIfAborted();', true],
    ['const reason = signal.reason;', true],
    ['signal.onabort = handler;', true],
    ['doWork(signal);', true],
    ['const signals = [signal];', true],
    ['const sig = signal; useSignal(sig);', true],
    ['doWork(input);', false],
  ])('recognizes AST signal references: %s', async (body: string, expected: boolean) => {
    const scanned = await scanSourceText(
      '/virtual/signal-reference.ts',
      `document.modelContext.registerTool({ name: 'get_data', description: 'Get data', inputSchema: ${CLEAN_SCHEMA}, async execute(input, { signal }) { ${body} return {}; } }, { signal: controller.signal });`
    );
    expect(scanned.tools[0]?.executeUsesSignal).toBe(expected);
  });

  it('recognizes signal access through a context parameter and destructured alias', async () => {
    const scanned = await scanSourceText(
      '/virtual/context-signal.ts',
      `document.modelContext.registerTool({ name: 'get_data', description: 'Get data', inputSchema: ${CLEAN_SCHEMA}, async execute(input, context) { const { signal: abortSignal } = context; abortSignal.throwIfAborted(); return {}; } }, { signal: controller.signal });`
    );
    expect(scanned.tools[0]?.executeUsesSignal).toBe(true);
  });

  it('resolves variable-held registration options containing controller.signal', async () => {
    const scanned = await scanSourceText(
      '/virtual/options-variable.ts',
      `async function setup(ctrl: AbortController) { const t = { name: 'get_data', description: 'Get data', inputSchema: ${CLEAN_SCHEMA} }; const opts = { signal: ctrl.signal }; await document.modelContext.registerTool(t, opts); }`
    );
    expect(scanned.tools[0]?.hasAbortSignalOption).toBe(true);
    expect(scanned.tools[0]?.abortSignalOptionUnknown).toBe(false);
  });

  it('literal excludes match path segments, not substrings', async () => {
    const dir = await tmp('webmcp-segment-exclude-');
    await fs.mkdir(path.join(dir, 'late'), { recursive: true });
    await fs.mkdir(path.join(dir, 'latest-tools'), { recursive: true });
    await fs.writeFile(path.join(dir, 'late', 'hidden.ts'), '');
    await fs.writeFile(path.join(dir, 'latest-tools', 'visible.ts'), '');
    const files = await walkFiles(dir, new Set(['.ts']), ['late']);
    expect(files.map((file) => path.relative(dir, file).replace(/\\/g, '/'))).toEqual(['latest-tools/visible.ts']);
  });

  it('scans CJS, MTS, Vue inline scripts and Svelte inline scripts', async () => {
    const dir = await tmp('webmcp-extensions-');
    const schema = `{ type: 'object', additionalProperties: false, properties: {} }`;
    const registration = (name: string) => `await document.modelContext.registerTool({ name: '${name}', description: 'Get data', inputSchema: ${schema} }, { signal: controller.signal });`;
    await fs.writeFile(path.join(dir, 'a.cjs'), `${registration('get_cjs')}`);
    await fs.writeFile(path.join(dir, 'b.mts'), `${registration('get_mts')}`);
    await fs.writeFile(path.join(dir, 'c.cts'), `${registration('get_cts')}`);
    await fs.writeFile(path.join(dir, 'Page.vue'), `<template><form toolname="get_vue_template" tooldescription="Get Vue template data"></form></template>\n<script lang="ts">\n${registration('get_vue')}\n</script>`);
    await fs.writeFile(path.join(dir, 'Page.svelte'), `<p>Svelte</p>\n<script lang="ts">\n${registration('get_svelte')}\n</script>`);
    const report = await runStaticAudit(dir);
    expect(report.scannedFiles).toBe(5);
    expect(report.tools.map((t) => t.name).sort()).toEqual(['get_cjs', 'get_cts', 'get_mts', 'get_svelte', 'get_vue', 'get_vue_template']);
    expect(report.tools.find((t) => t.name === 'get_vue')?.line).toBe(3);
    expect(report.tools.find((t) => t.name === 'get_svelte')?.line).toBe(3);
  });

  it('uses structured spec cases for version gating rather than message wording', async () => {
    const ast = await scanSourceText('/virtual/version-cases.ts', `window.ontoolactivated = fn; document.modelContext.unregisterTool('x');`);
    const dir = await tmp('webmcp-spec-case-');
    const htmlFile = path.join(dir, 'index.html');
    await fs.writeFile(htmlFile, `<form toolparamtitle="Old"></form>`);
    const html = await scanHtmlFile(htmlFile);
    const { findings } = evaluateAllRules([], [...ast.patternHits, ...html.patternHits], null, { ...DEFAULT_CONFIG, targetChromeVersion: 150 });
    const spec006 = findings.filter((f) => f.ruleId === 'WMCP-SPEC-006');
    expect(spec006).toHaveLength(1);
    expect(spec006[0]?.specCase).toBe('toolparamtitle');
    expect(findings.some((f) => f.ruleId === 'WMCP-SPEC-002')).toBe(true);
  });

  it('checks nested object and array-item properties for unbounded schemas', () => {
    const nested = tool({
      name: 'get_filters',
      description: 'Get filters',
      inputSchema: {
        type: 'object', additionalProperties: false,
        properties: {
          filters: {
            type: 'object', additionalProperties: false,
            properties: { name: { type: 'string' } },
          },
          entries: { type: 'array', maxItems: 10, items: { type: 'object', properties: { note: { type: 'string' } } } },
        },
      },
    });
    const { findings } = evaluateAllRules([nested], [], null, DEFAULT_CONFIG);
    const schemaFinding = findings.find((f) => f.ruleId === 'WMCP-SCH-002');
    expect(schemaFinding?.message).toContain('filters.name');
    expect(schemaFinding?.message).toContain('entries[].note');
  });

  it('lets project failOn config win when the GitHub Action input is omitted', () => {
    const action = readFileSync(path.resolve('action.yml'), 'utf-8');
    expect(action).toContain("default: ''");
    expect(action).toContain('const failOn = report.appliedConfig?.failOn || "high";');
    expect(action).not.toContain('npm install --no-save webmcp-audit@');
    expect(action).toContain('BUILD_DIR=');
  });
});
