import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG, probeLiveUrl } from '../src/index.js';
import { evaluateAllRules } from '../src/rules/engine.js';
import { scanSourceText } from '../src/scanners/ast-scanner.js';
import { scanHtmlFile } from '../src/scanners/html-scanner.js';
import type { DiscoveredTool } from '../src/types.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('negative cases: clean code must not trigger false positives', () => {
  it('produces zero findings on clean imperative, HTML, and evals-synced tools', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-neg-'));
    tmpDirs.push(dir);

    // 1. Clean AST: document.modelContext, awaited, signal passed & used, outputSchema, explicit annotations, localhost exposedTo
    const astRes = await scanSourceText(
      path.join(dir, 'clean.ts'),
      `
      export async function registerClean(ac: AbortController) {
        const tools = await (document as any).modelContext.getTools();
        const names = tools.map((t: any) => t.name);
        console.log(names);

        await (document as any).modelContext.registerTool(
          {
            name: 'get_weather',
            description: 'Fetch weather forecast for a city.',
            annotations: { readOnlyHint: true },
            inputSchema: {
              type: 'object',
              additionalProperties: false,
              properties: {
                city: { type: 'string', maxLength: 64, description: 'City name' },
              },
              required: ['city'],
            },
            outputSchema: {
              type: 'object',
              additionalProperties: false,
              properties: { tempC: { type: 'number' } },
              required: ['tempC'],
            },
            async execute(_input: { city: string }, { signal }: { signal: AbortSignal }) {
              if (signal.aborted) throw new Error('Aborted');
              const el = { className: 'badge' };
              return { tempC: el.className ? 22 : 0 };
            },
          },
          { signal: ac.signal, exposedTo: ['http://localhost:3000', 'https://trusted.example'] }
        );

        await (document as any).modelContext.registerTool(
          {
            name: 'get_user_comments',
            description: 'Fetch recent user comments with untrustedContentHint.',
            annotations: { readOnlyHint: true, untrustedContentHint: true },
            inputSchema: {
              type: 'object',
              additionalProperties: false,
              properties: {
                limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max items' },
              },
            },
            outputSchema: {
              type: 'object',
              additionalProperties: false,
              properties: { comments: { type: 'array', maxItems: 50 } },
            },
            async execute(_input: { limit?: number }, { signal }: { signal: AbortSignal }) {
              return { comments: signal.aborted ? [] : ['Nice!'] };
            },
          },
          { signal: ac.signal }
        );
      }
      `
    );

    expect(astRes.patternHits).toHaveLength(0);

    // 2. Clean HTML: same-origin iframe, labeled GET form without toolautosubmit
    const htmlFile = path.join(dir, 'clean.html');
    await fs.writeFile(
      htmlFile,
      `<iframe src="/embed/widget.html" allow="tools"></iframe>
       <form toolname="filter_catalog" tooldescription="Filter catalog items by category" method="GET">
         <label for="cat">In Stock Only</label>
         <input id="cat" name="in_stock" type="checkbox" />
       </form>`
    );
    const htmlRes = await scanHtmlFile(htmlFile);
    expect(htmlRes.patternHits).toHaveLength(0);
    expect(htmlRes.tools[0]?.declarativeUnlabeledInputs).toEqual([]);

    // 3. Matching evals/schema.json -> zero WMCP-SCH-004 drift
    const allTools: DiscoveredTool[] = [...astRes.tools, ...htmlRes.tools];
    const evalsTools: DiscoveredTool[] = allTools.map((t) => ({
      ...t,
      source: 'evals-schema',
      filePath: 'evals/schema.json',
    }));

    const { findings } = evaluateAllRules(allTools, [], evalsTools, DEFAULT_CONFIG);
    expect(findings).toHaveLength(0);
  });

  it('produces zero runtime findings on a well-behaved live tool', async () => {
    const res = await probeLiveUrl({
      url: 'http://localhost:4173',
      fuzz: true,
      config: DEFAULT_CONFIG,
      sessionFactory: async () => ({
        async discoverTools() {
          return [
            {
              name: 'get_weather',
              description: 'Fetch weather forecast',
              annotations: { readOnlyHint: true },
              inputSchema: { type: 'object', additionalProperties: false, properties: { city: { type: 'string' } } },
              outputSchema: { type: 'object', additionalProperties: false, properties: { tempC: { type: 'number' } }, required: ['tempC'] },
              async execute() {
                return { tempC: 24 };
              },
            },
          ];
        },
        async close() {},
      }),
    });

    expect(res.findings).toHaveLength(0);
  });
});
