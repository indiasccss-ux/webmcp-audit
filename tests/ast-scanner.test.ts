import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { scanSourceFile } from '../src/scanners/ast-scanner.js';

const tmpDirs: string[] = [];
afterEach(async () => {
  while (tmpDirs.length) await fs.rm(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('ast-scanner cross-file and spread resolution', () => {
  it('resolves imported inputSchema, spread annotations, and as const declarations', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-ast-'));
    tmpDirs.push(dir);

    await fs.writeFile(
      path.join(dir, 'schemas.ts'),
      `export const BASE_ANN = { readOnlyHint: false } as const;
       export const BOOK_SCHEMA = {
         type: 'object',
         additionalProperties: false,
         properties: { flightId: { type: 'string', maxLength: 32 } },
         required: ['flightId']
       } as const;`
    );

    const mainFile = path.join(dir, 'register.ts');
    await fs.writeFile(
      mainFile,
      `import { BASE_ANN, BOOK_SCHEMA } from './schemas.js';
       const ANN = { ...BASE_ANN, consequentialHint: true };
       export async function init(ac: AbortController) {
         await (document as any).modelContext.registerTool({
           name: 'book_flight',
           description: 'Book a flight',
           annotations: ANN,
           inputSchema: BOOK_SCHEMA,
           async execute(input: any, { signal }: { signal: AbortSignal }) {
             return { ok: true, signal: signal.aborted };
           }
         }, { signal: ac.signal });
       }`
    );

    const res = await scanSourceFile(mainFile);
    expect(res.tools).toHaveLength(1);
    expect(res.tools[0]?.annotations).toEqual({ readOnlyHint: false, consequentialHint: true });
    expect(res.tools[0]?.inputSchema?.additionalProperties).toBe(false);
    expect(res.tools[0]?.hasAbortSignalOption).toBe(true);
    expect(res.tools[0]?.executeUsesSignal).toBe(true);
  });

  it('resolves barrel re-exports (export * and export { X as Y })', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'webmcp-barrel-'));
    tmpDirs.push(dir);

    await fs.writeFile(
      path.join(dir, 'raw.ts'),
      `export const RAW_SCHEMA = {
         type: 'object',
         additionalProperties: false,
         properties: { id: { type: 'string', maxLength: 16 } },
         required: ['id']
       } as const;`
    );
    await fs.writeFile(
      path.join(dir, 'index.ts'),
      `export { RAW_SCHEMA as ID_SCHEMA } from './raw.js';`
    );
    const consumer = path.join(dir, 'app.ts');
    await fs.writeFile(
      consumer,
      `import { ID_SCHEMA } from './index.js';
       export async function reg(ac: AbortController) {
         await (document as any).modelContext.registerTool({
           name: 'get_item',
           description: 'Get item by ID',
           annotations: { readOnlyHint: true },
           inputSchema: ID_SCHEMA,
           async execute(_i: any, { signal }: { signal: AbortSignal }) { return { ok: !signal.aborted }; }
         }, { signal: ac.signal });
       }`
    );

    const res = await scanSourceFile(consumer);
    expect(res.tools).toHaveLength(1);
    expect(res.tools[0]?.inputSchema?.additionalProperties).toBe(false);
    expect(res.tools[0]?.inputSchema?.required).toEqual(['id']);
  });
});
