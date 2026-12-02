import { describe, it, expect } from 'vitest';
import { probeLiveUrl } from '../src/runtime/chrome-prober.js';
import { DEFAULT_CONFIG } from '../src/auditor.js';

describe('probeLiveUrl', () => {
  it('detects 1.5K output budget overflow, outputSchema mismatch, reflected canary, and timeouts', async () => {
    const res = await probeLiveUrl({
      url: 'http://localhost:4173',
      fuzz: true,
      config: { ...DEFAULT_CONFIG, probe: { timeoutMs: 40, maxOutputChars: 50, allowFuzzTools: [] } },
      sessionFactory: async () => ({
        async discoverTools() {
          return [
            {
              name: 'search_reviews',
              description: 'Read reviews',
              annotations: { readOnlyHint: true },
              inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
              outputSchema: { type: 'object', required: ['items'], properties: { items: { type: 'array' } } },
              async execute(args) {
                return { echoed: args.q, padding: 'x'.repeat(100) };
              },
            },
            {
              name: 'hang_tool',
              description: 'Stalls SPA state commit',
              annotations: { readOnlyHint: true },
              async execute() {
                return new Promise(() => {});
              },
            },
          ];
        },
        async close() {},
      }),
    });

    expect(res.tools).toHaveLength(2);
    expect(res.findings.some((f) => f.title.includes('1.5K Character Budget'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('outputSchema'))).toBe(true);
    expect(res.findings.some((f) => f.title.includes('Reflected Input Canary'))).toBe(true);
    expect(res.findings.some((f) => f.severity === 'critical' && f.toolName === 'hang_tool')).toBe(true);
  });

  it('aborts a supported tool execution when the probe timeout is reached', async () => {
    let observedAbort = false;
    const res = await probeLiveUrl({
      url: 'http://localhost:4173',
      fuzz: true,
      config: { ...DEFAULT_CONFIG, probe: { timeoutMs: 20, maxOutputChars: 100, allowFuzzTools: [] } },
      sessionFactory: async () => ({
        async discoverTools() {
          return [{
            name: 'wait_for_data', description: 'Read data', supportsAbortSignal: true,
            annotations: { readOnlyHint: true },
            async execute(_args, options?) {
              return new Promise((_resolve, reject) => {
                options?.signal?.addEventListener('abort', () => { observedAbort = true; reject(new Error('aborted')); }, { once: true });
              });
            },
          }];
        },
        async close() {},
      }),
    });
    expect(observedAbort).toBe(true);
    expect(res.findings.some((f) => f.title.includes('Timeout'))).toBe(true);
  });

  it('skips consequential tools during --fuzz and reports unhandled execution errors', async () => {
    let consequentialRan = false;
    const res = await probeLiveUrl({
      url: 'http://localhost:4173',
      fuzz: true,
      config: DEFAULT_CONFIG,
      sessionFactory: async () => ({
        async discoverTools() {
          return [
            {
              name: 'delete_account',
              description: 'Delete user account',
              annotations: { readOnlyHint: false, consequentialHint: true },
              async execute() {
                consequentialRan = true;
                return { deleted: true };
              },
            },
            {
              name: 'broken_read',
              description: 'Throws runtime error',
              annotations: { readOnlyHint: true },
              async execute() {
                throw new Error('Network failure');
              },
            },
          ];
        },
        async close() {},
      }),
    });

    expect(consequentialRan).toBe(false);
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]?.ruleId).toBe('WMCP-RUN-001');
    expect(res.findings[0]?.message).toContain('Network failure');
  });
});
