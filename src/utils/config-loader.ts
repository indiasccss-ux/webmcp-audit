import fs from 'node:fs/promises';
import path from 'node:path';
import type { AuditConfig } from '../types.js';

const CONFIG_FILENAMES = ['.webmcp-audit.json', 'webmcp-audit.config.json'];

export async function loadAuditConfigFile(
  targetDir: string,
  explicitPath?: string
): Promise<Partial<AuditConfig>> {
  const candidates = explicitPath
    ? [path.resolve(explicitPath)]
    : CONFIG_FILENAMES.map((name) => path.join(path.resolve(targetDir), name));

  for (const candidate of candidates) {
    try {
      const raw = await fs.readFile(candidate, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<AuditConfig>;
      if (parsed && typeof parsed === 'object') return parsed;
    } catch (err) {
      if (explicitPath) {
        throw new Error(`Failed to load config file at ${candidate}: ${(err as Error).message}`);
      }
    }
  }
  return {};
}
