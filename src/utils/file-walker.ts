import fs from 'node:fs/promises';
import path from 'node:path';

const DEFAULT_IGNORES = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt', 'coverage', '.evals',
]);

export async function walkFiles(
  rootDir: string,
  extensions: Set<string>,
  extraExcludes: string[] = []
): Promise<string[]> {
  const results: string[] = [];
  const stat = await fs.stat(rootDir);
  if (stat.isFile()) {
    return extensions.has(path.extname(rootDir).toLowerCase()) ? [rootDir] : [];
  }

  async function visit(dir: string): Promise<void> {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (DEFAULT_IGNORES.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const rel = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (extraExcludes.some((ex) => rel.includes(ex.replace(/\*\*/g, '').replace(/\*/g, '')))) {
        continue;
      }
      if (entry.isDirectory()) {
        await visit(fullPath);
      } else if (entry.isFile() && extensions.has(path.extname(entry.name).toLowerCase())) {
        results.push(fullPath);
      }
    }
  }

  await visit(rootDir);
  return results.sort();
}
