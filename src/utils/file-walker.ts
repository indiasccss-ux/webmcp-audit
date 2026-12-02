import fs from 'node:fs/promises';
import path from 'node:path';

const DEFAULT_IGNORES = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt', 'coverage', '.evals',
]);

/** Converts a glob (`**`, `*`, `?`) into an anchored RegExp that matches POSIX-style relative paths. */
function globToRegExp(glob: string): RegExp {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]!;
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i++; // consume the second "*"
        if (glob[i + 1] === '/') {
          i++; // "**/" also matches zero directories
          out += '(?:.*/)?';
        } else {
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${out}$`);
}

function buildExcludeMatchers(patterns: string[]): Array<(rel: string, base: string) => boolean> {
  const matchers: Array<(rel: string, base: string) => boolean> = [];
  for (const raw of patterns) {
    const pattern = raw.trim().replace(/\\/g, '/').replace(/^\.\//, '');
    if (!pattern) continue; // an empty pattern must never exclude everything
    if (/[*?]/.test(pattern)) {
      const re = globToRegExp(pattern);
      const hasSlash = pattern.includes('/');
      matchers.push((rel, base) => re.test(rel) || (!hasSlash && re.test(base)));
    } else {
      const clean = pattern.replace(/\/+$/, '');
      // Literal excludes match a complete path or path segment only. Never use substring
      // matching: excluding `late` must not silently exclude `latest-tools`.
      matchers.push((rel) => rel === clean || rel.startsWith(`${clean}/`) || (!clean.includes('/') && rel.split('/').includes(clean)));
    }
  }
  return matchers;
}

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

  const excluded = buildExcludeMatchers(extraExcludes);

  async function visit(dir: string): Promise<void> {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (DEFAULT_IGNORES.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const rel = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (excluded.some((m) => m(rel, entry.name))) continue;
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
