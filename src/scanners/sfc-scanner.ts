import fs from 'node:fs/promises';
import ts from 'typescript';
import { scanSourceText, type AstScanResult } from './ast-scanner.js';
import { scanHtmlText } from './html-scanner.js';

/**
 * Scan inline JavaScript/TypeScript in Vue and Svelte single-file components.
 * The non-script content is masked with spaces while retaining newlines, so TypeScript
 * source positions continue to point at the original component file and line numbers.
 * External `<script src="...">` blocks are not read here; the referenced source file is
 * scanned normally when it is inside the audit target and has a supported extension.
 */
export async function scanSfcFile(filePath: string): Promise<AstScanResult> {
  const source = await fs.readFile(filePath, 'utf-8');
  const result: AstScanResult = { tools: [], patternHits: [] };
  const scriptTag = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match: RegExpExecArray | null;

  while ((match = scriptTag.exec(source)) !== null) {
    const attrs = match[1] ?? '';
    const block = match[2] ?? '';
    const blockStart = match.index + match[0].indexOf('>') + 1;
    const blockEnd = blockStart + block.length;
    if (/\bsrc\s*=/.test(attrs)) continue;

    const langMatch = /\blang\s*=\s*(['"]?)([\w-]+)\1/i.exec(attrs);
    const lang = (langMatch?.[2] ?? '').toLowerCase();
    const kind = lang === 'tsx' ? ts.ScriptKind.TSX
      : lang === 'jsx' ? ts.ScriptKind.JSX
      : ['js', 'javascript', 'mjs', 'cjs'].includes(lang) ? ts.ScriptKind.JS
      : ts.ScriptKind.TS;

    const preservedPrefix = source.slice(0, blockStart).replace(/[^\r\n]/g, ' ');
    const positionedScript = `${preservedPrefix}${source.slice(blockStart, blockEnd)}`;
    const scanned = await scanSourceText(filePath, positionedScript, kind);
    result.tools.push(...scanned.tools);
    result.patternHits.push(...scanned.patternHits);
  }

  // Also inspect the component's template/markup for declarative WebMCP forms and iframe permissions.
  // The HTML tokenizer deliberately skips script/style bodies, which have already been handled above.
  const markupOnly = source.replace(/(<script\b[^>]*>)([\s\S]*?)(<\/script\s*>)/gi, (_all, open: string, body: string, close: string) =>
    `${open}${body.replace(/[^\r\n]/g, ' ')}${close}`
  );
  const markup = await scanHtmlText(filePath, markupOnly);
  result.tools.push(...markup.tools);
  result.patternHits.push(...markup.patternHits);
  return result;
}
