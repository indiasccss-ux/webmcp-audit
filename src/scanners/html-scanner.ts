import fs from 'node:fs/promises';
import ts from 'typescript';
import { scanSourceText } from './ast-scanner.js';
import type { DiscoveredTool, JsonSchemaObject, SourcePatternHit } from '../types.js';

export interface HtmlScanResult {
  tools: DiscoveredTool[];
  patternHits: SourcePatternHit[];
}

interface ParsedTag {
  name: string;
  isClosing: boolean;
  isSelfClosing: boolean;
  attrs: Map<string, string | true>;
  startOffset: number;
  endOffset: number;
  raw: string;
}

function lineAt(content: string, index: number): number {
  return content.slice(0, index).split('\n').length;
}

function tokenizeHtmlTags(html: string): ParsedTag[] {
  const tags: ParsedTag[] = [];
  let i = 0;

  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt === -1) break;

    // Skip HTML comments
    if (html.startsWith('<!--', lt)) {
      const endComment = html.indexOf('-->', lt + 4);
      i = endComment === -1 ? html.length : endComment + 3;
      continue;
    }

    let pos = lt + 1;
    let isClosing = false;
    if (html[pos] === '/') {
      isClosing = true;
      pos++;
    }

    const nameStart = pos;
    while (pos < html.length && /[a-zA-Z0-9:-]/.test(html[pos] ?? '')) pos++;
    const tagName = html.slice(nameStart, pos).toLowerCase();
    if (!tagName) {
      i = lt + 1;
      continue;
    }

    const attrs = new Map<string, string | true>();
    let quote: '"' | "'" | null = null;
    let isSelfClosing = false;

    while (pos < html.length) {
      const ch = html[pos]!;
      if (quote) {
        if (ch === quote) quote = null;
        pos++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        pos++;
        continue;
      }
      if (ch === '>') {
        if (html[pos - 1] === '/') isSelfClosing = true;
        pos++;
        break;
      }
      if (/\s/.test(ch)) {
        pos++;
        continue;
      }

      // Read attribute name
      const attrStart = pos;
      while (pos < html.length && !/[\s=/>"']/.test(html[pos] ?? '')) pos++;
      const attrName = html.slice(attrStart, pos).toLowerCase();
      if (!attrName) {
        pos++;
        continue;
      }

      while (pos < html.length && /\s/.test(html[pos] ?? '')) pos++;
      if (html[pos] === '=') {
        pos++;
        while (pos < html.length && /\s/.test(html[pos] ?? '')) pos++;
        const q = html[pos];
        if (q === '"' || q === "'") {
          pos++;
          const valStart = pos;
          while (pos < html.length && html[pos] !== q) pos++;
          attrs.set(attrName, html.slice(valStart, pos));
          if (html[pos] === q) pos++;
        } else {
          const valStart = pos;
          while (pos < html.length && !/[\s>]/.test(html[pos] ?? '')) pos++;
          attrs.set(attrName, html.slice(valStart, pos));
        }
      } else {
        attrs.set(attrName, true);
      }
    }

    tags.push({
      name: tagName,
      isClosing,
      isSelfClosing,
      attrs,
      startOffset: lt,
      endOffset: pos,
      raw: html.slice(lt, pos),
    });
    i = pos;

    // <script>/<style> bodies are raw text: "<form toolname=...>" inside a JS string or "a < b" must not become tags.
    if (!isClosing && !isSelfClosing && (tagName === 'script' || tagName === 'style')) {
      const closeRe = new RegExp(`</${tagName}\\s*>`, 'i');
      const rest = html.slice(pos);
      const m = closeRe.exec(rest);
      i = m ? pos + m.index : html.length;
    }
  }

  return tags;
}

function getStrAttr(tag: ParsedTag, key: string): string | undefined {
  const v = tag.attrs.get(key);
  return typeof v === 'string' ? v : undefined;
}

export async function scanHtmlFile(filePath: string): Promise<HtmlScanResult> {
  const html = await fs.readFile(filePath, 'utf-8');
  return scanHtmlText(filePath, html);
}

/** Scan an HTML source string while retaining the caller's source path for findings. */
export async function scanHtmlText(filePath: string, html: string): Promise<HtmlScanResult> {
  const tags = tokenizeHtmlTags(html);
  const tools: DiscoveredTool[] = [];
  const patternHits: SourcePatternHit[] = [];

  for (let idx = 0; idx < tags.length; idx++) {
    const tag = tags[idx]!;
    if (tag.isClosing) continue;

    // 1. Deprecated toolparamtitle attribute (Chrome 148+)
    if (tag.attrs.has('toolparamtitle')) {
      patternHits.push({
        ruleId: 'WMCP-SPEC-006',
        specCase: 'toolparamtitle',
        filePath,
        line: lineAt(html, tag.startOffset),
        column: 1,
        message: 'HTML attribute "toolparamtitle" was removed in Chrome 148.',
        snippet: tag.raw.slice(0, 100),
        recommendation: 'Use standard <label> elements and toolparamdescription instead.',
      });
    }

    // 2. Cross-origin <iframe allow="...tools...">
    if (tag.name === 'iframe') {
      const allow = getStrAttr(tag, 'allow') ?? '';
      const src = getStrAttr(tag, 'src') ?? '';
      if (/\btools\b/i.test(allow) && (/^https?:\/\//i.test(src) || allow.includes('*'))) {
        patternHits.push({
          ruleId: 'WMCP-SEC-007',
          filePath,
          line: lineAt(html, tag.startOffset),
          column: 1,
          message: `Cross-origin iframe grants WebMCP tools permission (src="${src}", allow="${allow}").`,
          snippet: tag.raw.slice(0, 140),
          recommendation: 'Restrict allow="tools" strictly to vetted, same-trust-boundary origins or omit it.',
        });
      }
    }

    // 3. Declarative <form toolname="..."> (also supports tool-name / data-toolname / data-tool-name)
    const toolName =
      getStrAttr(tag, 'toolname') ??
      getStrAttr(tag, 'tool-name') ??
      getStrAttr(tag, 'data-toolname') ??
      getStrAttr(tag, 'data-tool-name');
    if (tag.name === 'form' && toolName) {
      const description =
        getStrAttr(tag, 'tooldescription') ??
        getStrAttr(tag, 'tool-description') ??
        getStrAttr(tag, 'data-tooldescription') ??
        getStrAttr(tag, 'data-tool-description') ??
        '';
      const method = (getStrAttr(tag, 'method') ?? 'GET').toUpperCase();
      const autoSubmit =
        tag.attrs.has('toolautosubmit') ||
        tag.attrs.has('tool-auto-submit') ||
        tag.attrs.has('data-tool-auto-submit');

      // Collect child tags until </form>
      const innerTags: ParsedTag[] = [];
      for (let j = idx + 1; j < tags.length; j++) {
        const inner = tags[j]!;
        if (inner.name === 'form' && inner.isClosing) break;
        innerTags.push(inner);
      }

      const labelTargets = new Set<string>();
      for (const t of innerTags) {
        if (t.name === 'label' && !t.isClosing) {
          const forId = getStrAttr(t, 'for');
          if (forId) labelTargets.add(forId);
        }
      }

      const properties: Record<string, JsonSchemaObject> = {};
      const required: string[] = [];
      const unlabeledInputs: string[] = [];

      let labelDepth = 0; // inside a wrapping <label> ... <input> ... </label>
      for (let k = 0; k < innerTags.length; k++) {
        const f = innerTags[k]!;
        if (f.name === 'label') {
          if (f.isClosing) labelDepth = Math.max(0, labelDepth - 1);
          else if (!f.isSelfClosing) labelDepth++;
          continue;
        }
        if (f.isClosing || (f.name !== 'input' && f.name !== 'select' && f.name !== 'textarea')) continue;
        const fType = f.name === 'input' ? (getStrAttr(f, 'type') ?? 'text').toLowerCase() : f.name;
        if (fType === 'submit' || fType === 'button' || fType === 'hidden' || fType === 'reset' || fType === 'image') continue;
        const fName = getStrAttr(f, 'name');
        if (!fName) continue;

        const paramDesc = getStrAttr(f, 'toolparamdescription') ?? getStrAttr(f, 'aria-label');
        const fId = getStrAttr(f, 'id');
        if (!paramDesc && labelDepth === 0 && (!fId || !labelTargets.has(fId))) {
          unlabeledInputs.push(fName);
        }

        const schema: JsonSchemaObject = {
          type: fType === 'number' || fType === 'range' ? 'number' : fType === 'checkbox' ? 'boolean' : 'string',
          description: paramDesc ?? '',
        };

        // Honor native HTML constraints so declarative forms aren't reported as "unbounded".
        const maxLen = Number(getStrAttr(f, 'maxlength'));
        if (Number.isFinite(maxLen) && getStrAttr(f, 'maxlength') !== undefined) schema.maxLength = maxLen;
        const minLen = Number(getStrAttr(f, 'minlength'));
        if (Number.isFinite(minLen) && getStrAttr(f, 'minlength') !== undefined) schema.minLength = minLen;
        const pattern = getStrAttr(f, 'pattern');
        if (pattern) schema.pattern = pattern;
        if (schema.type === 'number') {
          const min = getStrAttr(f, 'min');
          const max = getStrAttr(f, 'max');
          if (min !== undefined && Number.isFinite(Number(min))) schema.minimum = Number(min);
          if (max !== undefined && Number.isFinite(Number(max))) schema.maximum = Number(max);
        }
        if (f.name === 'select') {
          const values: string[] = [];
          for (let m = k + 1; m < innerTags.length; m++) {
            const o = innerTags[m]!;
            if (o.name === 'select' && o.isClosing) break;
            if (o.name === 'option' && !o.isClosing) values.push(getStrAttr(o, 'value') ?? '');
          }
          if (values.length > 0) schema.enum = values;
        }

        properties[fName] = schema;
        if (f.attrs.has('required')) required.push(fName);
      }

      tools.push({
        name: toolName,
        description,
        source: 'declarative',
        filePath,
        line: lineAt(html, tag.startOffset),
        column: 1,
        inputSchema: { type: 'object', properties, required, additionalProperties: false },
        declarativeAutoSubmit: autoSubmit,
        declarativeMethod: method,
        declarativeUnlabeledInputs: unlabeledInputs,
      });
    }
  }

  // 4. Scan inline <script> blocks inside HTML files for imperative registerTool() calls
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  const JS_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'text/jsx']);
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptRe.exec(html)) !== null) {
    const attrText = scriptMatch[1] ?? '';
    if (/(^|\s)src\s*=/i.test(attrText)) continue; // external script: nothing inline to parse
    const typeAttr = /(?:^|\s)type\s*=\s*["']?([^"'\s>]*)/i.exec(attrText)?.[1]?.toLowerCase() ?? '';
    if (!JS_TYPES.has(typeAttr)) continue; // JSON / importmap / templates are data, not code
    const body = scriptMatch[2] ?? '';
    if (!body.trim()) continue;
    const baseLine = lineAt(html, scriptMatch.index) - 1;
    const scriptRes = await scanSourceText(filePath, body, ts.ScriptKind.JS);
    for (const t of scriptRes.tools) {
      t.line += baseLine;
      tools.push(t);
    }
    for (const h of scriptRes.patternHits) {
      h.line += baseLine;
      patternHits.push(h);
    }
  }

  return { tools, patternHits };
}
