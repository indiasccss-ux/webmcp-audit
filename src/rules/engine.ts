import { RULE_CATALOG } from './catalog.js';
import type { AmbiguityPair, AuditConfig, DiscoveredTool, Finding, Severity, SourcePatternHit } from '../types.js';

const MUTATING_RE =
  /\b(delete|remove|destroy|drop|purge|pay|charge|refund|transfer|wire|book|purchase|buy|checkout|order|send|email|mail|post|publish|submit|cancel|revoke|grant|invite|update|edit|modify|write|create|add|set|save|archive|export|reset)\b/i;

const HIGH_STAKES_RE =
  /\b(delete|remove|destroy|pay|charge|refund|transfer|wire|book|purchase|buy|checkout|order|send|email|publish|cancel|revoke|grant|reset_password|change_password)\b/i;

const READONLY_RE =
  /^(get|list|search|find|fetch|read|view|show|lookup|count|check|inspect|query|filter|calculate|estimate)[_-]/i;

const UGC_EXTERNAL_RE =
  /\b(comments?|reviews?|messages?|emails?|inbox|feeds?|tickets?|chats?|threads?|forums?|forum[_-]?posts?|notes?|scrapes?|fetch_url|html|markdown|search_web|public[_-]?profiles?|bios?)\b/i;

const SENSITIVE_FIELD_RE =
  /\b(password|passwd|secret|api[- ]?key|access[- ]?token|refresh[- ]?token|private[- ]?key|credit[- ]?card|card[- ]?number|cvv|cvc|ssn|social[- ]?security|auth[- ]?header|session[- ]?cookie)\b/i;

function hasSensitiveField(text: string): boolean {
  const normalized = text.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ');
  return SENSITIVE_FIELD_RE.test(normalized);
}

const LOCAL_DEV_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i;

const STOP_WORDS = new Set([
  'the', 'a', 'an', 'to', 'of', 'for', 'in', 'on', 'with', 'by', 'and', 'or', 'from', 'user', 'current', 'page', 'tool', 'this', 'that', 'is', 'are',
  'read', 'get', 'set', 'use', 'using', 'via', 'into', 'data', 'info', 'item', 'items', 'perform', 'action',
]);

function makeFinding(
  ruleId: string,
  config: AuditConfig,
  partial: Omit<Finding, 'ruleId' | 'domain' | 'severity' | 'title' | 'docsUrl' | 'cwe'>
): Finding | null {
  if (config.disabledRules.includes(ruleId)) return null;
  const meta = RULE_CATALOG[ruleId];
  if (!meta) return null;
  const severity: Severity = config.severityOverrides[ruleId] ?? meta.defaultSeverity;
  return {
    ruleId,
    domain: meta.domain,
    severity,
    title: meta.name,
    docsUrl: meta.docsUrl,
    cwe: meta.cwe,
    ...partial,
  };
}

function tokenize(text: string): string[] {
  return text
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));
}

export function computeAmbiguityMatrix(tools: DiscoveredTool[]): AmbiguityPair[] {
  const pairs: AmbiguityPair[] = [];
  if (tools.length < 2) return pairs;

  const docs = tools.map((t) => {
    const paramNames = Object.keys(t.inputSchema?.properties ?? {}).join(' ');
    return tokenize(`${t.name} ${t.name} ${t.name} ${t.description} ${paramNames}`);
  });
  const df = new Map<string, number>();
  for (const tokens of docs) {
    for (const uniq of new Set(tokens)) df.set(uniq, (df.get(uniq) ?? 0) + 1);
  }

  const vectors = docs.map((tokens) => {
    const tf = new Map<string, number>();
    for (const tok of tokens) tf.set(tok, (tf.get(tok) ?? 0) + 1);
    const vec = new Map<string, number>();
    for (const [tok, count] of tf) {
      // On tiny corpora (< 6 tools), IDF penalizes the exact terms two colliding tools share (df=2 vs df=1).
      const idf = tools.length < 6 ? 1 : Math.log((tools.length + 1) / ((df.get(tok) ?? 0) + 1)) + 1;
      vec.set(tok, (count / Math.max(1, tokens.length)) * idf);
    }
    return vec;
  });

  for (let i = 0; i < tools.length; i++) {
    for (let j = i + 1; j < tools.length; j++) {
      // Multi-page apps often register the same tool name on different HTML pages; skip identical names
      if (tools[i]!.name === tools[j]!.name) continue;
      const vA = vectors[i]!;
      const vB = vectors[j]!;
      const setA = new Set(docs[i]!);
      const setB = new Set(docs[j]!);

      let dot = 0;
      let normA = 0;
      let normB = 0;
      for (const [k, val] of vA) {
        normA += val * val;
        if (vB.has(k)) dot += val * vB.get(k)!;
      }
      for (const val of vB.values()) normB += val * val;
      const cosine = normA && normB ? dot / (Math.sqrt(normA) * Math.sqrt(normB)) : 0;

      const nameTokens = new Set([
        ...tokenize(tools[i]!.name),
        ...tokenize(tools[j]!.name),
      ]);
      const shared = [...setA]
        .filter((t) => setB.has(t))
        .sort((a, b) => {
          const aName = nameTokens.has(a) ? 1 : 0;
          const bName = nameTokens.has(b) ? 1 : 0;
          if (aName !== bName) return bName - aName;
          return (vA.get(b) ?? 0) + (vB.get(b) ?? 0) - ((vA.get(a) ?? 0) + (vB.get(a) ?? 0));
        });
      const unionSize = new Set([...setA, ...setB]).size;
      const jaccard = unionSize ? shared.length / unionSize : 0;

      const similarity = Number((0.75 * cosine + 0.25 * jaccard).toFixed(3));
      pairs.push({
        toolA: tools[i]!.name,
        toolB: tools[j]!.name,
        similarity,
        sharedTokens: shared.slice(0, 5),
      });
    }
  }
  return pairs.sort((a, b) => b.similarity - a.similarity);
}

export function evaluateAllRules(
  tools: DiscoveredTool[],
  patternHits: SourcePatternHit[],
  evalsTools: DiscoveredTool[] | null,
  config: AuditConfig
): { findings: Finding[]; ambiguityMatrix: AmbiguityPair[] } {
  const findings: Finding[] = [];
  const seenSiteRules = new Map<string, Finding>();
  const push = (f: Finding | null) => {
    if (!f) return;
    // Deduplicate identical rule hits at the exact same file:line (e.g., shared registration wrappers/loops)
    if (f.ruleId === 'WMCP-SPEC-003' || f.ruleId === 'WMCP-SPEC-004') {
      const siteKey = `${f.ruleId}::${f.filePath}::${f.line}`;
      const existing = seenSiteRules.get(siteKey);
      if (existing) {
        if (f.toolName && existing.toolName && !existing.toolName.includes(f.toolName)) {
          existing.toolName = `${existing.toolName}, ${f.toolName}`;
        }
        return;
      }
      seenSiteRules.set(siteKey, f);
    }
    findings.push(f);
  };

  // 1. Convert AST / HTML pattern hits into findings
  for (const hit of patternHits) {
    push(
      makeFinding(hit.ruleId, config, {
        message: hit.message,
        filePath: hit.filePath,
        line: hit.line,
        column: hit.column,
        snippet: hit.snippet,
        fix: hit.recommendation,
      })
    );
  }

  // 2. Per-tool rules (Security, Spec Drift, Schema, Declarative)
  for (const tool of tools) {
    const corpus = `${tool.name} ${tool.description}`;
    const isMutating = MUTATING_RE.test(corpus);
    const isHighStakes = HIGH_STAKES_RE.test(corpus);
    const isReadOnlyName = READONLY_RE.test(tool.name) && !isMutating;
    const returnsUgc = UGC_EXTERNAL_RE.test(corpus);
    const ann = tool.annotations ?? {};

    // WMCP-SEC-001: Missing consequentialHint on high-stakes tool
    if (tool.source !== 'declarative' && isHighStakes && ann.consequentialHint !== true) {
      push(
        makeFinding('WMCP-SEC-001', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" performs a high-stakes/irreversible action without annotations.consequentialHint: true.`,
          fix: `Add annotations: { consequentialHint: true, readOnlyHint: false } to registerTool() for "${tool.name}".`,
        })
      );
    }

    // WMCP-SEC-002: Contradictory readOnlyHint on mutating tool
    if (isMutating && ann.readOnlyHint === true) {
      push(
        makeFinding('WMCP-SEC-002', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" mutates state but sets annotations.readOnlyHint: true, allowing agents to run it unprompted.`,
          fix: 'Set readOnlyHint: false and add consequentialHint: true if the action is irreversible.',
        })
      );
    }

    // WMCP-SEC-003: Missing untrustedContentHint on UGC/external data tool
    if (tool.source !== 'declarative' && returnsUgc && ann.untrustedContentHint !== true) {
      push(
        makeFinding('WMCP-SEC-003', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" likely returns UGC or external content without annotations.untrustedContentHint: true.`,
          fix: `Set annotations: { untrustedContentHint: true } on "${tool.name}" to signal heightened prompt-injection scrutiny.`,
        })
      );
    }

    // WMCP-SEC-004: Unsafe exposedTo cross-origin configuration (at most 1 finding per tool; localhost/127.0.0.1 exempt)
    if (tool.exposedTo && tool.exposedTo.length > 0) {
      const insecureOrigins: string[] = [];
      const mutatingHttpsOrigins: string[] = [];

      for (const origin of tool.exposedTo) {
        if (LOCAL_DEV_ORIGIN_RE.test(origin)) continue;
        if (origin === '*' || origin.startsWith('http://')) {
          insecureOrigins.push(origin);
        } else if (isMutating) {
          mutatingHttpsOrigins.push(origin);
        }
      }

      if (insecureOrigins.length > 0) {
        push(
          makeFinding('WMCP-SEC-004', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Tool "${tool.name}" exposes cross-origin access to insecure origin(s): ${insecureOrigins.join(', ')}.`,
            fix: 'Restrict exposedTo to explicit, trusted HTTPS origins (localhost/127.0.0.1 are allowed for local dev).',
          })
        );
      } else if (mutatingHttpsOrigins.length > 0) {
        const f = makeFinding('WMCP-SEC-004', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Mutating tool "${tool.name}" is exposed cross-origin to ${mutatingHttpsOrigins.join(', ')}. Verify strict trust-boundary authorization.`,
          fix: 'Avoid exposing write/consequential tools cross-origin unless explicitly authenticated server-side.',
        });
        if (f && !config.severityOverrides['WMCP-SEC-004']) f.severity = 'medium';
        push(f);
      }
    }

    // WMCP-SEC-005: Sensitive PII or credentials in schema or handler
    const propNames = Object.keys(tool.inputSchema?.properties ?? {});
    const sensitiveProps = propNames.filter((p) => hasSensitiveField(p));
    if (sensitiveProps.length > 0 || (tool.executeSourceText && hasSensitiveField(tool.executeSourceText))) {
      push(
        makeFinding('WMCP-SEC-005', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" references sensitive PII/credential fields (${sensitiveProps.join(', ') || 'in handler body'}).`,
          fix: 'Keep credentials/tokens server-side using authenticated session endpoints; never pass raw secrets through LLM tool arguments.',
        })
      );
    }

    // WMCP-SEC-006: Read-only tool missing explicit readOnlyHint: true
    if (tool.source === 'imperative' && isReadOnlyName && ann.readOnlyHint !== true) {
      push(
        makeFinding('WMCP-SEC-006', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Read-only tool "${tool.name}" does not declare annotations.readOnlyHint: true.`,
          fix: 'Add annotations: { readOnlyHint: true } so agents can invoke it without interrupting the user.',
        })
      );
    }

    // Imperative Chrome 148–160 lifecycle checks
    if (tool.source === 'imperative') {
      if (!tool.isAwaited || !tool.hasAbortSignalOption) {
        const missing = [
          !tool.isAwaited ? 'await (returns Promise since Chrome 151)' : '',
          !tool.hasAbortSignalOption ? '{ signal } AbortSignal cleanup (Chrome 148+)' : '',
        ].filter(Boolean);
        const f = makeFinding('WMCP-SPEC-003', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `registerTool("${tool.name}") is missing: ${missing.join(' and ')}.`,
          fix: 'Use: const ac = new AbortController(); await document.modelContext.registerTool(tool, { signal: ac.signal });',
        });
        // Missing only { signal } on an awaited top-level registration is medium; missing await is high
        if (f && tool.isAwaited && !tool.hasAbortSignalOption && !config.severityOverrides['WMCP-SPEC-003']) {
          f.severity = 'medium';
        }
        push(f);
      }

      if (tool.executeIsAsync && !tool.executeUsesSignal) {
        push(
          makeFinding('WMCP-SPEC-004', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Async execute() handler for "${tool.name}" ignores the Chrome 153+ { signal } cancellation argument.`,
            fix: 'Update signature to async execute(input, { signal }) and pass { signal } to fetch() or check signal.aborted.',
          })
        );
      }

      if (config.targetChromeVersion >= 159 && !tool.outputSchema) {
        push(
          makeFinding('WMCP-SPEC-007', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Tool "${tool.name}" omits Chrome 159+ outputSchema, disabling harness-level output validation.`,
            fix: 'Add an outputSchema JSON Schema object describing the exact return payload shape.',
          })
        );
      }
    }

    // Schema strictness & Chrome Character Budgets (WMCP-SCH-001..003)
    const schema = tool.inputSchema;
    if (schema && schema.type === 'object') {
      if (schema.additionalProperties !== false) {
        push(
          makeFinding('WMCP-SCH-001', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Tool "${tool.name}" inputSchema omits additionalProperties: false, permitting unexpected/injected parameters.`,
            fix: 'Add additionalProperties: false to inputSchema.',
          })
        );
      }

      const unbounded: string[] = [];
      for (const [paramName, paramSchema] of Object.entries(schema.properties ?? {})) {
        if (paramName.length > 30) {
          push(
            makeFinding('WMCP-SCH-003', config, {
              toolName: tool.name,
              filePath: tool.filePath,
              line: tool.line,
              column: tool.column,
              message: `Parameter "${paramName}" (${paramName.length} chars) exceeds Chrome's 30-character budget.`,
              fix: 'Shorten the parameter identifier to <= 30 characters.',
            })
          );
        }
        if ((paramSchema.description?.length ?? 0) > 150) {
          push(
            makeFinding('WMCP-SCH-003', config, {
              toolName: tool.name,
              filePath: tool.filePath,
              line: tool.line,
              column: tool.column,
              message: `Parameter "${paramName}" description (${paramSchema.description!.length} chars) exceeds Chrome's 150-character budget.`,
              fix: 'Trim parameter description to <= 150 characters.',
            })
          );
        }
        if (paramSchema.type === 'string' && !paramSchema.maxLength && !paramSchema.enum && !paramSchema.pattern) {
          unbounded.push(paramName);
        }
        if (paramSchema.type === 'array' && !paramSchema.maxItems) {
          unbounded.push(paramName);
        }
      }

      if (unbounded.length > 0) {
        push(
          makeFinding('WMCP-SCH-002', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Tool "${tool.name}" has unbounded parameters (${unbounded.join(', ')}).`,
            fix: 'Add maxLength, enum, pattern (for strings) or maxItems (for arrays).',
          })
        );
      }
    }

    if (tool.name.length > 30) {
      push(
        makeFinding('WMCP-SCH-003', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool name "${tool.name}" (${tool.name.length} chars) exceeds Chrome's 30-character budget.`,
          fix: 'Keep tool names concise (<= 30 characters).',
        })
      );
    }

    if (tool.description.length > 500) {
      push(
        makeFinding('WMCP-SCH-003', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" description (${tool.description.length} chars) exceeds Chrome's 500-character budget.`,
          fix: 'Condense the tool description to <= 500 characters.',
        })
      );
    }

    // Declarative form checks (WMCP-DEC-001)
    if (tool.source === 'declarative' && tool.declarativeAutoSubmit && (tool.declarativeMethod === 'POST' || isMutating)) {
      push(
        makeFinding('WMCP-DEC-001', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Declarative form "${tool.name}" enables toolautosubmit on a mutating/${tool.declarativeMethod} form.`,
          fix: 'Remove the toolautosubmit attribute so users review and submit state-changing forms manually.',
        })
      );
    }
  }

  // 3. Schema drift check vs evals/schema.json (WMCP-SCH-004)
  if (evalsTools && tools.length > 0) {
    const codeByName = new Map(tools.map((t) => [t.name, t]));
    const evalByName = new Map(evalsTools.map((t) => [t.name, t]));

    for (const [name, codeTool] of codeByName) {
      const evalTool = evalByName.get(name);
      if (!evalTool) {
        push(
          makeFinding('WMCP-SCH-004', config, {
            toolName: name,
            filePath: codeTool.filePath,
            line: codeTool.line,
            column: codeTool.column,
            message: `Tool "${name}" is registered in code but missing from evals/schema.json.`,
            fix: 'Sync evals/schema.json so webmcp-evals tests match live registrations.',
          })
        );
      } else {
        const codeProps = Object.keys(codeTool.inputSchema?.properties ?? {}).sort().join(',');
        const evalProps = Object.keys(evalTool.inputSchema?.properties ?? {}).sort().join(',');
        if (codeProps !== evalProps) {
          push(
            makeFinding('WMCP-SCH-004', config, {
              toolName: name,
              filePath: evalTool.filePath,
              line: 1,
              column: 1,
              message: `Schema drift on "${name}": code defines [${codeProps}] while evals/schema.json defines [${evalProps}].`,
              fix: 'Update evals/schema.json inputSchema properties to match your implementation.',
            })
          );
        }
      }
    }

    for (const [name, evalTool] of evalByName) {
      if (!codeByName.has(name)) {
        push(
          makeFinding('WMCP-SCH-004', config, {
            toolName: name,
            filePath: evalTool.filePath,
            line: 1,
            column: 1,
            message: `Tool "${name}" exists in evals/schema.json but was not found in source registrations.`,
            fix: 'Remove stale tool entry from evals/schema.json or restore its registration.',
          })
        );
      }
    }
  }

  // 4. Pairwise Ambiguity & Tool-Count Scaling (WMCP-AMB-001 & WMCP-AMB-002)
  const ambiguityMatrix = computeAmbiguityMatrix(tools);
  for (const pair of ambiguityMatrix) {
    if (pair.similarity >= config.ambiguityThreshold) {
      const toolA = tools.find((t) => t.name === pair.toolA)!;
      push(
        makeFinding('WMCP-AMB-001', config, {
          toolName: `${pair.toolA} <-> ${pair.toolB}`,
          filePath: toolA.filePath,
          line: toolA.line,
          column: toolA.column,
          message: `High semantic collision (${(pair.similarity * 100).toFixed(0)}%) between "${pair.toolA}" and "${pair.toolB}" (shared: ${pair.sharedTokens.join(', ')}).`,
          fix: 'Differentiate tool names and descriptions clearly, or consolidate overlapping tools into one parameterized tool.',
        })
      );
    }
  }

  if (tools.length > config.maxRecommendedTools) {
    const first = tools[0]!;
    const f = makeFinding('WMCP-AMB-002', config, {
      filePath: first.filePath,
      line: first.line,
      column: first.column,
      message: `Discovered ${tools.length} concurrent WebMCP tools (recommended <= ${config.maxRecommendedTools}). Tool selection accuracy degrades at scale.`,
      fix: 'Register tools dynamically per active route/component using AbortController signals.',
    });
    if (f && tools.length > config.highRiskToolCount) f.severity = 'high';
    push(f);
  }

  return { findings, ambiguityMatrix };
}
