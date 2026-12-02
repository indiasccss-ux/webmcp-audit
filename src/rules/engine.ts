import { RULE_CATALOG } from './catalog.js';
import type { AmbiguityPair, AuditConfig, DiscoveredTool, Finding, Severity, SourcePatternHit } from '../types.js';

// Tool action heuristics normalize snake_case/camelCase names, then inspect only the leading
// action verb. Content heuristics (UGC/sensitive fields) may inspect the full normalized text.
const MUTATING_RE =
  /\b(delete|remove|destroy|drop|purge|pay|charge|refund|transfer|wire|book|purchase|buy|checkout|order|send|email|mail|post|publish|submit|cancel|revoke|grant|invite|update|edit|modify|write|create|add|set|save|archive|export|reset)\b/i;

const HIGH_STAKES_RE =
  /\b(delete|remove|destroy|pay|charge|refund|transfer|wire|book|purchase|buy|checkout|order|send|email|publish|cancel|revoke|grant|reset password|change password)\b/i;

const READONLY_VERBS = new Set([
  'get', 'list', 'search', 'find', 'fetch', 'read', 'view', 'show', 'lookup', 'count', 'check',
  'inspect', 'query', 'filter', 'calculate', 'estimate',
]);

const UGC_EXTERNAL_RE =
  /\b(comments?|reviews?|messages?|emails?|inbox|feeds?|tickets?|chats?|threads?|forums?|forum posts?|notes?|scrapes?|scraping|fetch url|html|markdown|search web|public profiles?|bios?)\b/i;

const SENSITIVE_FIELD_RE =
  /\b(password|passwd|secret|api[- ]?key|access[- ]?token|refresh[- ]?token|private[- ]?key|credit[- ]?card|card[- ]?number|cvv|cvc|ssn|social[- ]?security|auth[- ]?header|session[- ]?cookie|email|e[- ]?mail|phone|telephone|mobile[- ]?number|address|date[- ]?of[- ]?birth|birthdate|dob|personal[- ]?data)\b/i;
const SENSITIVE_CODE_RE =
  /\b(password|passwd|secret|api[- ]?key|access[- ]?token|refresh[- ]?token|private[- ]?key|credit[- ]?card|card[- ]?number|cvv|cvc|ssn|social[- ]?security|auth[- ]?header|session[- ]?cookie)\b/i;
const PRIVATE_DATA_DESCRIPTION_RE = /\b(private|personal|customer|user)\b.{0,40}\b(data|information|record|records|profile|account)\b/i;

/** Splits camelCase, turns "_" / "-" into spaces and collapses whitespace. */
function normalizeText(text: string): string {
  return text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Strips a trivial verb inflection ("removes" -> "remove", "booked" -> "book") from a single lowercase word. */
function stemVerb(word: string): string[] {
  const w = word.toLowerCase();
  const out = [w];
  if (w.endsWith('es')) out.push(w.slice(0, -2));
  if (w.endsWith('s')) out.push(w.slice(0, -1));
  if (w.endsWith('ed')) out.push(w.slice(0, -2), w.slice(0, -1));
  if (w.endsWith('ing')) out.push(w.slice(0, -3), `${w.slice(0, -3)}e`);
  return out;
}

/** Match only the leading action word of a tool name or description. Later tokens are nouns/qualifiers
 * (for example `order` in `get_order_status`) and must not turn a read operation into a mutation. */
function matchesLeadingAction(re: RegExp, name: string, description: string): boolean {
  const nameVerb = normalizeText(name).split(' ')[0] ?? '';
  const descriptionVerb = normalizeText(description).split(' ')[0] ?? '';
  return [nameVerb, descriptionVerb].some((word) =>
    word !== '' && stemVerb(word).some((candidate) => re.test(candidate))
  );
}

/** Match descriptive content anywhere; reserved for content classifiers, never action classification. */
function matchesToolText(re: RegExp, name: string, description: string): boolean {
  return re.test(normalizeText(name)) || re.test(normalizeText(description));
}

/** A leading read verb is authoritative for name-based heuristics. */
function startsWithReadOnlyVerb(name: string): boolean {
  const first = normalizeText(name).split(' ')[0]?.toLowerCase() ?? '';
  return READONLY_VERBS.has(first) || stemVerb(first).some((word) => READONLY_VERBS.has(word));
}

/** True if the tool's leading action suggests it changes state. Exported for the live prober's safety guard. */
export function looksMutating(name: string, description = ''): boolean {
  if (startsWithReadOnlyVerb(name)) return false;
  return matchesLeadingAction(MUTATING_RE, name, description);
}

/** True if the tool's leading action suggests a high-stakes / irreversible action. */
export function looksHighStakes(name: string, description = ''): boolean {
  if (startsWithReadOnlyVerb(name)) return false;
  return matchesLeadingAction(HIGH_STAKES_RE, name, description);
}

function hasSensitiveField(text: string): boolean {
  return SENSITIVE_FIELD_RE.test(normalizeText(text));
}

function hasSensitiveCodeReference(text: string): boolean {
  return SENSITIVE_CODE_RE.test(normalizeText(text));
}

type OriginAssessment = { kind: 'local' | 'secure' | 'insecure' | 'invalid'; normalized: string };

/** Validate an exposedTo entry as an origin, not an arbitrary URL or URL-like string. */
function assessExposedOrigin(raw: string): OriginAssessment {
  const value = raw.trim();
  if (!value || value.includes('*')) return { kind: 'invalid', normalized: value || '(empty)' };
  try {
    const url = new URL(value);
    const localHost = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
    const isOriginOnly = url.pathname === '/' && !url.search && !url.hash && !url.username && !url.password;
    if (!isOriginOnly || (url.protocol !== 'https:' && url.protocol !== 'http:') || /[?#]/.test(value)) {
      return { kind: 'invalid', normalized: value };
    }
    if (localHost) return { kind: 'local', normalized: url.origin };
    if (url.protocol !== 'https:') return { kind: 'insecure', normalized: value };
    return { kind: 'secure', normalized: url.origin };
  } catch {
    return { kind: 'invalid', normalized: value };
  }
}

function collectSensitiveSchemaFields(schema: import('../types.js').JsonSchemaObject | null | undefined, prefix = ''): string[] {
  if (!schema) return [];
  const hits: string[] = [];
  for (const [key, child] of Object.entries(schema.properties ?? {})) {
    const current = prefix ? `${prefix}.${key}` : key;
    if (hasSensitiveField(key)) hits.push(current);
    hits.push(...collectSensitiveSchemaFields(child, current));
  }
  if (schema.items) hits.push(...collectSensitiveSchemaFields(schema.items, `${prefix}[]`));
  for (const keyword of ['allOf', 'anyOf', 'oneOf'] as const) {
    const branches = schema[keyword];
    if (Array.isArray(branches)) {
      branches.forEach((branch, index) => {
        if (branch && typeof branch === 'object') {
          hits.push(...collectSensitiveSchemaFields(branch as import('../types.js').JsonSchemaObject, `${prefix}.${keyword}[${index}]`));
        }
      });
    }
  }
  return hits;
}

function stableSchemaValue(value: unknown): string {
  const canonicalize = (input: unknown, parentKey = ''): unknown => {
    if (Array.isArray(input)) {
      const items = input.map((item) => canonicalize(item));
      // These JSON Schema arrays are mathematical sets; their ordering does not change validation semantics.
      if (['required', 'type', 'enum', 'allOf', 'anyOf', 'oneOf'].includes(parentKey)) {
        return items.sort((a, b) => (JSON.stringify(a) ?? '').localeCompare(JSON.stringify(b) ?? ''));
      }
      return items; // tuple schemas and examples retain author order
    }
    if (input && typeof input === 'object') {
      return Object.fromEntries(
        Object.entries(input as Record<string, unknown>)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([key, child]) => [key, canonicalize(child, key)])
      );
    }
    return input;
  };
  return JSON.stringify(canonicalize(value ?? null));
}

/** A rule must only be evaluated when the configured browser version implements that API/behavior. */
function isFindingApplicableToTarget(finding: Finding, targetChromeVersion: number): boolean {
  switch (finding.ruleId) {
    case 'WMCP-SEC-001': return targetChromeVersion >= 154; // consequentialHint
    case 'WMCP-SEC-003': return targetChromeVersion >= 149; // untrustedContentHint
    case 'WMCP-SPEC-001': return targetChromeVersion >= 150; // deprecated in 150, removed in 152
    case 'WMCP-SPEC-002': return finding.specCase === 'unregister-tool' ? targetChromeVersion >= 148 : targetChromeVersion >= 147;
    case 'WMCP-SPEC-003': return targetChromeVersion >= 148; // registration signal option
    case 'WMCP-SPEC-004': return targetChromeVersion >= 153;
    case 'WMCP-SPEC-005': return targetChromeVersion >= 160;
    case 'WMCP-SPEC-006': return finding.specCase === 'toolparamtitle' ? targetChromeVersion >= 148 : targetChromeVersion >= 156;
    case 'WMCP-SPEC-007': return targetChromeVersion >= 159;
    default: return true;
  }
}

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
    if (!f || !isFindingApplicableToTarget(f, config.targetChromeVersion)) return;
    // Deduplicate identical rule hits at the exact same file:line (e.g., shared registration wrappers/loops)
    if (f.ruleId === 'WMCP-SPEC-003' || f.ruleId === 'WMCP-SPEC-004') {
      const siteKey = `${f.ruleId}::${f.filePath}::${f.line}`;
      const existing = seenSiteRules.get(siteKey);
      if (existing) {
        if (f.toolName && existing.toolName && !existing.toolName.split(', ').includes(f.toolName)) {
          existing.toolName = `${existing.toolName}, ${f.toolName}`;
        }
        return;
      }
      seenSiteRules.set(siteKey, f);
    }
    if (f.ruleId === 'WMCP-SPEC-001' && config.targetChromeVersion < 152 && !config.severityOverrides['WMCP-SPEC-001']) {
      f.severity = 'medium'; // deprecated but not yet removed in Chrome 150–151
    }
    findings.push(f);
  };

  // 1. Convert AST / HTML pattern hits into findings
  for (const hit of patternHits) {
    push(
      makeFinding(hit.ruleId, config, {
        message: hit.message,
        specCase: hit.specCase,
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
    const isMutating = looksMutating(tool.name, tool.description);
    const isHighStakes = looksHighStakes(tool.name, tool.description);
    const isReadOnlyName = startsWithReadOnlyVerb(tool.name);
    const returnsUgc = matchesToolText(UGC_EXTERNAL_RE, tool.name, tool.description);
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

    // WMCP-SEC-004: validate exposure entries and consider read-only data disclosure as well as writes.
    const inputSensitiveFields = collectSensitiveSchemaFields(tool.inputSchema);
    const outputSensitiveFields = collectSensitiveSchemaFields(tool.outputSchema);
    const handlerHasSensitiveFields = Boolean(tool.executeSourceText && hasSensitiveCodeReference(tool.executeSourceText));
    const descriptionIndicatesSensitiveData = PRIVATE_DATA_DESCRIPTION_RE.test(normalizeText(`${tool.name} ${tool.description}`));
    const exposesSensitiveData = inputSensitiveFields.length > 0 || outputSensitiveFields.length > 0 || handlerHasSensitiveFields || descriptionIndicatesSensitiveData;

    if (tool.exposedTo && tool.exposedTo.length > 0) {
      const invalidOrigins: string[] = [];
      const insecureOrigins: string[] = [];
      const secureExternalOrigins: string[] = [];

      for (const rawOrigin of tool.exposedTo) {
        const assessment = assessExposedOrigin(rawOrigin);
        if (assessment.kind === 'local') continue;
        if (assessment.kind === 'invalid') invalidOrigins.push(assessment.normalized);
        else if (assessment.kind === 'insecure') insecureOrigins.push(assessment.normalized);
        else secureExternalOrigins.push(assessment.normalized);
      }

      if (invalidOrigins.length > 0 || insecureOrigins.length > 0) {
        const problematic = [...invalidOrigins, ...insecureOrigins];
        const finding = makeFinding('WMCP-SEC-004', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" exposes cross-origin access to invalid or insecure origin(s): ${problematic.join(', ')}.`,
          fix: 'Use explicit HTTPS origins only. Entries must be origins (scheme + host + optional port), without paths, credentials, wildcards, query strings, or fragments. Localhost is allowed for local development.',
        });
        if (finding && !config.severityOverrides['WMCP-SEC-004']) finding.severity = 'critical';
        push(finding);
      } else if (secureExternalOrigins.length > 0 && (isMutating || exposesSensitiveData)) {
        const severity = exposesSensitiveData ? 'high' : 'medium';
        const finding = makeFinding('WMCP-SEC-004', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `${isMutating ? 'Mutating' : 'Read-only'} tool "${tool.name}" is exposed to external HTTPS origin(s): ${secureExternalOrigins.join(', ')}.${exposesSensitiveData ? ' Its schema/handler also indicates sensitive data may be exposed.' : ''} Verify caller authorization and data minimization.`,
          fix: 'Review every allowed origin, enforce authorization in the tool owner/server, and avoid returning private data to frames that do not need it.',
        });
        if (finding && !config.severityOverrides['WMCP-SEC-004']) finding.severity = severity;
        push(finding);
      }
    }

    // WMCP-SEC-005: sensitive information can be exposed by inputs OR outputs, including nested schemas.
    const sensitiveFields = [...inputSensitiveFields.map((f) => `input.${f}`), ...outputSensitiveFields.map((f) => `output.${f}`)];
    if (sensitiveFields.length > 0 || handlerHasSensitiveFields) {
      push(
        makeFinding('WMCP-SEC-005', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `Tool "${tool.name}" references sensitive PII/credential fields (${sensitiveFields.join(', ') || 'in handler body'}).`,
          fix: 'Keep credentials/tokens server-side, return only the minimum authorized data, and enforce caller authorization before reading or returning sensitive records.',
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

    // Imperative lifecycle checks are gated by the selected Chrome target.
    if (tool.source === 'imperative') {
      const requiresRegistrationSignal = config.targetChromeVersion >= 148;
      const requiresPromiseHandling = config.targetChromeVersion >= 151;
      const missingPromiseHandling = requiresPromiseHandling && !tool.isAwaited;
      const missingRegistrationSignal = requiresRegistrationSignal && !tool.hasAbortSignalOption && !tool.abortSignalOptionUnknown;
      const unknownWrapperSignal = requiresRegistrationSignal && tool.abortSignalOptionUnknown === true;

      if (missingPromiseHandling || missingRegistrationSignal || unknownWrapperSignal) {
        const missing = [
          missingPromiseHandling ? 'await/rejection handling (registerTool returns a Promise from Chrome 151)' : '',
          missingRegistrationSignal ? '{ signal } cleanup option (Chrome 148+)' : '',
          unknownWrapperSignal ? 'wrapper signal forwarding could not be verified statically' : '',
        ].filter(Boolean);
        const f = makeFinding('WMCP-SPEC-003', config, {
          toolName: tool.name,
          filePath: tool.filePath,
          line: tool.line,
          column: tool.column,
          message: `registerTool("${tool.name}") is missing or cannot verify: ${missing.join('; ')}.`,
          fix: 'Await/register rejection handling for registerTool(), and pass an AbortSignal in the registration options. For wrapper APIs, inspect that the wrapper actually forwards the signal to document.modelContext.registerTool().',
        });
        if (f && !config.severityOverrides['WMCP-SPEC-003']) {
          if (unknownWrapperSignal || (!missingPromiseHandling && !missingRegistrationSignal)) f.severity = 'medium';
          else if (!missingPromiseHandling && missingRegistrationSignal) f.severity = 'medium';
        }
        push(f);
      }

      if (config.targetChromeVersion >= 153 && tool.executeIsAsync && !tool.executeUsesSignal) {
        push(
          makeFinding('WMCP-SPEC-004', config, {
            toolName: tool.name,
            filePath: tool.filePath,
            line: tool.line,
            column: tool.column,
            message: `Async execute() handler for "${tool.name}" does not appear to propagate or check its Chrome 153+ AbortSignal.`,
            fix: 'Accept execute(input, { signal }) and pass signal to cancellable operations (for example fetch(url, { signal })) or check signal.aborted / register an abort listener.',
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
            message: `Tool "${tool.name}" omits optional Chrome 159+ outputSchema, so harnesses cannot validate its returned payload against a declared contract.`,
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
      const visitedSchemas = new WeakSet<object>();
      const inspectSchema = (paramSchema: import('../types.js').JsonSchemaObject, fullName: string, parameterName?: string): void => {
        if (visitedSchemas.has(paramSchema)) return;
        visitedSchemas.add(paramSchema);
        if (parameterName && parameterName.length > 30) {
          push(makeFinding('WMCP-SCH-003', config, {
            toolName: tool.name, filePath: tool.filePath, line: tool.line, column: tool.column,
            message: `Parameter "${fullName}" (${parameterName.length} chars) exceeds the recommended 30-character name length.`,
            fix: 'Consider shortening the parameter identifier to 30 characters or fewer.',
          }));
        }
        if (parameterName && (paramSchema.description?.length ?? 0) > 150) {
          push(makeFinding('WMCP-SCH-003', config, {
            toolName: tool.name, filePath: tool.filePath, line: tool.line, column: tool.column,
            message: `Parameter "${fullName}" description (${paramSchema.description!.length} chars) exceeds the recommended 150-character description length.`,
            fix: 'Consider keeping the parameter description to 150 characters or fewer.',
          }));
        }
        if (paramSchema.type === 'string' && !paramSchema.maxLength && !paramSchema.enum && !paramSchema.pattern) unbounded.push(fullName);
        if (paramSchema.type === 'array' && !paramSchema.maxItems) unbounded.push(fullName);
        for (const [childName, childSchema] of Object.entries(paramSchema.properties ?? {})) {
          inspectSchema(childSchema, `${fullName}.${childName}`, childName);
        }
        if (paramSchema.items) inspectSchema(paramSchema.items, `${fullName}[]`);
        for (const keyword of ['allOf', 'anyOf', 'oneOf'] as const) {
          const branches = paramSchema[keyword];
          if (Array.isArray(branches)) {
            branches.forEach((branch, index) => {
              if (branch && typeof branch === 'object') inspectSchema(branch as import('../types.js').JsonSchemaObject, `${fullName}.${keyword}[${index}]`);
            });
          }
        }
        if (paramSchema.additionalProperties && typeof paramSchema.additionalProperties === 'object') {
          inspectSchema(paramSchema.additionalProperties, `${fullName}.*`);
        }
      };
      for (const [paramName, paramSchema] of Object.entries(schema.properties ?? {})) {
        inspectSchema(paramSchema, paramName, paramName);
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
          message: `Tool name "${tool.name}" (${tool.name.length} chars) exceeds the recommended 30-character name length.`,
          fix: 'Consider keeping tool names to 30 characters or fewer.',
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
          message: `Tool "${tool.name}" description (${tool.description.length} chars) exceeds the recommended 500-character description length.`,
          fix: 'Consider keeping the tool description to 500 characters or fewer.',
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
        const driftParts: string[] = [];
        if (stableSchemaValue(codeTool.inputSchema) !== stableSchemaValue(evalTool.inputSchema)) driftParts.push('inputSchema');
        if (stableSchemaValue(codeTool.outputSchema) !== stableSchemaValue(evalTool.outputSchema)) driftParts.push('outputSchema');
        if (driftParts.length > 0) {
          push(
            makeFinding('WMCP-SCH-004', config, {
              toolName: name,
              filePath: evalTool.filePath,
              line: 1,
              column: 1,
              message: `Schema drift on "${name}": ${driftParts.join(' and ')} differs between source registration and evals/schema.json (including types, required fields, nested properties, constraints, and enums).`,
              fix: 'Synchronize the complete inputSchema and outputSchema contracts in evals/schema.json with the source registration.',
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
    if (f && tools.length > config.highRiskToolCount && !config.severityOverrides['WMCP-AMB-002']) f.severity = 'high';
    push(f);
  }

  return { findings, ambiguityMatrix };
}
