export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RuleDomain = 'security' | 'spec-drift' | 'schema' | 'ambiguity' | 'declarative' | 'runtime';
export type OutputFormat = 'terminal' | 'json' | 'sarif' | 'markdown' | 'html';

export interface ToolAnnotations {
  readOnlyHint?: boolean;
  consequentialHint?: boolean;
  untrustedContentHint?: boolean;
  debugging?: boolean;
}

export interface JsonSchemaObject {
  type?: string | string[];
  description?: string;
  properties?: Record<string, JsonSchemaObject>;
  required?: string[];
  additionalProperties?: boolean | JsonSchemaObject;
  enum?: unknown[];
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  items?: JsonSchemaObject;
  minItems?: number;
  maxItems?: number;
  nullable?: boolean;
  [key: string]: unknown;
}

export interface DiscoveredTool {
  name: string;
  description: string;
  source: 'imperative' | 'declarative' | 'evals-schema' | 'runtime';
  filePath: string;
  line: number;
  column: number;
  inputSchema?: JsonSchemaObject | null;
  outputSchema?: JsonSchemaObject | null;
  annotations?: ToolAnnotations | null;
  exposedTo?: string[];
  hasAbortSignalOption?: boolean;
  /** True when registration goes through a wrapper whose options forwarding cannot be resolved statically. */
  abortSignalOptionUnknown?: boolean;
  isAwaited?: boolean;
  executeUsesSignal?: boolean;
  executeIsAsync?: boolean;
  executeSourceText?: string;
  declarativeAutoSubmit?: boolean;
  declarativeMethod?: string;
  declarativeUnlabeledInputs?: string[];
}

export type SpecCase = 'removed-context-method' | 'unregister-tool' | 'toolparamtitle' | 'legacy-tool-event';

export interface SourcePatternHit {
  ruleId: string;
  specCase?: SpecCase;
  filePath: string;
  line: number;
  column: number;
  message: string;
  snippet: string;
  recommendation: string;
}

export interface AmbiguityPair {
  toolA: string;
  toolB: string;
  similarity: number;
  sharedTokens: string[];
}

export interface RuleDefinition {
  id: string;
  name: string;
  domain: RuleDomain;
  defaultSeverity: Severity;
  summary: string;
  cwe?: string;
  chromeVersion?: string;
  docsUrl: string;
}

export interface Finding {
  ruleId: string;
  specCase?: SpecCase;
  domain: RuleDomain;
  severity: Severity;
  title: string;
  message: string;
  filePath: string;
  line: number;
  column: number;
  toolName?: string;
  snippet?: string;
  fix?: string;
  docsUrl: string;
  cwe?: string;
}

export interface ReadinessScore {
  total: number | null;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' | 'N/A';
  byDomain: Record<RuleDomain, number>;
  counts: Record<Severity, number>;
}

export interface AuditConfig {
  targetChromeVersion: number;
  failOn: Severity | 'none';
  ambiguityThreshold: number;
  maxRecommendedTools: number;
  highRiskToolCount: number;
  evalsSchemaPath?: string;
  exclude: string[];
  disabledRules: string[];
  severityOverrides: Partial<Record<string, Severity>>;
  probe: {
    timeoutMs: number;
    maxOutputChars: number;
    allowFuzzTools: string[];
  };
}

export interface AuditReport {
  toolVersion: string;
  timestamp: string;
  target: string;
  scannedFiles: number;
  tools: DiscoveredTool[];
  ambiguityMatrix: AmbiguityPair[];
  findings: Finding[];
  score: ReadinessScore;
  appliedConfig?: AuditConfig;
}
