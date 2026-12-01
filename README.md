# webmcp-audit (v0.2.0)

**Security, Chrome WebMCP Spec-Compliance, and Failure-Mode CI Auditor for WebMCP**  
*(CLI + GitHub Action + SARIF 2.1.0 + `webmcp-evals` Adversarial Suite Generator + Live Chrome Prober)*

## Overview

`webmcp-audit` provides deterministic, zero-API-key CI verification for [W3C WebMCP](https://developer.chrome.com/docs/ai/webmcp) applications alongside `GoogleChromeLabs/webmcp-tools` and `webmcp-evals`.

- **22 Rules** across Security, Chrome 147–160+ Spec Drift, Schema Budgets, Tool Ambiguity, Declarative HTML, and Live Runtime Probing.
- **Cross-File & Spread-Aware TypeScript AST Scanner**: Resolves `registerTool()`, wrapper calls (`useWebMCP`, `defineTool`), local/top-level `const`s, `as const`, object spreads, relative imports, and barrel re-exports (`export *` / `export { X as Y }`).
- **Quote-Safe HTML Tokenizer**: Audits declarative `<form toolname="...">` forms, `toolautosubmit`, deprecated `toolparamtitle`, cross-origin `<iframe allow="tools">`, and inline `<script>` registrations.
- **Pairwise Tool Ambiguity Matrix**: TF-IDF cosine + Jaccard similarity scoring (`WMCP-AMB-001`) and registry scaling checks (`WMCP-AMB-002`).
- **Native `webmcp-evals` Bridge**: Generates `security-evals.json` adversarial prompt-injection, consequential-refusal, and disambiguation test cases.
- **Live Headless Chrome Prober**: Supports `puppeteer-core` (`page.webmcp.tools()`, `#enable-webmcp-testing` `navigator.modelContextTesting`, and `document.modelContext.getTools()`).
- **5 Output Formats**: ANSI Terminal, SARIF 2.1.0, Markdown (`$GITHUB_STEP_SUMMARY`), Interactive HTML Dashboard, and JSON.

## Quick Start (From Source)

> **Note:** `webmcp-audit` is not yet published to npm. Run it directly from a local clone:

```bash
npm install
npm run typecheck
npm run build
npm test
```

Run against the included reference apps:

```bash
npm run demo:vulnerable   # 0/100 (F) — catches seeded security, spec-drift, schema & ambiguity bugs
npm run demo:hardened     # 100/100 (A+) — Chrome 160 reference app
```

## CLI Usage

```bash
# Static audit (Terminal, SARIF 2.1.0, HTML, Markdown, JSON)
node dist/cli.js scan [dir] [--format terminal|json|sarif|markdown|html] [--output file] [--schema evals/schema.json] [--config .webmcp-audit.json] [--fail-on critical|high|medium|low|none]

# Live headless Chrome probe (requires optional peer dependency: puppeteer-core)
node dist/cli.js probe <url> [--fuzz] [--chrome /path/to/chrome] [--schema evals/schema.json] [--config .webmcp-audit.json]

# Generate adversarial webmcp-evals test cases
node dist/cli.js generate-evals <evals/schema.json> [--output evals/security-evals.json]

# List all 22 rules
node dist/cli.js rules
```

## Configuration (`.webmcp-audit.json`)

Place a `.webmcp-audit.json` or `webmcp-audit.config.json` in your project root (or pass `--config <path>`):

```json
{
  "targetChromeVersion": 160,
  "failOn": "high",
  "ambiguityThreshold": 0.62,
  "disabledRules": ["WMCP-SPEC-007"],
  "severityOverrides": {
    "WMCP-SEC-006": "low"
  },
  "probe": {
    "timeoutMs": 5000,
    "maxOutputChars": 1500,
    "allowFuzzTools": []
  }
}
```

## GitHub Action (`action.yml`)

Until `webmcp-audit` is published to npm, reference the checked-out action locally (`uses: ./` or a forked repo path after building `dist/`):

```yaml
- uses: actions/checkout@v4
- uses: ./
  with:
    path: '.'
    fail-on: 'high'
    sarif-file: 'webmcp-audit.sarif'
    upload-sarif: 'true'
```

## Limitations

- **Static AST boundaries:** The AST scanner resolves inline literals, local/top-level `const`s, object spreads, relative imports, and barrel re-exports, but cannot statically evaluate runtime-computed schemas, external npm packages, or `tsconfig.json` `paths` aliases.
- **Heuristic rules:** Several rules (`WMCP-SEC-001`, `WMCP-SEC-003`, `WMCP-SEC-005`, `WMCP-SCH-003`, `WMCP-AMB-001`) rely on naming/description/token heuristics. False positives can be tuned or suppressed per project via `.webmcp-audit.json`.
- **Advisory character budgets:** `WMCP-SCH-003` (30/150/500 char thresholds) is an advisory prompt-efficiency heuristic rather than a hard Chrome runtime limit.
- **Chrome version milestones:** Verified against Chrome's official WebMCP API updates changelog (`developer.chrome.com/docs/ai/webmcp/updates`, Nov 26, 2026). Note: Chrome 160 Stable targets January 5, 2027, so `WMCP-SPEC-005` catches an upcoming breaking change.
- **Live runtime probing:** `probe` requires `puppeteer-core` (`peerDependencies: >=24.0.0`, tested in `devDependencies` with `^25.19.0`) and a Chrome build with `--enable-features=WebMCP,WebMCPTesting`.

## Changelog (v0.2.0)
- **Zero-tools `N/A` scoring & per-rule caps:** Empty projects report `N/A` instead of `100/100 (A+)`; repeated findings per rule are capped so large apps aren't unfairly zeroed out.
- **Scanner upgrades:** Local/hook variable resolution, wrapper calls (`useWebMCP`, `defineTool`), barrel re-exports, and inline `<script>` scanning in HTML.
- **Rule calibration:** `WMCP-SEC-004` exempts `localhost`/`127.0.0.1` and reports at most 1 finding per tool; `WMCP-SPEC-007` is `info` (optional in Chrome 159+); `WMCP-AMB-001` filters generic filler verbs and prioritizes shared tool-name tokens.
- **Expanded tests:** 8 test files (18 tests) covering all 22 rules, AST/HTML edge cases, config overrides, and mocked live Chrome probing.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
