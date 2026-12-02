# webmcp-audit (v0.2.2)

**Security, Chrome WebMCP Spec-Compliance, and Failure-Mode CI Auditor for WebMCP**  
*(CLI + GitHub Action + SARIF 2.1.0 + `webmcp-evals` Adversarial Suite Generator + Live Chrome Prober)*

## Overview

`webmcp-audit` provides deterministic, zero-API-key CI verification for [W3C WebMCP](https://developer.chrome.com/docs/ai/webmcp) applications alongside `GoogleChromeLabs/webmcp-tools` and `webmcp-evals`.

- **22 Rules** across Security, Chrome 147–160+ Spec Drift, Schema Budgets, Tool Ambiguity, Declarative HTML, and Live Runtime Probing.
- **Cross-File & Spread-Aware TypeScript AST Scanner**: Resolves `registerTool()`, wrapper calls (`useWebMCP`, `defineTool`), local/top-level `const`s, `as const`, object spreads, relative imports, and barrel re-exports (`export *` / `export { X as Y }`).
- **Quote-Safe HTML Tokenizer**: Audits declarative `<form toolname="...">` forms, `toolautosubmit`, deprecated `toolparamtitle`, cross-origin `<iframe allow="tools">`, and inline `<script>` registrations.
- **Pairwise Tool Ambiguity Matrix**: TF-IDF cosine + Jaccard similarity scoring (`WMCP-AMB-001`) and registry scaling checks (`WMCP-AMB-002`).
- **Native `webmcp-evals` Bridge**: Generates `security-evals.json` adversarial prompt-injection, consequential-refusal, and disambiguation test cases.
- **Live Headless Chrome Prober**: Normalizes Puppeteer result envelopes and native `executeTool()` JSON strings, validates the actual tool payload, and forwards timeout cancellation signals where the selected adapter supports them.
- **5 Output Formats**: ANSI Terminal, SARIF 2.1.0, Markdown (`$GITHUB_STEP_SUMMARY`), Styled HTML report, and JSON.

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

Place a `.webmcp-audit.json` or `webmcp-audit.config.json` in your project root (or pass `--config <path>`). Set `targetChromeVersion` to the Chrome major version you deploy; the default `160` intentionally checks upcoming/forward-compatibility behavior.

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

`exclude` accepts exact path segments/relative directory prefixes or globs (`"exclude": ["legacy", "**/*.test.ts"]`). Literal excludes do not use substring matching: `late` will not exclude `latest-tools/`. Invalid values in this file are reported as errors.

**Scanned source extensions:** `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.html`, `.htm`, `.vue`, and `.svelte`. Vue/Svelte files are scanned for inline `<script>` blocks (including `lang=ts`/`lang=tsx`) and declarative markup/template forms; external `src` script blocks are not fetched. `.git`, `node_modules`, `dist`, `build`, `.next`, `.nuxt`, `coverage`, and `.evals` directories are always ignored. `examples/` and `tests/` are scanned unless excluded explicitly.

## GitHub Action (`action.yml`)

Until `webmcp-audit` is published to npm, reference the checked-out action locally (`uses: ./` or a forked repo path). If `dist/` is absent, the action builds a temporary source copy under the runner temp directory; it does not install an unpublished npm package or write build artifacts into your app.

```yaml
- uses: actions/checkout@v4
- uses: ./
  with:
    path: '.'
    # Omit fail-on to use .webmcp-audit.json (or the auditor's default).
    sarif-file: 'webmcp-audit.sarif'
    upload-sarif: 'true'
```

Uploading SARIF to Code Scanning requires the job to grant `security-events: write` (and `contents: read`):

```yaml
permissions:
  contents: read
  security-events: write
```

## Limitations

- **Static AST boundaries:** The AST scanner resolves inline literals, local/top-level `const`s, object spreads, relative imports, and barrel re-exports, but cannot statically evaluate runtime-computed schemas, external npm packages, or `tsconfig.json` `paths` aliases.
- **Heuristic rules:** Several rules (`WMCP-SEC-001`, `WMCP-SEC-003`, `WMCP-SEC-005`, `WMCP-SCH-003`, `WMCP-AMB-001`) rely on naming/description/token heuristics. False positives can be tuned or suppressed per project via `.webmcp-audit.json`.
- **Advisory character budgets:** `WMCP-SCH-003` (30/150/500 char thresholds) is an advisory prompt-efficiency heuristic rather than a hard Chrome runtime limit.
- **Chrome version milestones:** Verified against Chrome's official WebMCP API updates changelog (`developer.chrome.com/docs/ai/webmcp/updates`). Version-dependent checks are gated by `targetChromeVersion`; the default target of 160 is a forward-compatibility profile, not an assertion that Chrome 160 is already Stable.
- **Live runtime probing:** `probe` requires `puppeteer-core` (`peerDependencies: >=24.0.0`, tested in `devDependencies` with `^25.19.0`) and a Chrome build with `--enable-features=WebMCP,WebMCPTesting`. The legacy testing-only surface does not expose a documented cancellation option; the probe stops and closes the browser session if it times out.

## Changelog
### v0.2.2 — action classification, AST signal analysis, and scan coverage
- **Action-verb classification:** Security action heuristics now inspect leading verbs rather than noun tokens anywhere in tool names. Read-prefixed names such as `get_order_status` no longer trigger mutation/high-stakes findings solely because they contain `order`.
- **AST-based cancellation checks:** Execute-handler signal usage is determined from AST references, including `throwIfAborted()`, `reason`, `onabort`, calls, array expressions, and common aliases/destructuring.
- **Registration options resolution:** Local and module-scoped options constants, including `{ signal: controller.signal }`, are resolved before reporting missing registration signals. Unresolved dynamic option expressions are marked as unknown for review.
- **Path exclusion safety:** Literal excludes match complete path segments or relative path prefixes, never arbitrary substrings.
- **Expanded source scanning:** Adds `.cjs`, `.mts`, `.cts`, and inline script scanning for `.vue` and `.svelte` single-file components. The README documents supported formats and default ignored directories.
- **Structured specification cases:** Chrome-version gating uses explicit sub-case metadata instead of parsing finding messages.
- **Schema checks:** `WMCP-SCH-002` now checks nested object properties, array item schemas, composition branches, and schema-valued `additionalProperties`. Character-length findings are clearly described as recommendations.
- **Version and Action behavior:** The reported tool version is loaded from `package.json`. GitHub Action `fail-on` is optional and respects project config when omitted; source builds use a temporary runner directory and no longer attempt an unpublished npm package install.
- **Regression tests:** Adds targeted coverage for each reproduced issue.

### v0.2.1 — runtime, target-version, and security correctness
- **Runtime result normalization:** Puppeteer `Tool.execute()` status envelopes are unwrapped (`Completed` output only; failed/cancelled statuses become errors). Native `document.modelContext.executeTool()` JSON-serialized results are decoded before size and `outputSchema` checks.
- **Timeout cancellation:** Live probes pass an `AbortSignal` through Puppeteer and native `ModelContext.executeTool(..., { signal })`. The legacy testing-only adapter is marked as non-cancellable; on timeout the probe stops processing further tools and closes the browser session.
- **Chrome target gating:** Spec and version-dependent annotation findings are emitted only when the configured Chrome target supports the corresponding behavior. `navigator.modelContext` is treated as deprecated in 150–151 and removed from 152.
- **Promise and cancellation analysis:** `void registerTool()` and unused Promise variables are no longer treated as handled. A stored registration Promise is considered handled only when a later `await`, `return`, `.catch()`, or rejection callback is found. Wrappers whose signal forwarding cannot be verified are reported for review rather than assumed safe. Async execute handlers must actually reference/propagate the second-argument signal.
- **Cross-origin review:** `exposedTo` entries are parsed and validated as origins; wildcard, malformed, path-bearing, credential-bearing, and insecure external entries are flagged. Sensitive read-only output schemas are included in cross-origin risk checks.
- **Schema drift:** Source and evals schemas are compared recursively and canonically, including nested types, required fields, constraints, enums, and output schemas.
- **Configuration validation:** Numeric thresholds and probe limits are range-checked, not merely checked for being numbers.
- **Regression coverage:** Added tests for result normalization, timeout cancellation, Chrome-version gating, Promise handling, sensitive read-only output exposure, origin validation, and deep schema drift.

### v0.2.0
- **Zero-tools `N/A` scoring & per-rule caps:** Empty projects report `N/A` instead of `100/100 (A+)`; repeated findings per rule are capped so large apps aren't unfairly zeroed out.
- **Scanner upgrades:** Local/hook variable resolution, wrapper calls (`useWebMCP`, `defineTool`), barrel re-exports, and inline `<script>` scanning in HTML.
- **Rule calibration:** `WMCP-SEC-004` exempts `localhost`/`127.0.0.1` and reports at most 1 finding per tool; `WMCP-SPEC-007` is `info` (optional in Chrome 159+); `WMCP-AMB-001` filters generic filler verbs and prioritizes shared tool-name tokens.
- **Expanded tests:** covers all 22 rules, AST/HTML edge cases, config overrides, and mocked live Chrome probing.

### v0.2.0 continued improvements
**Correctness (missed or wrong findings)**
- Keyword heuristics now work on `snake_case`/`camelCase` tool names and inflected leading verbs. Previously `\b` never matched next to `_`, so a tool named `delete_account` ("Removes the account…") silently skipped `WMCP-SEC-001` and `WMCP-SEC-006` ignored `getSheetCell`.
- AST scanner resolves local `const`s by lexical scope (two components each declaring `const tool = {…}` no longer both resolve to the first), never invents tools from wrapper *parameters*, and evaluates `'a' + b` / template-literal tool names instead of silently dropping the tool.
- v0.2.0 initially treated `void registerTool(…)` and unresolved wrapper calls as handled/signal-safe; v0.2.1 corrects this by detecting fire-and-forget calls and marking unresolved wrapper signal forwarding for review.
- `window.navigator.modelContext` is now caught by `WMCP-SPEC-001`; wildcard origins such as `https://*.example.com` are treated as insecure by `WMCP-SEC-004`.
- HTML scanner no longer tokenizes `<script>`/`<style>` bodies as markup, honors `maxlength`/`minlength`/`pattern`/`min`/`max`/`<select>` options (no more false `WMCP-SCH-002`), treats wrapping `<label>` as a label, and skips JSON/`src=` scripts.
- `severityOverrides` for `WMCP-AMB-002` is respected above the high-risk tool count; runtime (`WMCP-RUN-001`) findings now honor `disabledRules` / `severityOverrides`.

**CI safety (a misconfiguration must never silently pass)**
- A malformed or invalid `.webmcp-audit.json` now fails with a clear error (it used to be ignored, silently running with weaker defaults). Config values are validated.
- Unknown `--fail-on` / `failOn` values (e.g. `HIGH`) are rejected instead of making every check pass; unknown flags, bad `--format`, or a flag with no value exit with code `2`.
- An explicitly requested `--schema` that is missing, or any malformed `evals/schema.json`, is an error rather than being skipped.
- Explicit `undefined` options no longer erase config-file values (the GitHub Action used to wipe `evalsSchemaPath`).
- CLI / Action use `process.exitCode` instead of `process.exit()` so large piped output is never truncated; the Action imports `dist/index.js` via a `file://` URL (works on Windows runners).

**Live prober**
- `--fuzz` no longer executes a tool annotated `readOnlyHint: true` whose name/description says it mutates state (exactly the lie `WMCP-SEC-002` reports) unless it is in `probe.allowFuzzTools`.
- Timeout timers are cleared (they used to hold the process open for `timeoutMs` per tool); Chrome's sandbox is only disabled when running as root / in CI.

**Misc**
- `exclude` patterns support real globs (`**/*.test.ts`) and an empty pattern can no longer exclude every file; terminal output is plain text unless attached to a TTY (`NO_COLOR` / `FORCE_COLOR` honored); Markdown tables escape newlines; SARIF rules carry `defaultConfiguration.level`; report tool paths are relative to the scan target; the eval generator de-duplicates repeated tool names.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
