import fs from 'node:fs/promises';
import path from 'node:path';
import ts from 'typescript';
import type { DiscoveredTool, JsonSchemaObject, SourcePatternHit, ToolAnnotations } from '../types.js';

export interface AstScanResult {
  tools: DiscoveredTool[];
  patternHits: SourcePatternHit[];
}

interface ModuleSymbols {
  sourceFile: ts.SourceFile;
  consts: Map<string, ts.Expression>;
  imports: Map<string, { spec: string; importedName: string }>;
  reExports: Map<string, { spec: string; exportedName: string }>;
  starExports: string[];
}

const symbolCache = new Map<string, ModuleSymbols | null>();

function getLineCol(sf: ts.SourceFile, pos: number): { line: number; column: number } {
  const lc = sf.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function getPropName(name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) {
    return name.text;
  }
  return null;
}

function unwrapExpr(node: ts.Expression): ts.Expression {
  let curr = node;
  while (
    ts.isAsExpression(curr) ||
    ts.isSatisfiesExpression(curr) ||
    ts.isParenthesizedExpression(curr) ||
    ts.isNonNullExpression(curr)
  ) {
    curr = curr.expression;
  }
  return curr;
}

async function resolveModulePath(fromFile: string, specifier: string): Promise<string | null> {
  if (!specifier.startsWith('.')) return null;
  const base = path.resolve(path.dirname(fromFile), specifier);
  const stripped = base.replace(/\.(js|jsx|mjs|cjs)$/i, '');
  const candidates = [
    base,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.js`,
    `${stripped}.mjs`,
    path.join(stripped, 'index.ts'),
    path.join(stripped, 'index.tsx'),
    path.join(stripped, 'index.js'),
  ];
  for (const candidate of candidates) {
    try {
      const st = await fs.stat(candidate);
      if (st.isFile()) return candidate;
    } catch {
      // continue
    }
  }
  return null;
}

async function loadModuleSymbols(filePath: string): Promise<ModuleSymbols | null> {
  const normalized = path.resolve(filePath);
  if (symbolCache.has(normalized)) return symbolCache.get(normalized) ?? null;

  let code: string;
  try {
    code = await fs.readFile(normalized, 'utf-8');
  } catch {
    symbolCache.set(normalized, null);
    return null;
  }

  const scriptKind = normalized.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : normalized.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : normalized.endsWith('.js') || normalized.endsWith('.mjs')
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS;

  const sourceFile = ts.createSourceFile(normalized, code, ts.ScriptTarget.ES2022, true, scriptKind);
  const consts = new Map<string, ts.Expression>();
  const imports = new Map<string, { spec: string; importedName: string }>();
  const reExports = new Map<string, { spec: string; exportedName: string }>();
  const starExports: string[] = [];

  // Collect all VariableDeclarations (top-level and local inside functions/hooks/components)
  function collectLocalDecls(node: ts.Node): void {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      if (!consts.has(node.name.text)) {
        consts.set(node.name.text, node.initializer);
      }
    }
    ts.forEachChild(node, collectLocalDecls);
  }

  for (const stmt of sourceFile.statements) {
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer) {
          consts.set(decl.name.text, decl.initializer);
        }
      }
    } else if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const spec = stmt.moduleSpecifier.text;
      const clause = stmt.importClause;
      if (clause?.name) {
        imports.set(clause.name.text, { spec, importedName: 'default' });
      }
      if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          imports.set(el.name.text, {
            spec,
            importedName: el.propertyName ? el.propertyName.text : el.name.text,
          });
        }
      }
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const spec = stmt.moduleSpecifier.text;
      if (!stmt.exportClause) {
        starExports.push(spec);
      } else if (ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          reExports.set(el.name.text, {
            spec,
            exportedName: el.propertyName ? el.propertyName.text : el.name.text,
          });
        }
      }
    } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      consts.set('default', stmt.expression);
    }
  }
  collectLocalDecls(sourceFile);

  const entry = { sourceFile, consts, imports, reExports, starExports };
  symbolCache.set(normalized, entry);
  return entry;
}

async function resolveExportedExpr(
  filePath: string,
  exportName: string,
  visited = new Set<string>()
): Promise<{ expr: ts.Expression; file: string } | null> {
  const key = `${filePath}::export::${exportName}`;
  if (visited.has(key)) return null;
  visited.add(key);

  const mod = await loadModuleSymbols(filePath);
  if (!mod) return null;

  const direct = mod.consts.get(exportName);
  if (direct) return { expr: direct, file: filePath };

  const reExp = mod.reExports.get(exportName);
  if (reExp) {
    const target = await resolveModulePath(filePath, reExp.spec);
    if (target) return resolveExportedExpr(target, reExp.exportedName, visited);
  }

  for (const starSpec of mod.starExports) {
    const target = await resolveModulePath(filePath, starSpec);
    if (target) {
      const found = await resolveExportedExpr(target, exportName, visited);
      if (found) return found;
    }
  }

  return null;
}

/** Static evaluator supporting same-file constants, cross-file imports, and object spreads. */
async function evalLiteral(
  node: ts.Expression | undefined,
  currentFile: string,
  visited = new Set<string>(),
  depth = 0
): Promise<unknown> {
  if (!node || depth > 12) return undefined;
  const expr = unwrapExpr(node);

  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
  if (ts.isNumericLiteral(expr)) return Number(expr.text);
  if (expr.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (expr.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (expr.kind === ts.SyntaxKind.NullKeyword) return null;
  if (expr.kind === ts.SyntaxKind.UndefinedKeyword) return undefined;

  if (
    ts.isPrefixUnaryExpression(expr) &&
    expr.operator === ts.SyntaxKind.MinusToken &&
    ts.isNumericLiteral(expr.operand)
  ) {
    return -Number(expr.operand.text);
  }

  if (ts.isIdentifier(expr)) {
    const key = `${currentFile}::${expr.text}`;
    if (visited.has(key)) return undefined;
    const nextVisited = new Set(visited);
    nextVisited.add(key);

    const mod = await loadModuleSymbols(currentFile);
    if (!mod) return undefined;

    const localInit = mod.consts.get(expr.text);
    if (localInit) {
      return evalLiteral(localInit, currentFile, nextVisited, depth + 1);
    }

    const imp = mod.imports.get(expr.text);
    if (imp) {
      const targetPath = await resolveModulePath(currentFile, imp.spec);
      if (targetPath) {
        const resolved = await resolveExportedExpr(targetPath, imp.importedName);
        if (resolved) {
          return evalLiteral(resolved.expr, resolved.file, nextVisited, depth + 1);
        }
      }
    }
    return undefined;
  }

  if (ts.isArrayLiteralExpression(expr)) {
    const arr: unknown[] = [];
    for (const el of expr.elements) {
      if (ts.isSpreadElement(el)) {
        const spreadVal = await evalLiteral(el.expression, currentFile, visited, depth + 1);
        if (Array.isArray(spreadVal)) arr.push(...spreadVal);
      } else if (ts.isExpression(el)) {
        arr.push(await evalLiteral(el, currentFile, visited, depth + 1));
      }
    }
    return arr;
  }

  if (ts.isObjectLiteralExpression(expr)) {
    const result: Record<string, unknown> = {};
    for (const prop of expr.properties) {
      if (ts.isSpreadAssignment(prop)) {
        const spreadObj = await evalLiteral(prop.expression, currentFile, visited, depth + 1);
        if (spreadObj && typeof spreadObj === 'object' && !Array.isArray(spreadObj)) {
          Object.assign(result, spreadObj);
        }
      } else if (ts.isPropertyAssignment(prop)) {
        const k = getPropName(prop.name);
        if (k !== null) {
          result[k] = await evalLiteral(prop.initializer, currentFile, visited, depth + 1);
        }
      } else if (ts.isShorthandPropertyAssignment(prop)) {
        result[prop.name.text] = await evalLiteral(prop.name, currentFile, visited, depth + 1);
      }
    }
    return result;
  }

  return undefined;
}

function getObjectProp(
  obj: ts.ObjectLiteralExpression,
  propName: string
): ts.Expression | ts.MethodDeclaration | undefined {
  for (const prop of obj.properties) {
    if (ts.isPropertyAssignment(prop) && getPropName(prop.name) === propName) return prop.initializer;
    if (ts.isMethodDeclaration(prop) && getPropName(prop.name) === propName) return prop;
    if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === propName) return prop.name;
  }
  return undefined;
}

function isCallAwaitedOrReturned(callExpr: ts.CallExpression): boolean {
  let curr: ts.Node = callExpr;
  while (curr.parent) {
    const p = curr.parent;
    if (ts.isAwaitExpression(p) || ts.isReturnStatement(p) || ts.isVariableDeclaration(p)) return true;
    if (ts.isPropertyAccessExpression(p) && (p.name.text === 'then' || p.name.text === 'catch')) return true;
    if (ts.isArrayLiteralExpression(p) && p.parent && ts.isCallExpression(p.parent)) return true;
    if (ts.isExpressionStatement(p)) return false;
    curr = p;
  }
  return false;
}

export async function scanSourceText(filePath: string, code: string, scriptKindOverride?: ts.ScriptKind): Promise<AstScanResult> {
  const absFile = path.resolve(filePath);
  const scriptKind =
    scriptKindOverride ??
    (absFile.endsWith('.tsx')
      ? ts.ScriptKind.TSX
      : absFile.endsWith('.jsx')
        ? ts.ScriptKind.JSX
        : absFile.endsWith('.js') || absFile.endsWith('.mjs')
          ? ts.ScriptKind.JS
          : ts.ScriptKind.TS);

  const sourceFile = ts.createSourceFile(absFile, code, ts.ScriptTarget.ES2022, true, scriptKind);
  const consts = new Map<string, ts.Expression>();
  function collect(node: ts.Node): void {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && !consts.has(node.name.text)) {
      consts.set(node.name.text, node.initializer);
    }
    ts.forEachChild(node, collect);
  }
  collect(sourceFile);
  symbolCache.set(absFile, { sourceFile, consts, imports: new Map(), reExports: new Map(), starExports: [] });
  return scanLoadedModule(filePath, absFile, symbolCache.get(absFile)!);
}

export async function scanSourceFile(filePath: string): Promise<AstScanResult> {
  const absFile = path.resolve(filePath);
  symbolCache.delete(absFile);
  const mod = await loadModuleSymbols(absFile);
  if (!mod) return { tools: [], patternHits: [] };
  return scanLoadedModule(filePath, absFile, mod);
}

async function scanLoadedModule(filePath: string, absFile: string, mod: ModuleSymbols): Promise<AstScanResult> {

  const sf = mod.sourceFile;
  const tools: DiscoveredTool[] = [];
  const patternHits: SourcePatternHit[] = [];
  const callNodes: ts.CallExpression[] = [];

  const toolArrayVars = new Set<string>();
  const singleToolVars = new Set<string>();

  function visit(node: ts.Node): void {
    // 1. Removed navigator.modelContext (Chrome 152+)
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'modelContext') {
      const target = unwrapExpr(node.expression);
      if (ts.isIdentifier(target) && target.text === 'navigator') {
        patternHits.push({
          ruleId: 'WMCP-SPEC-001',
          filePath,
          ...getLineCol(sf, node.getStart(sf)),
          message: 'navigator.modelContext was deprecated in Chrome 150 and removed in Chrome 152.',
          snippet: node.getText(sf),
          recommendation: 'Replace navigator.modelContext with document.modelContext.',
        });
      }
    }

    // 2. Relocated ontoolactivated / ontoolcancel (Chrome 156+)
    if (
      ts.isPropertyAccessExpression(node) &&
      (node.name.text === 'ontoolactivated' || node.name.text === 'ontoolcancel')
    ) {
      const target = unwrapExpr(node.expression);
      if (ts.isIdentifier(target) && (target.text === 'window' || target.text === 'navigator')) {
        patternHits.push({
          ruleId: 'WMCP-SPEC-006',
          filePath,
          ...getLineCol(sf, node.getStart(sf)),
          message: `${node.name.text} was relocated to document.modelContext in Chrome 156.`,
          snippet: node.getText(sf),
          recommendation: `Attach ${node.name.text} on document.modelContext instead.`,
        });
      }
    }

    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const initText = node.initializer.getText(sf);
      if (initText.includes('getTools(')) toolArrayVars.add(node.name.text);
      for (const arrVar of toolArrayVars) {
        if (initText.startsWith(`${arrVar}[`) || initText.includes(`${arrVar}.find(`)) {
          singleToolVars.add(node.name.text);
        }
      }
    }

    // 3. Chrome 160 WebIDL Tool serialization traps
    if (ts.isCallExpression(node)) {
      callNodes.push(node);
      const calleeText = node.expression.getText(sf);
      const firstArg = node.arguments[0];
      if (
        (calleeText === 'JSON.stringify' || calleeText === 'structuredClone') &&
        firstArg &&
        ts.isIdentifier(firstArg) &&
        (singleToolVars.has(firstArg.text) || toolArrayVars.has(firstArg.text))
      ) {
        patternHits.push({
          ruleId: 'WMCP-SPEC-005',
          filePath,
          ...getLineCol(sf, node.getStart(sf)),
          message: `${calleeText}(${firstArg.text}) breaks in Chrome 160+ because Tool is a non-serializable WebIDL interface.`,
          snippet: node.getText(sf),
          recommendation: 'Read tool.name, tool.description, tool.inputSchema, and tool.annotations explicitly.',
        });
      }
    }

    if (ts.isSpreadAssignment(node) && ts.isIdentifier(node.expression) && singleToolVars.has(node.expression.text)) {
      patternHits.push({
        ruleId: 'WMCP-SPEC-005',
        filePath,
        ...getLineCol(sf, node.getStart(sf)),
        message: `{ ...${node.expression.text} } copies zero properties in Chrome 160+ because Tool attributes live on its prototype.`,
        snippet: node.getText(sf),
        recommendation: 'Explicitly copy tool.name, tool.description, tool.inputSchema, tool.outputSchema, and tool.annotations.',
      });
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);

  // Process modelContext call expressions asynchronously so cross-file imports resolve cleanly
  for (const node of callNodes) {
    let methodName = '';
    let receiverText = '';
    if (ts.isPropertyAccessExpression(node.expression)) {
      methodName = node.expression.name.text;
      receiverText = node.expression.expression.getText(sf);
    } else if (ts.isIdentifier(node.expression)) {
      methodName = node.expression.text;
    } else {
      continue;
    }
    const isModelContext = receiverText.includes('modelContext');

    if (isModelContext && (methodName === 'provideContext' || methodName === 'clearContext' || methodName === 'unregisterTool')) {
      patternHits.push({
        ruleId: 'WMCP-SPEC-002',
        filePath,
        ...getLineCol(sf, node.getStart(sf)),
        message: `${methodName}() was removed from the WebMCP specification (Chrome 147/148).`,
        snippet: node.getText(sf).slice(0, 120),
        recommendation: 'Use await document.modelContext.registerTool(tool, { signal: controller.signal }) and call controller.abort().',
      });
      continue;
    }

    if (
      (methodName === 'registerTool' || methodName === 'useWebMCP' || methodName === 'defineTool') &&
      (isModelContext || node.arguments.length >= 1)
    ) {
      const firstArg = node.arguments[0];
      if (!firstArg) continue;
      const unwrappedFirst = unwrapExpr(firstArg);

      let resolvedToolObj: Record<string, unknown> | undefined;
      let executeNode: ts.Expression | ts.MethodDeclaration | undefined;

      if (ts.isObjectLiteralExpression(unwrappedFirst)) {
        resolvedToolObj = (await evalLiteral(unwrappedFirst, absFile)) as Record<string, unknown> | undefined;
        executeNode = getObjectProp(unwrappedFirst, 'execute');
      } else if (ts.isIdentifier(unwrappedFirst)) {
        resolvedToolObj = (await evalLiteral(unwrappedFirst, absFile)) as Record<string, unknown> | undefined;
        const localDecl = mod.consts.get(unwrappedFirst.text);
        if (localDecl && ts.isObjectLiteralExpression(unwrapExpr(localDecl))) {
          executeNode = getObjectProp(unwrapExpr(localDecl) as ts.ObjectLiteralExpression, 'execute');
        }
      }

      if (!resolvedToolObj || typeof resolvedToolObj.name !== 'string') continue;

      let hasAbortSignalOption = false;
      let exposedTo: string[] | undefined;
      const secondArg = node.arguments[1];
      if (secondArg) {
        const optsVal = (await evalLiteral(secondArg, absFile)) as Record<string, unknown> | undefined;
        if (optsVal && 'signal' in optsVal && optsVal.signal !== undefined) {
          hasAbortSignalOption = true;
        }
        const unwrappedSecond = unwrapExpr(secondArg);
        if (ts.isObjectLiteralExpression(unwrappedSecond) && getObjectProp(unwrappedSecond, 'signal')) {
          hasAbortSignalOption = true;
        }
        if (optsVal && Array.isArray(optsVal.exposedTo)) {
          exposedTo = optsVal.exposedTo.filter((v): v is string => typeof v === 'string');
        }
      }

      let executeIsAsync = false;
      let executeUsesSignal = false;
      let executeSourceText = '';

      if (
        executeNode &&
        (ts.isArrowFunction(executeNode) || ts.isFunctionExpression(executeNode) || ts.isMethodDeclaration(executeNode))
      ) {
        executeSourceText = executeNode.getText(sf);
        executeIsAsync = Boolean(executeNode.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
        const secondParam = executeNode.parameters[1];
        if (secondParam) {
          executeUsesSignal = secondParam.getText(sf).includes('signal') || executeSourceText.includes('.signal');
        }
      }

      tools.push({
        name: resolvedToolObj.name,
        description: typeof resolvedToolObj.description === 'string' ? resolvedToolObj.description : '',
        source: 'imperative',
        filePath,
        ...getLineCol(sf, node.getStart(sf)),
        inputSchema: (resolvedToolObj.inputSchema as JsonSchemaObject | null | undefined) ?? null,
        outputSchema: (resolvedToolObj.outputSchema as JsonSchemaObject | null | undefined) ?? null,
        annotations: (resolvedToolObj.annotations as ToolAnnotations | null | undefined) ?? null,
        exposedTo,
        hasAbortSignalOption,
        isAwaited: isCallAwaitedOrReturned(node),
        executeIsAsync,
        executeUsesSignal,
        executeSourceText,
      });
    }
  }

  return { tools, patternHits };
}
