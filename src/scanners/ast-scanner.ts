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

/** Drops every parsed-module cache entry so repeated in-process audits never see stale imported files. */
export function clearSymbolCache(): void {
  symbolCache.clear();
}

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
  const stripped = base.replace(/\.(js|jsx|mjs|cjs|ts|tsx|mts|cts)$/i, '');
  const candidates = [
    base,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.mts`,
    `${stripped}.cts`,
    `${stripped}.js`,
    `${stripped}.mjs`,
    `${stripped}.cjs`,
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
      : normalized.endsWith('.js') || normalized.endsWith('.mjs') || normalized.endsWith('.cjs')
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

  if (ts.isTemplateExpression(expr)) {
    let out = expr.head.text;
    for (const span of expr.templateSpans) {
      const v = await evalLiteral(span.expression, currentFile, visited, depth + 1);
      if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return undefined;
      out += String(v) + span.literal.text;
    }
    return out;
  }

  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const l = await evalLiteral(expr.left, currentFile, visited, depth + 1);
    const r = await evalLiteral(expr.right, currentFile, visited, depth + 1);
    if (typeof l === 'string' || typeof r === 'string') {
      const ok = (v: unknown) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
      return ok(l) && ok(r) ? String(l) + String(r) : undefined;
    }
    if (typeof l === 'number' && typeof r === 'number') return l + r;
    return undefined;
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

/**
 * Resolves `name` the way JavaScript scoping does: walks up from `from` and returns the initializer of the
 * nearest enclosing `const/let/var name = ...`. Returns `shadowed: true` when a function parameter with that
 * name is hit first (value unknowable statically). The module-wide const map used elsewhere is name-only, so
 * two components that each declare `const tool = {...}` would otherwise both resolve to the first one.
 */
function findScopedInitializer(from: ts.Node, name: string): { expr?: ts.Expression; shadowed?: boolean } {
  let scope: ts.Node | undefined = from.parent;
  while (scope) {
    if (ts.isFunctionLike(scope) && scope.parameters.some((p) => ts.isIdentifier(p.name) && p.name.text === name)) {
      return { shadowed: true };
    }
    if (ts.isBlock(scope) || ts.isSourceFile(scope) || ts.isModuleBlock(scope)) {
      for (const stmt of scope.statements) {
        if (!ts.isVariableStatement(stmt)) continue;
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer) {
            return { expr: decl.initializer };
          }
        }
      }
    }
    scope = scope.parent;
  }
  return {};
}

function isIdentifierPromiseConsumedLater(declaration: ts.VariableDeclaration): boolean {
  if (!ts.isIdentifier(declaration.name)) return false;
  const name = declaration.name.text;
  const declarationStatement = statementForNode(declaration);
  const statement = declarationStatement?.parent;
  if (!declarationStatement || !statement || (!ts.isBlock(statement) && !ts.isSourceFile(statement))) return false;
  const statements = statement.statements;
  const declarationIndex = statements.findIndex((candidate) => candidate === declarationStatement);
  if (declarationIndex < 0) return false;

  for (const laterStatement of statements.slice(declarationIndex + 1)) {
    let sawUse = false;
    let handled = false;
    const visit = (node: ts.Node): void => {
      if (handled) return;
      if (ts.isIdentifier(node) && node.text === name) {
        // Ignore a property name or another declaration's binding.
        if (ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) return;
        if (ts.isVariableDeclaration(node.parent) && node.parent.name === node) return;
        sawUse = true;
        let current: ts.Node = node;
        while (current.parent) {
          const parent = current.parent;
          if (ts.isAwaitExpression(parent)) { handled = true; return; }
          if (ts.isReturnStatement(parent) && parent.expression === current) { handled = true; return; }
          if (ts.isVoidExpression(parent)) return; // void discards the promise; it does not handle rejection.
          if (ts.isPropertyAccessExpression(parent) && parent.expression === current) {
            const method = parent.name.text;
            if (method !== 'then' && method !== 'catch' && method !== 'finally') return;
            current = parent;
            continue;
          }
          if (ts.isCallExpression(parent) && parent.expression === current) {
            const callee = parent.expression;
            if (ts.isPropertyAccessExpression(callee)) {
              if (callee.name.text === 'catch' || (callee.name.text === 'then' && parent.arguments.length >= 2)) {
                handled = true;
                return;
              }
              current = parent;
              continue;
            }
          }
          if (ts.isArrayLiteralExpression(parent) && ts.isCallExpression(parent.parent)) {
            const allCall = parent.parent;
            if (ts.isPropertyAccessExpression(allCall.expression) || ts.isIdentifier(allCall.expression)) {
              let ancestor: ts.Node = allCall;
              while (ancestor.parent && (ts.isPropertyAccessExpression(ancestor.parent) || ts.isCallExpression(ancestor.parent))) {
                ancestor = ancestor.parent;
              }
              if (ancestor.parent && ts.isAwaitExpression(ancestor.parent)) handled = true;
              return;
            }
          }
          if (ts.isExpressionStatement(parent) || ts.isBlock(parent) || ts.isSourceFile(parent)) return;
          current = parent;
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(laterStatement);
    if (handled) return true;
    if (sawUse) return false; // First use does not await, return, or handle rejection.
  }
  return false;
}

function statementForNode(node: ts.Node): ts.Node | undefined {
  let current: ts.Node = node;
  while (current.parent && !ts.isStatement(current)) current = current.parent;
  return ts.isStatement(current) ? current : undefined;
}

function isCallAwaitedOrReturned(callExpr: ts.CallExpression): boolean {
  let current: ts.Node = callExpr;
  while (current.parent) {
    const parent = current.parent;
    if (ts.isAwaitExpression(parent)) return true;
    if (ts.isReturnStatement(parent) && parent.expression === current) return true;
    if (ts.isVoidExpression(parent)) return false;
    if (ts.isVariableDeclaration(parent) && parent.initializer === current) {
      return isIdentifierPromiseConsumedLater(parent);
    }
    if (ts.isPropertyAccessExpression(parent) && parent.expression === current) {
      const method = parent.name.text;
      if (method !== 'then' && method !== 'catch' && method !== 'finally') return false;
      current = parent;
      continue;
    }
    if (ts.isCallExpression(parent) && parent.expression === current) {
      if (ts.isPropertyAccessExpression(parent.expression)) {
        const method = parent.expression.name.text;
        if (method === 'catch' || (method === 'then' && parent.arguments.length >= 2)) return true;
        current = parent;
        continue;
      }
    }
    if (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isSatisfiesExpression(parent)) {
      current = parent;
      continue;
    }
    if (ts.isExpressionStatement(parent)) return false;
    current = parent;
  }
  return false;
}

function signalIsUsedInExecute(executeNode: ts.ArrowFunction | ts.FunctionExpression | ts.MethodDeclaration, _sourceFile: ts.SourceFile): boolean {
  const secondParam = executeNode.parameters[1];
  const body = executeNode.body;
  if (!secondParam || !body) return false;

  const contextNames = new Set<string>();
  const signalNames = new Set<string>();
  if (ts.isIdentifier(secondParam.name)) {
    contextNames.add(secondParam.name.text);
  } else if (ts.isObjectBindingPattern(secondParam.name)) {
    const binding = secondParam.name.elements.find((element) => {
      const propertyName = element.propertyName
        ? getPropName(element.propertyName)
        : ts.isIdentifier(element.name) ? element.name.text : '';
      return propertyName === 'signal';
    });
    if (binding && ts.isIdentifier(binding.name)) signalNames.add(binding.name.text);
  } else {
    return false;
  }

  const isSignalProperty = (expr: ts.Expression): boolean => {
    const value = unwrapExpr(expr);
    return (ts.isPropertyAccessExpression(value) && contextNames.has(value.expression.getText()) && value.name.text === 'signal') ||
      (ts.isElementAccessExpression(value) && ts.isIdentifier(value.expression) && contextNames.has(value.expression.text) &&
       value.argumentExpression !== undefined && ts.isStringLiteralLike(value.argumentExpression) && value.argumentExpression.text === 'signal');
  };

  // Resolve common local aliases such as `const sig = ctx.signal` and `const { signal } = ctx`.
  // The walk is AST-based, so valid usages like throwIfAborted(), reason, onabort, doWork(signal),
  // and [signal] all count as references without a brittle list of property names.
  let changed = true;
  while (changed) {
    changed = false;
    const visitAliases = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name)) {
        const initializer = unwrapExpr(node.initializer);
        const isContextAlias = ts.isIdentifier(initializer) && contextNames.has(initializer.text);
        const isSignalAlias = isSignalProperty(initializer);
        if (isContextAlias && !contextNames.has(node.name.text)) { contextNames.add(node.name.text); changed = true; }
        if (isSignalAlias && !signalNames.has(node.name.text)) { signalNames.add(node.name.text); changed = true; }
      }
      if (ts.isVariableDeclaration(node) && node.initializer && ts.isObjectBindingPattern(node.name)) {
        const initializer = unwrapExpr(node.initializer);
        if (!ts.isIdentifier(initializer) || !contextNames.has(initializer.text)) {
          ts.forEachChild(node, visitAliases);
          return;
        }
        for (const element of node.name.elements) {
          const propertyName = element.propertyName ? getPropName(element.propertyName) : ts.isIdentifier(element.name) ? element.name.text : '';
          if (propertyName === 'signal' && ts.isIdentifier(element.name) && !signalNames.has(element.name.text)) {
            signalNames.add(element.name.text); changed = true;
          }
        }
      }
      ts.forEachChild(node, visitAliases);
    };
    visitAliases(body);
  }

  let used = false;
  const visitUses = (node: ts.Node): void => {
    if (used) return;
    if (ts.isPropertyAccessExpression(node) && isSignalProperty(node)) {
      used = true;
      return;
    }
    if (ts.isElementAccessExpression(node) && isSignalProperty(node)) {
      used = true;
      return;
    }
    if (ts.isIdentifier(node) && signalNames.has(node.text)) {
      const parent = node.parent;
      const isBindingName = (ts.isParameter(parent) && parent.name === node) ||
        (ts.isVariableDeclaration(parent) && parent.name === node) ||
        (ts.isBindingElement(parent) && parent.name === node);
      const isPropertyKey = (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
        (ts.isPropertyAssignment(parent) && parent.name === node) ||
        (ts.isMethodDeclaration(parent) && parent.name === node);
      if (!isBindingName && !isPropertyKey) { used = true; return; }
    }
    ts.forEachChild(node, visitUses);
  };
  visitUses(body);
  return used;
}

async function resolveObjectLiteral(
  expression: ts.Expression, fromNode: ts.Node, currentFile: string, visited = new Set<string>()
): Promise<ts.ObjectLiteralExpression | undefined> {
  const unwrapped = unwrapExpr(expression);
  if (ts.isObjectLiteralExpression(unwrapped)) return unwrapped;
  if (!ts.isIdentifier(unwrapped)) return undefined;
  const key = `${currentFile}::${unwrapped.text}`;
  if (visited.has(key)) return undefined;
  visited.add(key);
  const scoped = findScopedInitializer(fromNode, unwrapped.text);
  if (scoped.shadowed) return undefined;
  if (scoped.expr) return resolveObjectLiteral(scoped.expr, fromNode, currentFile, visited);
  const mod = await loadModuleSymbols(currentFile);
  const initializer = mod?.consts.get(unwrapped.text);
  return initializer ? resolveObjectLiteral(initializer, fromNode, currentFile, visited) : undefined;
}

async function objectHasProperty(
  object: ts.ObjectLiteralExpression, propertyName: string, fromNode: ts.Node, currentFile: string, visited = new Set<ts.Node>()
): Promise<boolean> {
  if (visited.has(object)) return false;
  visited.add(object);
  for (const property of object.properties) {
    if (ts.isPropertyAssignment(property) && getPropName(property.name) === propertyName) return true;
    if (ts.isShorthandPropertyAssignment(property) && property.name.text === propertyName) return true;
    if (ts.isSpreadAssignment(property)) {
      const spread = await resolveObjectLiteral(property.expression, fromNode, currentFile);
      if (spread && await objectHasProperty(spread, propertyName, fromNode, currentFile, visited)) return true;
    }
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
        : absFile.endsWith('.js') || absFile.endsWith('.mjs') || absFile.endsWith('.cjs')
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
      const isNavigator =
        (ts.isIdentifier(target) && target.text === 'navigator') ||
        (ts.isPropertyAccessExpression(target) && target.name.text === 'navigator');
      if (isNavigator) {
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
          specCase: 'legacy-tool-event',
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
        specCase: methodName === 'unregisterTool' ? 'unregister-tool' : 'removed-context-method',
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
        const scoped = findScopedInitializer(node, unwrappedFirst.text);
        if (scoped.shadowed) continue; // wrapper parameter: the real tool object is at the wrapper's call sites
        if (scoped.expr) {
          resolvedToolObj = (await evalLiteral(scoped.expr, absFile)) as Record<string, unknown> | undefined;
          const unwrappedDecl = unwrapExpr(scoped.expr);
          if (ts.isObjectLiteralExpression(unwrappedDecl)) {
            executeNode = getObjectProp(unwrappedDecl, 'execute');
          }
        } else {
          // Imported / top-level binding
          resolvedToolObj = (await evalLiteral(unwrappedFirst, absFile)) as Record<string, unknown> | undefined;
          const localDecl = mod.consts.get(unwrappedFirst.text);
          if (localDecl && ts.isObjectLiteralExpression(unwrapExpr(localDecl))) {
            executeNode = getObjectProp(unwrapExpr(localDecl) as ts.ObjectLiteralExpression, 'execute');
          }
        }
      }

      if (!resolvedToolObj || typeof resolvedToolObj.name !== 'string') continue;

      let hasAbortSignalOption = false;
      let exposedTo: string[] | undefined;
      let optionsCannotBeResolved = false;
      const secondArg = node.arguments[1];
      if (secondArg) {
        const optionsObject = await resolveObjectLiteral(secondArg, node, absFile);
        if (optionsObject) {
          hasAbortSignalOption = await objectHasProperty(optionsObject, 'signal', node, absFile);
          const optsVal = (await evalLiteral(optionsObject, absFile)) as Record<string, unknown> | undefined;
          if (optsVal && Array.isArray(optsVal.exposedTo)) {
            exposedTo = optsVal.exposedTo.filter((v): v is string => typeof v === 'string');
          }
        } else {
          optionsCannotBeResolved = true;
        }
      }

      // An unresolved options expression or wrapper is explicitly marked unknown instead of silently
      // asserting that an AbortSignal is present or absent.
      const isWrapperCall = !isModelContext && methodName !== 'registerTool';
      const abortSignalOptionUnknown = isWrapperCall || optionsCannotBeResolved;
      if (abortSignalOptionUnknown) hasAbortSignalOption = false;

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
          executeUsesSignal = signalIsUsedInExecute(executeNode as ts.ArrowFunction | ts.FunctionExpression | ts.MethodDeclaration, sf);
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
        abortSignalOptionUnknown,
        isAwaited: isCallAwaitedOrReturned(node),
        executeIsAsync,
        executeUsesSignal,
        executeSourceText,
      });
    }
  }

  return { tools, patternHits };
}
