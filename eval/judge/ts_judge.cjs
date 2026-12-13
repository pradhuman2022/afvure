// The TypeScript compiler as the judge of a call map for TypeScript and JavaScript: every call the type checker can resolve, with the function it lands on.
// Usage: NODE_PATH=<folder holding the typescript package> node ts_judge.cjs <root> > truth.json      Nothing in the tree is run.
const ts = require('typescript'), fs = require('fs'), path = require('path');
const root = path.resolve(process.argv[2]);
const names = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/.test(e.name) && !/\.d\.[mc]?ts$/.test(e.name)) names.push(p);
  }
})(root);
const program = ts.createProgram(names, { allowJs: true, checkJs: false, noEmit: true, target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true, resolveJsonModule: true, skipLibCheck: true, strict: false, types: [], jsx: ts.JsxEmit.Preserve, maxNodeModuleJsDepth: 0 });
const checker = program.getTypeChecker(), mine = new Set(names);
const rel = sf => path.relative(root, sf.fileName).split(path.sep).join('/');
const line = (sf, pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;
const units = [], classes = [], edges = [], dynsites = [], refs = new Set(), unitOf = new Map(), classOf = new Map();
const isFn = n => n && (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n) || ts.isConstructorDeclaration(n) || ts.isGetAccessor(n) || ts.isSetAccessor(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n));
const className = c => c.name?.text ?? (c.parent && ts.isVariableDeclaration(c.parent) && ts.isIdentifier(c.parent.name) ? c.parent.name.text : '');
const propName = n => n && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isPrivateIdentifier(n)) ? n.text : '';

function nameOf(fn) {  // the name a function goes by, and the node whose lines it covers; null for a function with no name (a callback written in place)
  const owner = fn.parent && (ts.isClassLike(fn.parent) || ts.isInterfaceDeclaration(fn.parent)) ? (ts.isClassLike(fn.parent) ? className(fn.parent) : fn.parent.name.text) : '';
  if (ts.isConstructorDeclaration(fn)) return [owner + '.constructor', fn];
  if (ts.isMethodDeclaration(fn) || ts.isGetAccessor(fn) || ts.isSetAccessor(fn) || ts.isMethodSignature(fn)) {
    const lit = fn.parent && ts.isObjectLiteralExpression(fn.parent);
    return propName(fn.name) ? [(owner && !lit ? owner + '.' : '') + propName(fn.name), fn] : null;
  }
  if (ts.isFunctionDeclaration(fn)) return fn.name ? [fn.name.text, fn] : null;
  let p = fn.parent;
  while (p && (ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression?.(p))) p = p.parent;
  if (!p) return null;
  if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return [p.name.text, p.parent?.parent && ts.isVariableStatement(p.parent.parent) ? p.parent.parent : p];
  if (ts.isPropertyDeclaration(p) && propName(p.name)) return [(ts.isClassLike(p.parent) && className(p.parent) ? className(p.parent) + '.' : '') + propName(p.name), p];
  if (ts.isPropertyAssignment(p) && propName(p.name)) return [propName(p.name), p];
  if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.right === fn || ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    const l = p.left;
    if (ts.isPropertyAccessExpression(l)) return [l.name.text, p];
    if (ts.isIdentifier(l)) return [l.text, p];
  }
  return fn.name && ts.isFunctionExpression(fn) ? [fn.name.text, fn] : null;
}

for (const sf of program.getSourceFiles()) {
  if (!mine.has(sf.fileName)) continue;
  (function list(n) {
    if (ts.isClassLike(n) && className(n)) { classOf.set(n, classes.length); classes.push({ id: classes.length, file: rel(sf), line: line(sf, n.getStart(sf)), end: line(sf, n.end), name: className(n) }); }
    if (isFn(n) || ts.isMethodSignature(n)) {
      const got = nameOf(n);
      if (got) {
        const decl = ts.isMethodSignature(n) || !n.body;
        unitOf.set(n, units.length);
        units.push({ id: units.length, file: rel(sf), line: line(sf, got[1].getStart(sf)), end: line(sf, got[1].end), name: got[0], same: -1, ...(decl ? { decl: true } : {}), ...(ts.isGetAccessor(n) || ts.isSetAccessor(n) ? { acc: true } : {}) });  // acc: runs on a property read or write, which is not written as a call
      }
    }
    ts.forEachChild(n, list);
  })(sf);
}

// the classes below each class or interface, to know every method a call through a parent may land on
const below = new Map();
for (const c of classOf.keys()) for (const h of c.heritageClauses ?? []) for (const t of h.types) {
  let s = checker.getSymbolAtLocation(t.expression);
  if (s && s.flags & ts.SymbolFlags.Alias) s = checker.getAliasedSymbol(s);
  for (const d of s?.declarations ?? []) if (ts.isClassLike(d) || ts.isInterfaceDeclaration(d)) (below.get(d) ?? below.set(d, []).get(d)).push(c);
}
function overrides(member) {  // the same member on every class below the one that declares it
  const owner = member.parent, name = propName(member.name), out = [], seen = new Set();
  if (!owner || !name || !(ts.isClassLike(owner) || ts.isInterfaceDeclaration(owner))) return out;
  const todo = [...(below.get(owner) ?? [])];
  for (const c of todo) {
    if (seen.has(c)) continue;
    seen.add(c);
    for (const m of c.members) if (propName(m.name) === name) { const f = isFn(m) ? m : m.initializer && isFn(m.initializer) ? m.initializer : null; if (f && unitOf.has(f)) out.push(unitOf.get(f)); }
    todo.push(...(below.get(c) ?? []));
  }
  return [...new Set(out)].sort((a, b) => a - b);
}
function body(d) {  // an overload or a declaration without a body -> the one that has the body
  if (d && (ts.isFunctionDeclaration(d) || ts.isMethodDeclaration(d) || ts.isConstructorDeclaration(d)) && !d.body && !(ts.getCombinedModifierFlags(d) & ts.ModifierFlags.Abstract)) {
    const s = d.symbol ?? checker.getSymbolAtLocation(d.name ?? d);
    return s?.declarations?.find(x => x.body && x.kind === d.kind) ?? d;
  }
  return d;
}
function fnOfSymbol(s) {  // a name bound to a function written in the tree
  if (s && s.flags & ts.SymbolFlags.Alias) s = checker.getAliasedSymbol(s);
  for (const d of s?.declarations ?? []) {
    if (isFn(d) && unitOf.has(body(d))) return body(d);
    const init = (ts.isVariableDeclaration(d) || ts.isPropertyDeclaration(d) || ts.isPropertyAssignment(d)) ? d.initializer : ts.isBinaryExpression(d) ? d.right : ts.isPropertyAccessExpression(d) && ts.isBinaryExpression(d.parent) ? d.parent.right : null;
    let f = init;
    while (f && (ts.isParenthesizedExpression(f) || ts.isAsExpression(f))) f = f.expression;
    if (f && isFn(f) && unitOf.has(f)) return f;
  }
  return null;
}

for (const sf of program.getSourceFiles()) {
  if (!mine.has(sf.fileName)) continue;
  (function visit(n, cur) {
    if (unitOf.has(n)) cur = unitOf.get(n);
    if (cur !== undefined && (ts.isCallExpression(n) || ts.isNewExpression(n))) {
      const ex = n.expression, at = line(sf, n.getStart(sf));
      const nameNode = ts.isPropertyAccessExpression(ex) ? ex.name : ex;
      const called = ts.isIdentifier(nameNode) || ts.isPrivateIdentifier(nameNode) ? nameNode.text : '';
      let d;
      try { d = checker.getResolvedSignature(n)?.declaration; } catch { d = undefined; }
      if (d && ts.isJSDocSignature?.(d)) d = undefined;
      d = body(d);
      let target = d && (ts.isMethodSignature(d) || isFn(d)) ? d : null;
      if (!target || !unitOf.has(target)) { let s; try { s = checker.getSymbolAtLocation(nameNode); } catch {} target = fnOfSymbol(s) ?? target; }
      if (ts.isNewExpression(n)) {
        let s; try { s = checker.getSymbolAtLocation(ex); } catch {}
        if (s && s.flags & ts.SymbolFlags.Alias) s = checker.getAliasedSymbol(s);
        const c = s?.declarations?.find(x => ts.isClassLike(x) && classOf.has(x));
        if (c) edges.push({ from: cur, to: target && unitOf.has(target) && ts.isConstructorDeclaration(target) ? unitOf.get(target) : -1, cls: classOf.get(c), line: at, kind: 'new' });
        else if (!s || !(s.declarations ?? []).length || mine.has(s.declarations[0].getSourceFile().fileName)) dynsites.push([cur, called, at]);
      } else if (target && unitOf.has(target)) {
        const also = (ts.isMethodDeclaration(target) || ts.isMethodSignature(target) || ts.isGetAccessor(target)) ? overrides(target) : [];
        edges.push({ from: cur, to: unitOf.get(target), line: at, kind: units[unitOf.get(target)].decl ? 'dyn' : 'static', ...(also.length ? { also } : {}) });
      } else if (d && !mine.has(d.getSourceFile().fileName) && (ts.isMethodDeclaration(d) || ts.isMethodSignature(d)) && overrides(d).length) {
        edges.push({ from: cur, to: -1, line: at, kind: 'dyn', also: overrides(d) });  // declared in a library: the methods of the tree that override it are where it may land
      } else if (!d || mine.has(d.getSourceFile().fileName)) dynsites.push([cur, called, at]);  // no declaration, or one in the tree that is not a named function: the checker cannot say where this lands
    }
    if (cur !== undefined && ts.isIdentifier(n) && !(n.parent.name === n && !ts.isPropertyAccessExpression(n.parent))) {  // a function named as a value (handed on, kept), not called here
      const top = ts.isPropertyAccessExpression(n.parent) && n.parent.name === n ? n.parent : n;
      if (!((ts.isCallExpression(top.parent) || ts.isNewExpression(top.parent)) && top.parent.expression === top)) {
        let f; try { f = fnOfSymbol(checker.getSymbolAtLocation(n)); } catch {}
        if (f && unitOf.get(f) !== cur) refs.add(cur + ' ' + unitOf.get(f));
      }
    }
    ts.forEachChild(n, c => visit(c, cur));
  })(sf, undefined);
}
process.stdout.write(JSON.stringify({ lang: 'ts', files: names.map(f => path.relative(root, f).split(path.sep).join('/')), units, classes, edges, dynsites, refs: [...refs].map(r => r.split(' ').map(Number)) }));
