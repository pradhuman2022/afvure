// The functions of each JavaScript file under <root>, named the way the SWARM-CG micro-benchmark names them, with their lines: a ruler for eval/micro.py.
//   NODE_PATH=<global node_modules> node eval/judge/js_units.cjs <root> > units.json      { "<file>": [{name, line, end, kind}] }
const ts = require("typescript"), fs = require("fs"), path = require("path");
const root = path.resolve(process.argv[2]), out = {};
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? (e.name === "node_modules" ? [] : walk(path.join(d, e.name))) : /\.(js|mjs|cjs)$/.test(e.name) ? [path.join(d, e.name)] : []);
for (const file of walk(root)) {
  const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.JS), units = [], count = { n: 0 };
  const line = p => sf.getLineAndCharacterOfPosition(p).line + 1;
  const join = parts => parts.reduce((a, p) => a && !p.startsWith("[") ? a + "." + p : a + p, "");  // Cls[Symbol.iterator], not Cls.[Symbol.iterator]
  const add = (name, n, kind) => units.push({ name, line: line(n.getStart(sf)), end: line(n.getEnd()), kind });
  const key = n => n && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isPrivateIdentifier(n)) ? n.text : n && ts.isComputedPropertyName(n) ? `[${n.expression.getText(sf)}]` : null;
  const visit = (n, scope, holder) => {  // scope: the names around n;  holder: the variable an object literal is kept in
    let inner = scope, hold = null;
    if (ts.isFunctionDeclaration(n) && n.name) { inner = [...scope, n.name.text]; add(join(inner), n, "function"); }
    else if (ts.isClassDeclaration(n) && n.name || ts.isClassExpression(n) && (n.name || holder)) { inner = [...scope, n.name ? n.name.text : holder]; add(join(inner), n, "class"); }
    else if (ts.isConstructorDeclaration(n)) { inner = [...scope, "constructor"]; add(join(inner), n, "function"); }
    else if ((ts.isMethodDeclaration(n) || ts.isGetAccessor(n) || ts.isSetAccessor(n)) && key(n.name)) { inner = [...scope, key(n.name)]; add(join(inner), n, "function"); }
    else if (ts.isArrowFunction(n)) { inner = [...scope, `<arrow${++count.n}>`]; add(join(inner), n, "function"); }
    else if (ts.isFunctionExpression(n)) { inner = [...scope, n.name ? n.name.text : holder || `<anonymous${++count.n}>`]; add(join(inner), n, "function"); }
    else if (ts.isObjectLiteralExpression(n) && holder) inner = [...scope, holder];
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) hold = n.name.text;
    else if (ts.isPropertyAssignment(n) || ts.isPropertyDeclaration(n)) hold = key(n.name);
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left)) hold = n.left.name.text;
    ts.forEachChild(n, c => visit(c, inner, c === n.initializer || c === n.right ? hold : null));
  };
  visit(sf, [], null);
  out[path.relative(root, file)] = [{ name: "", line: 1, end: line(sf.getEnd()), kind: "file" }, ...units];
}
console.log(JSON.stringify(out));
