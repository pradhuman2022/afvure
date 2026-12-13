"""The code map: what is in each file and what leads to what. One engine for every language; plain code, nothing is run, no AI.

    build(root, cache=None) -> {"nodes": [...], "edges": [...], "calls": [...], "files": {...}}

How one engine reads every language. A language is a Tree-sitter grammar and one row in LANGS (its file endings). Nothing else is written per
language: the kinds of node that matter (a function, a class, a call, an import, an assignment) are picked from the grammar's own list of node
kinds by how grammars name them (function_definition, method_declaration, call_expression, ...), and what is inside them is read through the
field names grammars share (name, parameters, arguments, left, right, type). A grammar that names things differently gets less, never wrong.

Two steps.
1. Per file, alone (so it is saved under the file's hash and never redone for an unchanged file): its definitions, calls, assignments, imports.
2. Across files: each call is placed by evidence, and the edge says which evidence ("how"), strongest first:
     scope    a function of the same file, or one written inside the caller
     import   the name comes from an import that points at a file of this project
     self     a method of the caller's own class, or one it inherits
     typed    the object's class is written: a type note, or  x = Class(...)
     flow     the class or the function arrived through an argument of a call we placed
     child    a child class's own version of a method placed by typed or flow; it may be the one that runs
     folder   a definition in the same folder (languages that share a folder without importing)
     named    the object is named like exactly one class that has the method (store -> Store)
     only     only one class in the project has a method by this name
   How often each kind of evidence is right is measured against a real run (tests/accuracy), so a reader can choose how far to trust an edge.
"""
import functools
import hashlib
import importlib
import json
import posixpath
import re
import sqlite3
from pathlib import Path

from tree_sitter import Language, Parser, Query, QueryCursor

from .scanner import build_tree

VERSION = "17"  # part of every saved file's key: change it when what step 1 keeps changes

# file ending -> (grammar package, the function in it that gives the language). Adding a language is adding its package and a row here.
LANGS = {".py": ("tree_sitter_python", "language"),
         ".js": ("tree_sitter_javascript", "language"), ".mjs": ("tree_sitter_javascript", "language"),
         ".cjs": ("tree_sitter_javascript", "language"), ".jsx": ("tree_sitter_javascript", "language"),
         ".ts": ("tree_sitter_typescript", "language_typescript"), ".tsx": ("tree_sitter_typescript", "language_tsx"),
         ".go": ("tree_sitter_go", "language"), ".java": ("tree_sitter_java", "language"), ".rb": ("tree_sitter_ruby", "language"),
         ".php": ("tree_sitter_php", "language_php"), ".rs": ("tree_sitter_rust", "language"), ".cs": ("tree_sitter_c_sharp", "language"),
         ".c": ("tree_sitter_c", "language"), ".h": ("tree_sitter_c", "language"),
         ".cc": ("tree_sitter_cpp", "language"), ".cpp": ("tree_sitter_cpp", "language"), ".hpp": ("tree_sitter_cpp", "language")}

# How grammars name the kinds of node we read. These are the whole of what the engine knows about languages.
KINDS = {
    "fn": r"^(abstract_)?(function|method|constructor|destructor|func|generator_function|local_function|singleton_method)"
          r"(_(definition|declaration|item|signature|signature_item|statement|elem|spec))?$",
    "lit": r"^(arrow_function|function_expression|func_literal|lambda_expression|closure_expression|anonymous_function|anonymous_method_expression)$",
    "cls": r"^(abstract_)?(class|interface|struct|trait|enum|module|object|protocol|record|union|impl|extension|mod)"
           r"(_(definition|declaration|specifier|item))?$|^(type_spec|singleton_class)$",
    "call": r"^(call|call_expression|method_invocation|invocation_expression|function_call_expression|member_call_expression|scoped_call_expression"
            r"|nullsafe_member_call_expression|macro_invocation|new_expression|object_creation_expression|method_call_expression)$",
    "imp": r"import|^use_declaration$|^using_directive$|^namespace_use_declaration$|^preproc_include$|^(require|include)(_once)?_expression$|^export_statement$",
    "bind": r"^(assignment|assignment_expression|assignment_statement|augmented_assignment|variable_declarator|var_spec|const_spec|let_declaration"
            r"|short_var_declaration|init_declarator|field_definition|public_field_definition|property_declaration|declaration|field_declaration)$",  # field_declaration: a struct's field and its type
    "deco": r"^(decorator|annotation|marker_annotation|attribute_item|attribute)$",
    "ret": r"^(return_statement|return_expression)$",
    "loop": r"^(for_statement|for_in_statement|for_in_clause|enhanced_for_statement|foreach_statement|range_clause|for_expression|for)$",
}
ME = {"self", "this", "cls", "super", "Self", "$this"}  # how a method names its own object
INIT = ("__init__", "constructor", "initialize", "__construct", "new")  # how a class names its set-up function
LOADERS = {"require", "require_relative", "require_once", "include", "include_once", "import", "load", "importScripts"}  # calls that import
NOISE = {"import", "from", "as", "use", "using", "static", "const", "let", "var", "type", "require", "include", "package", "pub", "crate",
         "super", "self", "export", "default", "namespace", "function", "extern", "mod", "define", "typeof"}
NO_FOLDER = {"tree_sitter_python", "tree_sitter_javascript"}  # languages where being in the same folder brings no names
OPEN = re.compile(r"^(any|Any|object|Object|interface|unknown|dynamic|var|auto|void|[A-Z])$")  # a type that says nothing about what the object is
INDEX = {"__init__", "index", "mod", "lib", "main"}  # a file by one of these names stands for its folder
BUILTINS = {"tree_sitter_python": frozenset(dir(__builtins__) if not isinstance(__builtins__, dict) else __builtins__),
            "tree_sitter_javascript": frozenset("require setTimeout setInterval clearTimeout clearInterval parseInt parseFloat String Number Boolean "
                                                "Array Object Promise Error Date Symbol BigInt isNaN fetch encodeURIComponent decodeURIComponent".split())}
BUILTINS["tree_sitter_typescript"] = BUILTINS["tree_sitter_javascript"]
WORD = re.compile(r"[A-Za-z_$][\w$]*")
_SPEC = {}


def _spec(ext: str):
    """The parser for a file ending, and one query that finds every node we read, in the grammar's own speed. None if the grammar is not installed."""
    if ext not in _SPEC:
        try:
            lang = Language(getattr(importlib.import_module(LANGS[ext][0]), LANGS[ext][1])())
        except (ImportError, AttributeError):
            _SPEC[ext] = None
            return None
        named = {lang.node_kind_for_id(i) for i in range(lang.node_kind_count) if lang.node_kind_is_named(i) and lang.node_kind_is_visible(i)}
        kinds, parts = {}, []
        for cat, rx in KINDS.items():
            for k in sorted(named):
                if re.search(rx, k) and k not in kinds:
                    try:
                        Query(lang, f"({k}) @x")
                    except Exception:  # a kind the grammar lists but never makes
                        continue
                    kinds[k] = cat
                    parts.append(f"({k}) @{cat}")
        _SPEC[ext] = (Parser(lang), Query(lang, "\n".join(parts)), kinds, BUILTINS.get(LANGS[ext][0], frozenset()))
    return _SPEC[ext]


def _text(n) -> str:
    return n.text.decode(errors="replace")


def _field(n, *names):
    for f in names:
        if (c := n.child_by_field_name(f)) is not None:
            return c


def norm(t: str) -> str:
    """A name as written, made the same across languages: a.b.c, with an earlier call in a chain written as ()."""
    t = re.sub(r"^\s*(new|await)\s+", "", t)
    t = re.sub(r"\s+", "", t).replace("?.", ".").replace("!.", ".").replace("::", ".").replace("->", ".").replace("\\", ".").lstrip("&*.")
    out, depth = [], 0
    for ch in t:  # what is inside brackets is not part of the name
        if ch in "([":
            if not depth:
                out.append("()" if ch == "(" else "[]")
            depth += 1
        elif ch in ")]":
            depth = max(depth - 1, 0)
        elif not depth:
            out.append(ch)
    t = "".join(out).replace("$this", "this").lstrip("$")
    t = "self." + t[1:] if t.startswith("@") else t  # an object's own field in Ruby
    if len(t) <= 80 and re.fullmatch(r"[\w$.()\[\]#]+", t):  # #name: a private member in JavaScript
        return t
    last = WORD.findall(t)
    return "(...)." + last[-1] if last else "(...)"


def _strings(n, stop, out):
    """The text inside the string arguments of a call; what an inner call or function holds is not this call's."""
    for c in n.children:
        t = c.type
        if t in stop:
            continue
        if "string" in t and (t.endswith(("content", "fragment")) or not c.named_child_count):
            s = _text(c).strip("'\"`")
            if s:
                out.append(s)
        else:
            _strings(c, stop, out)
    return out


BODY = re.compile(r'''("""|\'\'\').*?\1|"[^"\n]*"|#[^\n]*|//[^\n]*|\.\.\.|\bpass\b|[\s{};:]''', re.S)  # what an empty body may still hold: a note, pass, ...


def _idents(n, out, stop, cap=200):
    """The names written inside a table, a list or a tuple: not its keys, not its strings, and not what a call inside it returns."""
    for c in n.children:
        if len(out) >= cap or "string" in c.type or c.type == "comment" or c.type in stop:
            continue
        if c.type.endswith("identifier") or c.type == "constant":
            if n.child_by_field_name("key") != c:
                out.append(_text(c))
        elif c.type.startswith(("attribute", "member", "field_expression", "selector", "scoped")):  # a.b is one name, not the names a and b
            if re.fullmatch(r"[\w$.:]+", t := _text(c)) and n.child_by_field_name("key") != c:
                out.append(norm(t))
        elif not c.type.endswith("subscript"):
            _idents(c, out, stop, cap)
    return out


def _name_of(n) -> str:
    """The name a definition gives itself, wherever its grammar keeps it."""
    c = _field(n, "name")
    while c is None and (d := _field(n, "declarator")) is not None:  # C keeps the name under its declarators, C++ as Class::method
        n, c = d, d if d.type.endswith("identifier") else _field(d, "name")
    if c is None and n.type == "impl_item":
        c = _field(n, "type")
    return norm(_text(c)) if c is not None else ""


def _params(n, fields=None):
    while (ps := _field(n, "parameters")) is None and (d := _field(n, "declarator")) is not None:
        n = d
    out = []
    for c in (ps.named_children if ps is not None else ()):
        nm = _field(c, "name", "pattern", "declarator") or (c if c.type.endswith("identifier") else next((x for x in c.named_children if x.type.endswith("identifier")), None))
        if nm is not None and c.type != "comment":
            t = _field(c, "type")
            out.append([WORD.findall(_text(nm))[-1] if WORD.search(_text(nm)) else "", _text(t)[:80] if t is not None else ""])
            if fields is not None and out[-1][1] and re.match(r"(private|public|protected|readonly)\b", _text(c)):
                fields.append(out[-1])  # TypeScript: the parameter is a field of the object as well
    return out


def read(rel: str, src: bytes) -> dict | None:
    """Step 1: everything one file says, on its own. Plain data, so it can be saved."""
    spec = _spec(posixpath.splitext(rel)[1])
    if spec is None:
        return None
    parser, query, kinds, _ = spec
    root = parser.parse(src).root_node
    found = QueryCursor(query).captures(root)
    stop = {k for k, c in kinds.items() if c in ("call", "fn", "lit", "cls")}
    events = []
    for cat, ns in found.items():
        for n in ns:
            start = n.start_byte
            if cat in ("fn", "cls") and n.parent is not None:  # what is written above a definition to dress it belongs to it
                p = n.parent
                if "decorated" in p.type:
                    start = p.start_byte
                else:
                    s = n.prev_named_sibling
                    while s is not None and kinds.get(s.type) == "deco":
                        start, s = s.start_byte, s.prev_named_sibling
            events.append((start, -n.end_byte, cat, n))
    events.sort(key=lambda e: e[:2])

    defs, calls, binds, refs, imports, local, renamed, main = [], [], [], [], [], {}, {}, []
    stack, seen = [], set()  # stack: (end byte, name with its containers, byte where its own text starts)

    def owner():
        return stack[-1][1] if stack else ""

    def call_fact(n, deco):
        fn = _field(n, "function")
        if fn is not None:
            callee = norm(_text(fn))
        else:
            recv, nm = _field(n, "object", "receiver", "scope"), _field(n, "name", "method", "macro", "constructor", "type")
            if nm is None and ("new" in n.type or "creation" in n.type):  # new Thing(...) with the class as a bare child
                nm = next((c for c in n.named_children if c.type.endswith(("name", "identifier"))), None)
            callee = norm((_text(recv) + "." if recv is not None else "") + _text(nm)) if nm is not None else norm(_text(n).split("(")[0])
        args = _field(n, "arguments") or next((c for c in n.children if "argument" in c.type), None)
        out = []
        for i, a in enumerate(args.named_children if args is not None else ()):
            v = _field(a, "value") or a
            key = _text(k) if (k := _field(a, "name", "key")) is not None and v is not a else i
            if kinds.get(v.type) == "call":
                f2 = _field(v, "function", "constructor", "type", "name")
                out.append([key, "call", norm(_text(f2)) if f2 is not None else ""])
            elif kinds.get(v.type) in ("lit", "fn"):
                out.append([key, "fn", f"{callee.rsplit('.', 1)[-1]}@{n.start_point[0] + 1}"])
            elif re.fullmatch(r"[\w$.@]+", t := _text(v)) and not t[0].isdigit():
                out.append([key, "name", norm(t)])
        return {"o": owner(), "callee": callee, "line": n.start_point[0] + 1, "strings": _strings(args if args is not None else n, stop, []),
                "args": out, "deco": deco, "new": "new" in n.type or "creation" in n.type}

    def called(v):  # the name a call is made by, when the call is a value: x = make()   return make()
        f2 = _field(v, "function", "constructor", "type") or _field(v, "name", "method") or next((c for c in v.named_children if c.type.endswith(("name", "identifier"))), None)
        recv = _field(v, "object", "receiver", "scope") if _field(v, "function") is None else None
        return norm((_text(recv) + "." if recv is not None else "") + _text(f2)) if f2 is not None else ""

    for start, _, cat, n in events:
        if n.parent is None or (n.start_byte, n.end_byte, cat) in seen:
            continue
        seen.add((n.start_byte, n.end_byte, cat))
        while stack and stack[-1][0] <= start:
            stack.pop()
        line = n.start_point[0] + 1
        if cat in ("fn", "lit", "cls"):
            name, p, used = _name_of(n), n.parent, False
            if cat == "lit" and not name:  # a function written in place: named by what holds it, or by the call that takes it
                holder = _field(p, "name", "left", "key") if p.child_by_field_name("value") == n or p.child_by_field_name("right") == n else None
                if holder is not None:
                    name = norm(_text(holder)).rsplit(".", 1)[-1]
                elif "argument" in p.type and p.parent is not None and kinds.get(p.parent.type) == "call":
                    f = _field(p.parent, "function", "name", "method")
                    name, used = f"{norm(_text(f)).rsplit('.', 1)[-1] if f is not None else 'fn'}@{p.parent.start_point[0] + 1}", True
            if cat == "cls" and n.type.endswith("specifier") and _field(n, "body") is None:
                continue  # a struct only being mentioned
            if cat == "cls" and n.type.startswith("mod") and _field(n, "body") is None and name:
                imports.append({"words": [name], "paths": [], "rel": 1, "line": line})  # mod store;  the file beside this one
                continue
            if not name or name.startswith("("):
                continue
            recv, me = _field(n, "receiver"), None  # Go writes the class a method belongs to beside it:  func (s *Store) Save()
            if recv is not None and (w := WORD.findall(_text(recv))):
                name, me = f"{w[-1]}.{name}", [w[0], w[-1]] if len(w) > 1 else None
            q = f"{owner()}.{name}" if owner() and "." not in name else name
            sup = _field(n, "superclasses", "superclass", "interfaces", "trait") or next((c for c in n.children if c.type in ("class_heritage", "base_list", "base_class_clause", "extends_clause", "super_interfaces")), None)
            ret = _field(n, "return_type", "result") or (_field(n, "type") if cat == "fn" else None)
            defs.append({"q": q, "kind": "class" if cat == "cls" else "function", "name": name.rsplit(".", 1)[-1], "line": src[:start].count(b"\n") + 1,
                         "end": n.end_point[0] + 1, "params": _params(n, fields := []) if cat != "cls" else [], "ret": _text(ret)[:80] if ret is not None else "",
                         "bases": [w for w in WORD.findall(_text(sup)) if w not in ("extends", "implements", "public", "private", "protected", "virtual")] if sup is not None and cat == "cls" else [],
                         "by": owner() if used else None, "me": me, "bare": cat != "cls" and ((body := _field(n, "body")) is None or not BODY.sub("", _text(body)[:2000]))})
            local.setdefault(q, []).extend(p[0] for p in defs[-1]["params"])
            if cat != "cls":
                binds.extend({"o": q, "left": f"this.{f[0]}", "kind": "", "right": "", "type": f[1], "line": line} for f in fields)
            obj = p.parent if cat == "lit" and p.child_by_field_name("value") == n else p if cat == "fn" else None  # { dim: (s) => ... }  { dim(s) { ... } }
            if obj is not None and obj.parent is not None and obj.parent.child_by_field_name("value") == obj and (x := _field(obj.parent, "name")) is not None \
                    and x.type.endswith("identifier"):
                binds.append({"o": owner(), "left": f"{_text(x)}.{name}", "kind": "name", "right": name, "type": "", "line": line})  # c.dim is that function
            stack.append((n.end_byte, q, n.start_byte))
        elif cat == "call":
            c = call_fact(n, bool(stack) and n.start_byte < stack[-1][2])
            if c["callee"].rsplit(".", 1)[-1] in LOADERS and c["strings"]:  # require('./x'): an import written as a call
                st = n
                while st.parent is not None and st.parent.parent is not None and not st.type.endswith(("statement", "declaration")):
                    st = st.parent
                if st.end_point[0] > st.start_point[0] + 3:  # import('x').Frame written inside a class: the line it is on, not the class around it
                    st = n
                imports.append({"words": [w for w in WORD.findall(re.sub(r"(['\"`]).*?\1", " ", _text(st))) if w not in NOISE and w not in LOADERS], "paths": c["strings"][:1], "rel": 0, "line": line})
            else:
                calls.append(c)
        elif cat == "deco":  # @Get("/x")  [HttpPost("/x")]  #[get("/x")]: written above a definition, read as a call that carries its text
            if n.type == "attribute" and (_field(n, "name") is None or (n.parent is not None and n.parent.type == "attribute_item")):
                continue  # a.b in Python is also called an attribute; Rust's is read through the item that holds it
            if any(kinds.get(c.type) == "call" for c in n.named_children):
                continue  # @app.post("/x") is already a call
            inner = n.named_children[0] if n.type == "attribute_item" and n.named_child_count else n
            nm = _field(inner, "name") or next((c for c in inner.named_children if c.type.endswith("identifier")), None)
            if nm is not None:
                args = _field(inner, "arguments") or next((c for c in inner.children if "argument" in c.type or c.type == "token_tree"), None)
                calls.append({"o": owner(), "callee": "@" + norm(_text(nm)), "line": line, "strings": _strings(args, stop, []) if args is not None else [],
                              "args": [], "deco": True, "new": False})
        elif cat == "imp":
            if n.parent is not None and kinds.get(n.parent.type) == "imp":
                continue  # a part of an import already read whole
            if n.type == "export_statement" and n.child_by_field_name("source") is None:
                if any(c.type == "export_clause" for c in n.children):  # export { rel as toPosixPath }: a second name for something here
                    renamed.update({new: old for old, new in re.findall(r"([\w$]+)\s+as\s+([\w$]+)", _text(n))})
                elif m := re.match(r"export\s+default\s+(?:async\s+)?(?:(?:function\s*\*?|class)\s+)?([A-Za-z_$][\w$]*)", _text(n)[:200]):
                    main.append(m[1])  # export default Thing: what the file gives out as itself
                continue  # export function f: not an import
            t = _text(n)
            paths = _strings(n, (), [])
            bare = re.sub(r"(['\"`]).*?\1", " \x00 ", t)
            m = re.search(r"(?:^|\s)(\.+)(?=[\w\s])", bare)  # from . import x   from ..pkg import y
            clean = lambda text: [w for w in WORD.findall(text) if w not in NOISE and w not in LOADERS]
            if len(paths) > 1:  # Go: import ( f "fmt"; "a/b/store" ): one import each, with the name written before it
                for part, path in zip(bare.split("\x00"), paths):
                    imports.append({"words": clean(part.rsplit("\n", 1)[-1]), "paths": [path], "rel": 0, "line": line})
            elif "," in bare and not re.search(r"\bfrom\b|[{(]", bare):  # import a, b as c: separate modules
                imports += [{"words": clean(part), "paths": [], "rel": len(m[1]) if m else 0, "line": line} for part in bare.split(",")]
            else:
                first = bare.split(",")[0]  # from a.b import c, d: c and d sit side by side under a.b, d is not inside c
                imports.append({"words": clean(bare), "paths": paths, "rel": len(m[1]) if m else 0, "line": line,
                                "as": {new: old for old, new in re.findall(r"([\w$]+)\s+as\s+([\w$]+)", bare)}, "star": "*" in bare,
                                "mod": len(clean(first)) - (2 if re.search(r"\bas\s+[\w$]+\s*$", first) else 1) if "," in bare else 0})
        elif cat == "bind":
            left, right = _field(n, "left", "name", "pattern", "declarator"), _field(n, "right", "value")
            if left is None:
                continue
            if left.named_child_count and left.type.endswith("list"):
                left = left.named_children[0]
            if right is not None and right.named_child_count and right.type.endswith("list"):
                right = right.named_children[0]
            lt = norm(_text(left))
            if not re.fullmatch(r"[\w$.]+", lt):
                continue
            if lt == "module.exports" and right is not None and re.fullmatch(r"[A-Za-z_$][\w$]*", _text(right)):
                main.append(_text(right))  # module.exports = Thing
            while right is not None and right.named_child_count == 1 and re.match(r"await|parenthesized|non_null", right.type):
                right = right.named_children[0]  # await f()   (f())   f()!  hold what f() gives
            typ = _field(n, "type") or (_field(n.parent, "type") if n.parent is not None else None)
            b = {"o": owner(), "left": lt, "kind": "", "right": "", "type": _text(typ)[:80] if typ is not None else "", "line": line}
            if right is not None:
                rk = kinds.get(right.type)
                if rk in ("lit", "fn"):
                    continue  # a function kept in a variable is a definition, read as one
                if rk == "call":
                    b["kind"], b["right"] = "call", called(right)
                elif re.fullmatch(r"[\w$.@]+", rt := _text(right)) and not rt[0].isdigit():
                    b["kind"], b["right"] = "name", norm(rt)
                elif right.named_child_count and rk is None and "string" not in right.type:  # a table or a list: any name in it may be what is held
                    b["kind"], b["right"] = "any", list(dict.fromkeys(_idents(right, [], stop)))
            if b["kind"] == "call" and b["right"] in LOADERS:
                continue  # const x = require("./x"): an import, already read as one; x is not a variable that hides it
            if "." not in lt:
                local.setdefault(owner(), []).append(lt)
            if b["kind"] or b["type"]:
                binds.append(b)
        elif cat == "loop":  # for x in (a, b): x may be any name written in what is looped over
            left, right = _field(n, "left", "name", "pattern"), _field(n, "right", "value")
            if left is not None and right is not None and kinds.get(right.type) is None and (names := list(dict.fromkeys(_idents(right, [], stop)))):
                for w in ([_text(left)] if left.type.endswith("identifier") else _idents(left, [], stop)):
                    local.setdefault(owner(), []).append(w)
                    binds.append({"o": owner(), "left": w, "kind": "any", "right": names, "type": "", "line": line})
        elif cat == "ret" and n.named_child_count == 1:  # what a function gives back is kept as what its name "return" holds
            v = n.named_children[0]
            while v.named_child_count == 1 and re.match(r"await|parenthesized|non_null", v.type):
                v = v.named_children[0]
            if kinds.get(v.type) == "call":
                binds.append({"o": owner(), "left": "return", "kind": "call", "right": called(v), "type": "", "line": line})
            elif re.fullmatch(r"[\w$.]+", t := _text(v)):
                refs.append({"o": owner(), "name": norm(t), "line": line})
                binds.append({"o": owner(), "left": "return", "kind": "name", "right": norm(t), "type": "", "line": line})
    return {"end": root.end_point[0] + 1, "defs": defs, "calls": calls, "binds": binds, "refs": refs, "imports": imports, "renamed": renamed, "main": main[-1] if main else "",
            "local": {k: sorted(set(v)) for k, v in local.items()}}


class _Saved:
    """What step 1 read from each file, kept under the hash of the file's bytes, so an unchanged file is never read twice."""

    def __init__(self, path):
        self.db = sqlite3.connect(path) if path else None
        if self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS facts (key TEXT PRIMARY KEY, facts TEXT)")
        self.hits = 0

    def read(self, rel, src):
        if not self.db:
            return read(rel, src)
        key = hashlib.sha256(VERSION.encode() + posixpath.splitext(rel)[1].encode() + b"\0" + src).hexdigest()
        if row := self.db.execute("SELECT facts FROM facts WHERE key = ?", (key,)).fetchone():
            self.hits += 1
            return json.loads(row[0])
        facts = read(rel, src)
        self.db.execute("INSERT OR REPLACE INTO facts VALUES (?, ?)", (key, json.dumps(facts)))
        return facts

    def close(self):
        if self.db:
            self.db.commit()
            self.db.close()


def build(root: Path, cache: Path | None = None) -> dict:
    listed = {rel: n for rel, n in build_tree(root).items() if n["kind"] == "file" and not n["skipped"] and posixpath.splitext(rel)[1] in LANGS}
    saved, facts = _Saved(cache), {}
    for rel in sorted(listed):
        if (f := saved.read(rel, (root / rel).read_bytes())) is not None:
            facts[rel] = f
    saved.close()

    # ---- step 2: the nodes
    nodes, edges, calls = {}, [], []
    flat, classes = {}, {}  # (folder, name) -> definitions at the top of a file there;  name -> classes
    members, named, tails = {}, {}, {}  # class name -> method name -> ids;  name -> ids of every definition;  end of a path -> files
    for rel, f in facts.items():
        nodes[rel] = {"id": rel, "kind": "file", "name": posixpath.basename(rel), "file": rel, "line": 1, "end": f["end"]}
        stem = posixpath.splitext(rel)[0].split("/")
        ways = [stem] + ([stem[:-1]] if stem[-1] in INDEX and len(stem) > 1 else []) + [stem[:-1]] * (len(stem) > 1)  # the file, and its folder
        for parts in ways:
            for i in range(len(parts)):
                if rel not in (t := tails.setdefault("/".join(parts[i:]), [])):
                    t.append(rel)
        for d in f["defs"]:
            nid = f"{rel}::{d['q']}"
            if nid in nodes:  # written twice (an overload, a struct and its impl): one node
                nodes[nid]["bases"] = [*nodes[nid].get("bases", []), *d["bases"]]
                continue
            nodes[nid] = {"id": nid, "kind": d["kind"], "name": d["name"], "file": rel, "line": d["line"], "end": d["end"], "bases": d["bases"],
                          "params": d["params"], "ret": d["ret"], "bare": d.get("bare", False)}
            up = nid.rsplit(".", 1)[0] if "." in d["q"] else rel
            edges.append({"from": up if up in nodes else rel, "to": nid, "kind": "defines", "line": d["line"]})
            named.setdefault(d["name"], []).append(nid)
            if "." not in d["q"]:
                flat.setdefault((posixpath.dirname(rel), d["name"]), []).append(nid)
            if d["kind"] == "class":
                classes.setdefault(d["name"], []).append(nid)
            if "." in d["q"]:
                members.setdefault(d["q"].rsplit(".", 2)[-2], {}).setdefault(d["name"], []).append(nid)
            if d["by"] is not None:
                edges.append({"from": f"{rel}::{d['by']}" if d["by"] else rel, "to": nid, "kind": "uses", "how": "scope", "line": d["line"]})
    oid = lambda rel, o: f"{rel}::{o}" if o and f"{rel}::{o}" in nodes else rel if not o else _up(rel, o)

    def _up(rel, o):  # the nearest thing around o that is a node (a call inside a function we did not keep)
        while "." in o:
            o = o.rsplit(".", 1)[0]
            if f"{rel}::{o}" in nodes:
                return f"{rel}::{o}"
        return rel

    # ---- the imports of each file: the files they point at, and the names they bring
    near = lambda a, b: len(posixpath.commonpath([posixpath.dirname(a) or ".", posixpath.dirname(b) or "."]).split("/")) if posixpath.dirname(a) and posixpath.dirname(b) else 0
    exts = tuple(LANGS)

    def targets(rel, imp):
        here = posixpath.dirname(rel)
        for p in imp["paths"]:  # a path that names a file from where we stand is that file
            base = posixpath.normpath(posixpath.join(here, p.lstrip("/")))
            hit = [c for c in (base, *(base + e for e in exts), *(f"{base}/index{e}" for e in exts)) if c in facts]
            if hit:  # and the file of the same name with another ending: a C header and its source
                stem = posixpath.splitext(hit[0])[0]
                return [hit[0], *(g for e in exts if (g := stem + e) in facts and g != hit[0])], 9
        # a written path says where; the names beside it say what is taken, never where (import { test } from "bun:test" is not our test/ folder).
        # With no written path the words are the path (import a.b.C, from pkg import mod); a path in words is short
        runs = [[x for x in posixpath.splitext(p)[0].strip("/").split("/") if x not in (".", "..")] for p in imp["paths"]] or [imp["words"][:24]]
        best, files, word = 0, [], ""
        for run in runs:
            for i in range(len(run)):
                for j in range(len(run), i, -1):
                    if j - i < best:
                        break
                    if got := tails.get("/".join(run[i:j])):
                        if j - i > best:
                            best, files, word = j - i, [], run[i]
                        files += [g for g in got if g not in files]
                        break
        if imp["rel"]:  # from . import x: only what sits where the dots say
            at = here
            for _ in range(imp["rel"] - 1):
                at = posixpath.dirname(at)
            files = [g for g in files if g.startswith(at + "/") or not at]
            files = files or [g for n in INDEX for e in exts if (g := posixpath.join(at, n + e)) in facts]
        elif best == 1:  # a single word is weak: what it names (a file, or a folder) counts only if it sits beside us, above us, or at the top of a source folder
            def anchored(g):
                at = posixpath.dirname(g) if posixpath.splitext(posixpath.basename(g))[0] == word else posixpath.dirname(posixpath.dirname(g))
                return not at or (here + "/").startswith(at + "/") or at.count("/") == 0 or at.rsplit("/", 1)[-1] in ("src", "lib", "app", "pkg", "internal")
            files = [g for g in files if anchored(g)]
        if len(files) > 1:  # the nearest ones
            top = max(near(rel, g) for g in files)
            files = [g for g in files if near(rel, g) == top]
        return files, best

    fam = functools.cache(lambda rel: LANGS[posixpath.splitext(rel)[1]][0].replace("typescript", "javascript").replace("_cpp", "_c"))  # languages that can call each other
    alias = {rel: {k: v for imp in f["imports"] for k, v in imp.get("as", {}).items()} for rel, f in facts.items()}  # file -> new name -> the name it was imported under
    starred = {}  # file -> files whose every name it passes on:  export * from "./x"
    brought, libs, opened = {}, {}, {}  # file -> name -> files it may come from;  file -> name -> the import (a library);  file -> every file it imports
    for rel, f in facts.items():
        b, l = brought.setdefault(rel, {}), libs.setdefault(rel, {})
        for imp in f["imports"]:
            files, _ = targets(rel, imp)
            files = [g for g in files if g != rel and fam(g) == fam(rel)]
            opened.setdefault(rel, [])
            opened[rel] += [g for g in files if g not in opened[rel]]
            if imp.get("star"):
                starred.setdefault(rel, []).extend(files)
            lasts = [re.split(r"[/.]", posixpath.splitext(p)[0])[-1] for p in imp["paths"]]
            for w in dict.fromkeys([*imp["words"], *lasts]):
                if files:
                    b.setdefault(w, [])
                    b[w] += [g for g in files if g not in b[w]]
                else:
                    l.setdefault(w, imp)
        for g in {g for gs in b.values() for g in gs}:
            edges.append({"from": rel, "to": g, "kind": "imports", "line": 1})

    @functools.cache
    def lookup(rel, name, left=4):
        """The definition `name` means when written in file rel: its own, or one it imports (through files that only pass it on)."""
        if f"{rel}::{name}" in nodes:
            return f"{rel}::{name}"
        head, _, rest = name.partition(".")
        if (real := facts[rel].get("renamed", {}).get(head)) and (t := f"{rel}::{real}{name[len(head):]}") in nodes:
            return t  # export { rel as toPosixPath }
        for g in starred.get(rel, ()) if left else ():
            if t := lookup(g, name, left - 1):
                return t
        for g in brought[rel].get(head, ()) if left else ():
            stem = posixpath.splitext(posixpath.basename(g))[0]
            if rest and (stem == head or stem in INDEX) and (t := lookup(g, rest, left - 1)):  # the name is the module: module.thing
                return t
            if t := lookup(g, name, left - 1):
                return t
            if (m := facts[g].get("main")) and m != head and (t := lookup(g, m + name[len(head):], left - 1)):
                return t  # const Base = require("./base"), import Base from "./base": the one thing that file gives out, under the name we chose
            if (real := alias[rel].get(head)) and (t := lookup(g, real + name[len(head):], left - 1)):  # import { a as b }: b means a there
                return t
            if rest and (t := lookup(g, rest, left - 1)):  # an alias for the module: P.thing
                return t

    @functools.cache
    def scopes(owner):  # the function a call is in, then each thing that function sits inside, then the file
        rel, _, qual = owner.partition("::")
        parts = qual.split(".") if qual else []
        return [s for i in range(len(parts), 0, -1) if (s := f"{rel}::{'.'.join(parts[:i])}") in nodes] + [rel]

    local = {f"{rel}::{k}" if k else rel: set(v) for rel, f in facts.items() for k, v in f["local"].items()}

    @functools.cache
    def plain(owner, name):
        """A bare name, looked for from the inside out; a variable of the same name hides a definition further out."""
        for s in scopes(owner):
            if nodes[s]["kind"] != "class":
                if (t := f"{s}.{name}" if "::" in s else f"{s}::{name}") in nodes:
                    return t, "scope"
                if name in local.get(s, ()):
                    return None, ""
        rel = nodes[owner]["file"]
        if t := lookup(rel, name):
            return t, "import"
        if name in brought[rel] or name in libs[rel]:
            return None, ""
        for g in opened.get(rel, ()):  # an import that brings every name of a file: #include, using, require, import *
            if f"{g}::{name}" in nodes:
                return f"{g}::{name}", "import"
        if fam(rel) in NO_FOLDER:  # in Python and JavaScript a file sees another file only through an import
            return None, ""
        here = [t for t in flat.get((posixpath.dirname(rel), name), ()) if fam(nodes[t]["file"]) == fam(rel)]
        return (here[0], "folder") if len(here) == 1 else (None, "")

    @functools.cache
    def a_class(rel, word, owner=None):
        t, _ = plain(owner or rel, word) if "." not in word else (lookup(rel, word), "")
        if t and nodes[t]["kind"] == "class":
            return t
        if word.partition(".")[0] in libs.get(rel, ()):
            return None  # import java.lang.System.Logger: that Logger is the library's
        everywhere = [t for t in classes.get(word.rsplit(".", 1)[-1], ()) if fam(nodes[t]["file"]) == fam(rel)]
        return everywhere[0] if len(everywhere) == 1 and not t else None  # a type's name that only one class in the project has

    @functools.cache
    def cls_of(owner):
        for s in scopes(owner):
            if nodes[s]["kind"] == "class":
                return s
        q = owner.split("::")[1] if "::" in owner else ""
        if "." in q:  # a method written away from its class (Go, a C++ source file): the class of that name nearest by
            return a_class(nodes[owner]["file"], q.rsplit(".", 2)[-2])

    below = {}
    for n in list(nodes.values()):
        for b in n.get("bases", ()):
            if (t := a_class(n["file"], b)) and t != n["id"]:
                below.setdefault(t, []).append(n["id"])
                edges.append({"from": n["id"], "to": t, "kind": "extends", "line": n["line"]})
    # A class whose methods all have an empty body is only a list of what an object must offer (a protocol, an interface). Any class that has
    # every one of those methods fits it, whether or not it says so: that is how Go, TypeScript and Python protocols work.
    own = {}
    for n in nodes.values():
        if n["kind"] == "function" and "." in n["id"].split("::")[1] and n["name"] not in INIT:
            own.setdefault(n["id"].rsplit(".", 1)[0], {})[n["name"]] = n["bare"]
    for name, by in members.items():  # methods written away from their class (Go)
        for m, ids in by.items():
            for t in ids:
                for k in [k for k in classes.get(name, ()) if posixpath.dirname(nodes[k]["file"]) == posixpath.dirname(nodes[t]["file"])]:
                    own.setdefault(k, {}).setdefault(m, nodes[t]["bare"])
    shapes = {k: set(ms) for k, ms in own.items() if nodes.get(k, {}).get("kind") == "class" and k not in below and len(ms) >= 2 and all(ms.values())}
    having = {}  # method name -> classes that have it, so a shape is only compared with classes that could fit
    for c, ms in own.items():
        for m in ms:
            having.setdefault(m, set()).add(c)
    for k, want in shapes.items():
        for c in set.intersection(*(having[m] for m in want)):
            if c != k and c not in shapes and nodes.get(c, {}).get("kind") == "class" and fam(nodes[c]["file"]) == fam(nodes[k]["file"]):
                below.setdefault(k, []).append(c)
                edges.append({"from": c, "to": k, "kind": "extends", "how": "shape", "line": nodes[c]["line"]})
    above = {}
    for t, subs in below.items():
        for s in subs:
            above.setdefault(s, []).append(t)

    def method(cls, m, seen=()):
        """The class's own method, one written for it in another file, or the nearest one it inherits."""
        if nodes.get(f"{cls}.{m}", {}).get("kind") == "function":
            return f"{cls}.{m}"
        away = [t for t in members.get(nodes[cls]["name"], {}).get(m, ()) if posixpath.dirname(nodes[t]["file"]) == posixpath.dirname(nodes[cls]["file"])]
        if away:
            return away[0]
        for b in above.get(cls, ()):
            if b not in seen and (r := method(b, m, (*seen, cls))):
                return r

    def overrides(cls, m, seen=()):
        for sub in below.get(cls, ()):
            if sub not in seen:
                if nodes.get(f"{sub}.{m}", {}).get("kind") == "function":
                    yield f"{sub}.{m}"
                yield from overrides(sub, m, (*seen, cls))

    family = {}  # a class -> the top of its family, so a parent and its children count as one

    def top(cls):
        seen = set()
        while cls not in family and above.get(cls) and cls not in seen:  # seen: two classes can each name the other as parent
            seen.add(cls)
            cls = above[cls][0]
        return cls

    # ---- what each name holds: a class it is an instance of, or a function. Known only from what is written, then carried through calls.
    holds = {}  # (where, name) -> {id: how}

    def note(where, name, target, how):
        if where and target in nodes and target not in (h := holds.setdefault((where, name), {})):  # only what the map has: a guessed name is not a thing
            if how == "flow" and nodes[target]["kind"] == "class" and "typed" in h.values():
                return False  # the code says what this is; what happens to be passed in does not add to it
            h[target] = how
            return True
        return False

    foreign = set()  # (where, name): the code gives it a type, and no class of ours has that name

    def typed(where, name, rel, text, owner):
        words = WORD.findall(text)
        for w in words:
            if (k := a_class(rel, w, owner)) and note(where, name, k, "typed"):
                return True
        if where and words and not any(a_class(rel, w, owner) for w in words) and not all(OPEN.match(w) for w in words):
            foreign.add((where, name))
        return False

    def outside(owner, base):
        """True when the object written as `base` was given a type that is not ours: a library's object."""
        head, _, rest = base.partition(".")
        if head in ME and rest:
            todo = [c] if (c := cls_of(owner)) else []
            for k in todo:
                if (k, rest) in foreign:
                    return True
                todo += [b for b in above.get(k, ()) if b not in todo]
            return False
        if rest and "." not in rest:  # c.mu where c is one of our classes: the type that class gives its field
            todo = [k for k in held(owner, head) if nodes[k]["kind"] == "class"]
            for k in todo:
                if (k, rest) in foreign:
                    return True
                todo += [b for b in above.get(k, ()) if b not in todo]
        return any((s, base) in foreign for s in scopes(owner))

    def held(owner, base):
        """What the object written as `base` is, at this place."""
        head, _, rest = base.partition(".")
        if head in ME:
            c = cls_of(owner)
            if not rest:
                return {c: "self"} if c else {}
            seen, todo = {}, [c] if c else []
            for k in todo:  # its own field, or one a parent class set
                seen |= {t: h for t, h in holds.get((k, rest), {}).items() if t not in seen}
                todo += [b for b in above.get(k, ()) if b not in todo]
            return seen
        for s in scopes(owner):
            if (s, base) in holds:
                return holds[(s, base)]
        if rest and "." not in rest and not rest.endswith((")", "]")):  # c.conn where c is one of our classes: what that class's field holds
            seen, todo = {}, [k for k in held(owner, head) if nodes[k]["kind"] == "class"]
            for k in todo:
                seen |= {t: "typed" for t in holds.get((k, rest), {}) if t not in seen}
                todo += [b for b in above.get(k, ()) if b not in todo]
            return seen
        return {}

    for rel, f in facts.items():
        for d in f["defs"]:
            nid = f"{rel}::{d['q']}"
            for pname, ptype in [*d["params"], *([d["me"]] if d.get("me") else [])]:
                typed(nid, pname, rel, ptype, nid)
        for c in f["calls"]:
            calls.append({"in": oid(rel, c["o"]), "callee": c["callee"], "strings": c["strings"], "line": c["line"], "decorator": c["deco"],
                          "to": None, "lib": None, "what": "unknown", "how": None, "args": c["args"], "new": c["new"]})
    ours = {n["name"] for n in nodes.values() if n["kind"] == "function"}

    weak = {}

    def place(c):
        """Where a call goes: [(definition, how)], strongest evidence first."""
        owner, rel = c["in"], nodes[c["in"]]["file"]
        base, _, last = c["callee"].rpartition(".")
        if c["callee"].startswith("@") or not last or last.endswith("()"):
            return []
        if last.endswith("[]") and not base.endswith(("()", "[]")):  # TABLE[key](...): any function the table holds
            return [(t, "flow") for t, _ in held(owner, c["callee"][:-2]).items() if nodes[t]["kind"] == "function"]
        if not base and last == "super":  # super(...): the parent's set-up
            return [(b, "self") for b in above.get(cls_of(owner), ())[:1]]
        if base in ("super", "super()"):  # super.save()  super().save(): the nearest one above
            return next(([(m, "self")] for b in above.get(cls_of(owner), ()) if (m := method(b, last))), [])
        if not base and last in ME:
            return [(k, "self")] if (k := cls_of(owner)) else []
        if not base:
            t, how = plain(owner, last)
            if t:
                return [(t, how)]
            got = [(t, h) for t, h in held(owner, last).items() if nodes[t]["kind"] == "function"]  # a function that arrived in a variable
            if got:
                return got
            return [(c2, "self")] if (c2 := cls_of(owner)) and (m := method(c2, last)) and rel.endswith((".java", ".cs", ".cpp", ".cc", ".hpp", ".rb", ".php")) and (c2 := m) else []
        head = base.partition(".")[0]
        if head not in ME and (t := lookup(rel, c["callee"])):
            return [(t, "import" if f"{rel}::{c['callee']}" not in nodes else "scope")]
        if head not in ME and (got := [(t, h) for t, h in held(owner, c["callee"]).items() if nodes[t]["kind"] == "function"]):
            return got  # c.dim(...) where c = { dim: a function }
        if head not in ME and (k := plain(owner, base)[0] if "." not in base else lookup(rel, base) or next((t for g in opened.get(rel, ()) if (t := f"{g}::{base}") in nodes), None)) and nodes[k]["kind"] == "class":
            return [(m, "scope")] if (m := method(k, last)) else [(k, "scope")] if last == "new" else []  # Class.method(...)   Class.new(...)
        out = []
        for k, how in held(owner, base).items():
            if nodes[k]["kind"] != "class":
                continue
            if m := method(k, last):
                out.append((m, how))
            out += [(o, "child") for o in overrides(k, last) if o != m]
        if not out and base.endswith("()") and len(base) > 2:  # make(...).run()  new Thing(...).run(): a method of what the first call gives
            for t, _ in place({"in": owner, "callee": base[:-2]}):
                k = t if nodes[t]["kind"] == "class" else t.rsplit(".", 1)[0] if nodes[t]["name"] in INIT and "." in t.split("::")[1] else \
                    next((k for w in WORD.findall(nodes[t].get("ret", "")) if (k := a_class(nodes[t]["file"], w, t))), None) or \
                    next((k for k in holds.get((t, "return"), ()) if nodes[k]["kind"] == "class"), None)
                if k and nodes.get(k, {}).get("kind") == "class" and (m := method(k, last)):
                    out.append((m, "typed"))
        if out:
            return list(dict(reversed(out)).items())[::-1]
        if head in ME or base.endswith(("()", "[]")) or head in brought[rel] or head in libs[rel] or outside(owner, base):
            return []
        if base.rsplit(".", 1)[-1][:1].isupper():
            return []  # written like a class we do not have: a library's
        word = base.rsplit(".", 1)[-1].lower().strip("_")
        if (key := (fam(rel), last, word)) not in weak:  # the same question comes from thousands of calls (x.get), so it is answered once
            having = [t for t in named.get(last, ()) if "." in t.split("::")[1] and nodes.get(t.rsplit(".", 1)[0], {}).get("kind") == "class" and fam(nodes[t]["file"]) == key[0]]
            # a variable named like the class: queue for Queue; for DepsQueue too, unless the method is one every library type has (push, get)
            like = [t for t in having if (n := nodes[t.rsplit(".", 1)[0]]["name"].lower()) == word or (len(word) > 3 and n.endswith(word) and last not in COMMON)]
            if like and len({top(t.rsplit(".", 1)[0]) for t in like}) == 1:
                weak[key] = [(t, "named") for t in like]
            else:
                weak[key] = [(t, "only") for t in having] if last not in COMMON and TELLING.search(last) and len({top(t.rsplit(".", 1)[0]) for t in having}) == 1 else []
        return weak[key]

    def arrive(c, to):
        """The values a placed call hands to the function it reaches."""
        changed, t = False, to
        if nodes[t]["kind"] == "class":
            t = next((m for i in INIT if (m := method(t, i))), None) or next((m for m in [f"{to}.{nodes[to]['name']}"] if m in nodes), None)
        if not t or not c["args"]:
            return False
        params = [p[0] for p in nodes[t].get("params", ())]
        if params and params[0] in ME:
            params = params[1:]
        for key, kind, text in c["args"]:
            pname = key if isinstance(key, str) else params[key] if key < len(params) else None
            if not pname:
                continue
            if kind == "fn":
                changed |= note(t, pname, f"{nodes[c['in']]['file']}::{(c['in'].split('::')[1] + '.') if '::' in c['in'] else ''}{text}", "flow")
            elif kind == "call":
                k = a_class(nodes[c["in"]]["file"], text, c["in"]) if "." not in text.partition("(")[0] else None
                changed |= note(t, pname, k, "flow")
            else:
                for k in held(c["in"], text):
                    changed |= note(t, pname, k, "flow")
                f2 = plain(c["in"], text)[0] if "." not in text else lookup(nodes[c["in"]]["file"], text)
                if f2 and nodes[f2]["kind"] == "function":
                    changed |= note(t, pname, f2, "flow")
        return changed

    binds = [(rel, b) for rel, f in facts.items() for b in f["binds"]]
    placed, settled = {}, set()
    for _ in range(8):  # until nothing new arrives
        changed = False
        for rel, b in binds:
            owner = oid(rel, b["o"])
            head, _, rest = b["left"].partition(".")
            where, name = (cls_of(owner), rest) if head in ME and rest else (owner, b["left"])
            changed |= typed(where, name, rel, b["type"], owner)
            if b["kind"] == "call":
                tgt = [t for t, _ in place({"in": owner, "callee": b["right"]})] if b["right"] else []
                for t in tgt:
                    if nodes[t]["kind"] == "class" or nodes[t]["name"] in INIT:
                        changed |= note(where, name, t if nodes[t]["kind"] == "class" else t.rsplit(".", 1)[0], "typed")
                    else:  # what the function says it returns
                        for w in WORD.findall(nodes[t].get("ret", "")):
                            if (k := a_class(nodes[t]["file"], w, t)) and note(where, name, k, "typed"):
                                changed = True
                                break
                        for k in [k for k in holds.get((t, "return"), ()) if nodes[k]["kind"] == "class"]:  # no note on it: what its body returns
                            changed |= note(where, name, k, "flow")
                if not tgt and b["right"] and (k := a_class(rel, b["right"], owner)):
                    changed |= note(where, name, k, "typed")
            elif b["kind"] == "any":
                for w in b["right"]:
                    for k, how in list(held(owner, w).items()):
                        changed |= note(where, name, k, "flow")
                    if (f2 := plain(owner, w)[0] if "." not in w else lookup(rel, w)) and nodes[f2]["kind"] == "function":
                        changed |= note(where, name, f2, "flow")
            elif b["kind"] == "name":
                for k, how in list(held(owner, b["right"]).items()):
                    changed |= note(where, name, k, how)
                f2 = plain(owner, b["right"])[0] if "." not in b["right"] else lookup(rel, b["right"])
                if f2 and nodes[f2]["kind"] == "function":
                    changed |= note(where, name, f2, "typed")
        for i, c in enumerate(calls):
            tos = placed[i] if i in settled else place(c)
            if tos and tos[0][1] in ("scope", "import", "self", "folder"):
                settled.add(i)  # read off the code as written: another round cannot change it
            if tos != placed.get(i):
                placed[i], changed = tos, True
            for t, _ in tos:
                changed |= arrive(c, t)
        if not changed:
            break

    # ---- the edges
    for i, c in enumerate(calls):
        rel = nodes[c["in"]]["file"]
        base, _, last = c["callee"].rpartition(".")
        head = c["callee"].partition(".")[0]
        tos = []
        for t, how in placed.get(i, ()):
            if nodes[t]["kind"] == "class":  # making one runs its set-up function
                t = next((m for n in INIT if (m := method(t, n))), None) or (f"{t}.{nodes[t]['name']}" if f"{t}.{nodes[t]['name']}" in nodes else t)
            tos.append((t, how))
        if c["callee"].startswith("@"):
            c["what"] = "label"  # an annotation: kept for the text it carries, it goes nowhere
        elif tos:
            c["to"], c["what"], c["how"] = tos[0][0], "own", tos[0][1]
            edges += [{"from": c["in"], "to": t, "kind": "calls", "how": how, "line": c["line"]} for t, how in dict(tos[::-1]).items()]
        elif head in libs[rel] and not c["callee"].startswith("@"):  # a call into a library: which one, and what in it
            c["lib"], c["what"] = _lib(libs[rel][head], head, c["callee"]), "lib"
        elif not base and last in _spec(posixpath.splitext(rel)[1])[3]:
            c["what"] = "builtin"
        elif base and last not in ours:  # a method none of our code has: it belongs to a plain value or a library's object
            c["what"] = "value"
        del c["args"], c["new"]

    seen = {(e["from"], e["to"]) for e in edges if e["kind"] == "calls"}
    for rel, f in facts.items():  # a function handed on as a value, for something else to call
        for c in f["calls"]:
            for _, kind, text in c["args"]:
                if kind == "name":
                    f["refs"].append({"o": c["o"], "name": text, "line": c["line"]})
        for b in f["binds"]:
            for w in [b["right"]] if b["kind"] == "name" else b["right"] if b["kind"] == "any" else ():
                f["refs"].append({"o": b["o"], "name": w, "line": b["line"]})
        for r in f["refs"]:
            owner = oid(rel, r["o"])
            base, _, last = r["name"].rpartition(".")
            if not base:
                tos = [t for t in [plain(owner, last)] if t[1] != "folder"]  # a bare word is too weak to be found by folder alone
            elif t := lookup(rel, r["name"]):
                tos = [(t, "import")]
            else:
                tos = [(m, how) for k, how in held(owner, base).items() if nodes[k]["kind"] == "class" for m in [method(k, last), *overrides(k, last)]]
            for t, how in tos:
                if t and nodes[t]["kind"] == "function" and t != owner and (owner, t) not in seen:
                    seen.add((owner, t))
                    edges.append({"from": owner, "to": t, "kind": "uses", "how": how, "line": r["line"]})
    return {"nodes": list(nodes.values()), "edges": edges, "calls": calls, "files": {"read": len(facts), "from_cache": saved.hits}}


# method names so common on plain values that "only one class has it" proves nothing
TELLING = re.compile(r"[a-z0-9][A-Z]|[A-Za-z0-9]_[A-Za-z0-9]")  # a name of two words or more: sendTicket, parse_request (not Lock, close, rstrip)
COMMON = frozenset("get set add put pop push read write open close run start stop send update delete remove insert append clear copy keys values "
                   "items join split strip format replace find index count sort filter map reduce next iter len size length contains exists "
                   "save load create build parse validate execute call apply bind then catch finally emit on off query first last all any "
                   "to_dict to_json json text encode decode commit rollback flush reset init name id type value data key list search match "
                   "group sub findall test exec new default from into clone unwrap "
                   # what the built-in text, list, table, set and promise types of the common languages answer to
                   "has toString equals hashCode compareTo entries forEach includes indexOf slice splice concat some every flat flatMap trim "
                   "startsWith endsWith substring toLowerCase toUpperCase padStart padEnd at fill reverse shift unshift isEmpty containsKey "
                   "getOrDefault stream collect iterator hasNext cap as_str to_string to_s to_i to_a extend setdefault startswith endswith lower "
                   "upper exit warn info error debug log trace resolve reject toJSON valueOf charAt localeCompare matchAll replaceAll findIndex "
                   "findLast each each_with_index inject select reject_if empty isdigit title capitalize sum min max abs round floor ceil".split())


def _lib(imp: dict, head: str, callee: str) -> str:
    """A library call under the library's own name: 'imgproc.load', 'fetchurl.fetch', '@acme/logkit.info'."""
    rest = callee[len(head):]
    if imp["paths"]:  # require('@acme/logkit')   import x from 'pkg'
        last = re.split(r"[/.]", imp["paths"][0])[-1]
        return imp["paths"][0] + (rest if head in imp["words"] or head == last else "." + callee)
    ws = imp["words"]
    # ponytail: one flat list of names; a list inside a list (use a::{b, c::d}) names d as a.d, split the words by their brackets if that matters
    if head in ws and (i := min(ws.index(head), imp.get("mod") or len(ws))) > 0 and len(ws) >= 2:
        return f"{'.'.join(ws[:i])}.{head}{rest}"  # from a.b import head   import a.b as head   use a::b::head
    return callee


if __name__ == "__main__":
    import sys
    import time
    t = time.time()
    g = build(Path(sys.argv[1]).resolve(), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
    kinds = {}
    for n in g["nodes"]:
        kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
    hows = {}
    for e in g["edges"]:
        k = e["kind"] + ("/" + e["how"] if e.get("how") else "")
        hows[k] = hows.get(k, 0) + 1
    whats = {}
    for c in g["calls"]:
        whats[c["what"]] = whats.get(c["what"], 0) + 1
    print(f"{time.time() - t:.2f}s  files {g['files']}  nodes {kinds}\nedges {dict(sorted(hows.items()))}\ncalls {whats}")
