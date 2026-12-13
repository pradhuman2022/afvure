// The Java compiler as the judge of a call map: every call in a tree of Java code, with the method javac itself resolves it to.
// Usage: java JavaJudge.java <root> > truth.json     root holds one folder per JDK module (as in the JDK's src.zip), or plain source folders.
// Only the JDK is used, and nothing in the tree is run: the code is parsed and attributed, never compiled to classes.
import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.file.*;
import java.util.*;
import java.util.stream.*;
import javax.lang.model.element.*;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.tools.*;

public class JavaJudge {
    record Unit(int id, String file, long line, long end, String name, boolean decl) {}
    record Edge(int from, String to, String cls, long line, boolean virtual, String name) {}

    static final List<Unit> units = new ArrayList<>();
    static final List<String[]> classes = new ArrayList<>();            // file, line, end, name
    static final Map<String, Integer> unitOf = new HashMap<>(), classOf = new HashMap<>();
    static final Map<String, List<String>> below = new HashMap<>();     // a method -> the methods that override it
    static final List<Edge> edges = new ArrayList<>();
    static final List<String> judged = new ArrayList<>();

    static String key(ExecutableElement m, javax.lang.model.util.Types types) {  // one name for a method across the modules: class#name(parameter types, erased)
        Element owner = m.getEnclosingElement();
        if (!(owner instanceof TypeElement t) || t.getQualifiedName().length() == 0) return null;
        return t.getQualifiedName() + "#" + m.getSimpleName() + m.getParameters().stream().map(p -> types.erasure(p.asType()).toString()).collect(Collectors.joining(",", "(", ")"));
    }

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]).toAbsolutePath();
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        List<Path> mods;
        try (var s = Files.list(root)) { mods = s.filter(Files::isDirectory).sorted().toList(); }
        for (Path mod : mods) {
            boolean module = Files.exists(mod.resolve("module-info.java"));
            List<Path> src;
            try (var s = Files.walk(mod)) { src = s.filter(p -> p.toString().endsWith(".java") && !p.endsWith("module-info.java") && !p.endsWith("package-info.java")).toList(); }
            if (src.isEmpty()) continue;
            StandardJavaFileManager fm = javac.getStandardFileManager(d -> {}, null, null);
            List<String> opts = new ArrayList<>(List.of("-proc:none", "-nowarn", "-Xlint:none"));
            if (module) opts.addAll(List.of("--patch-module", mod.getFileName() + "=" + mod));
            JavacTask task = (JavacTask) javac.getTask(null, fm, d -> {}, opts, null, fm.getJavaFileObjectsFromPaths(src));
            Iterable<? extends CompilationUnitTree> cus = task.parse();
            try { task.analyze(); } catch (Throwable e) { System.err.println(mod.getFileName() + ": " + e); }
            Trees trees = Trees.instance(task);
            Elements els = task.getElements();
            var types = task.getTypes();
            SourcePositions pos = trees.getSourcePositions();
            Map<String, List<ExecutableElement>> named = new HashMap<>();   // methods of this module by simple name, to find what overrides what
            Map<String, ExecutableElement> outside = new HashMap<>();
            for (CompilationUnitTree cu : cus) {
                String file = root.relativize(Path.of(cu.getSourceFile().toUri())).toString().replace('\\', '/');
                judged.add(file);
                LineMap lines = cu.getLineMap();
                new TreePathScanner<Void, Integer>() {
                    String owner(TreePath p) {  // the class a method sits in, when that class has a name
                        Tree t = p.getParentPath().getLeaf();
                        return t instanceof ClassTree c && c.getSimpleName().length() > 0 ? c.getSimpleName().toString() : null;
                    }
                    @Override public Void visitClass(ClassTree c, Integer cur) {
                        if (c.getSimpleName().length() > 0 && trees.getElement(getCurrentPath()) instanceof TypeElement t && t.getQualifiedName().length() > 0) {
                            classOf.put(t.getQualifiedName().toString(), classes.size());
                            classes.add(new String[] {file, "" + lines.getLineNumber(pos.getStartPosition(cu, c)), "" + lines.getLineNumber(pos.getEndPosition(cu, c)), c.getSimpleName().toString()});
                        }
                        return super.visitClass(c, cur);
                    }
                    @Override public Void visitMethod(MethodTree m, Integer cur) {
                        String cls = owner(getCurrentPath());
                        if (cls != null && trees.getElement(getCurrentPath()) instanceof ExecutableElement e && els.getOrigin(e) == Elements.Origin.EXPLICIT && pos.getEndPosition(cu, m) > 0) {
                            String k = key(e, types);
                            boolean ctor = e.getKind() == ElementKind.CONSTRUCTOR;
                            Unit u = new Unit(units.size(), file, lines.getLineNumber(pos.getStartPosition(cu, m)), lines.getLineNumber(pos.getEndPosition(cu, m)), cls + "." + (ctor ? cls : m.getName()), m.getBody() == null);
                            units.add(u);
                            if (k != null) { unitOf.put(k, u.id()); if (!ctor && !e.getModifiers().contains(Modifier.STATIC) && !e.getModifiers().contains(Modifier.PRIVATE)) named.computeIfAbsent(m.getName().toString(), x -> new ArrayList<>()).add(e); }
                            cur = u.id();
                        }
                        return super.visitMethod(m, cur);
                    }
                    void call(Element el, long at, boolean isNew, String called, Integer cur) {
                        if (cur == null || !(el instanceof ExecutableElement m)) return;
                        String k = key(m, types);
                        if (k == null) return;
                        Set<Modifier> mods = m.getModifiers();
                        boolean virtual = !isNew && m.getKind() != ElementKind.CONSTRUCTOR && !mods.contains(Modifier.STATIC) && !mods.contains(Modifier.PRIVATE) && !mods.contains(Modifier.FINAL);
                        edges.add(new Edge(cur, k, isNew ? ((TypeElement) m.getEnclosingElement()).getQualifiedName().toString() : null, lines.getLineNumber(at), virtual, called));
                        if (virtual && trees.getTree(m) == null) outside.putIfAbsent(k, m);  // declared in a library: what overrides it in the tree is found below
                    }
                    @Override public Void visitMethodInvocation(MethodInvocationTree n, Integer cur) {
                        Tree sel = n.getMethodSelect();
                        String called = sel instanceof MemberSelectTree ms ? ms.getIdentifier().toString() : sel.toString();
                        call(trees.getElement(new TreePath(getCurrentPath(), sel)), pos.getStartPosition(cu, n), false, called, cur);
                        return super.visitMethodInvocation(n, cur);
                    }
                    @Override public Void visitNewClass(NewClassTree n, Integer cur) {
                        if (n.getClassBody() == null) call(trees.getElement(getCurrentPath()), pos.getStartPosition(cu, n), true, "", cur);
                        return super.visitNewClass(n, cur);
                    }
                }.scan(cu, null);
            }
            for (List<ExecutableElement> same : named.values())   // what overrides what, among the methods of one name
                for (ExecutableElement a : same) for (ExecutableElement b : same)
                    if (a != b && els.overrides(a, b, (TypeElement) a.getEnclosingElement())) below.computeIfAbsent(key(b, types), x -> new ArrayList<>()).add(key(a, types));
            for (var lib : outside.entrySet())
                for (ExecutableElement a : named.getOrDefault(lib.getValue().getSimpleName().toString(), List.of()))
                    if (els.overrides(a, lib.getValue(), (TypeElement) a.getEnclosingElement())) below.computeIfAbsent(lib.getKey(), x -> new ArrayList<>()).add(key(a, types));
        }
        StringBuilder o = new StringBuilder("{\"lang\":\"java\",\"files\":[");
        o.append(judged.stream().map(f -> "\"" + f + "\"").collect(Collectors.joining(","))).append("],\"units\":[");
        o.append(units.stream().map(u -> "{\"id\":" + u.id() + ",\"file\":\"" + u.file() + "\",\"line\":" + u.line() + ",\"end\":" + u.end() + ",\"name\":\"" + u.name() + "\",\"same\":-1" + (u.decl() ? ",\"decl\":true" : "") + "}").collect(Collectors.joining(",")));
        o.append("],\"classes\":[");
        for (int i = 0; i < classes.size(); i++) { String[] c = classes.get(i); o.append(i > 0 ? "," : "").append("{\"id\":" + i + ",\"file\":\"" + c[0] + "\",\"line\":" + c[1] + ",\"end\":" + c[2] + ",\"name\":\"" + c[3] + "\"}"); }
        o.append("],\"edges\":[");
        boolean first = true;
        for (Edge e : edges) {
            Integer to = unitOf.get(e.to()), cls = e.cls() == null ? null : classOf.get(e.cls());
            List<Integer> also = !e.virtual() ? List.of() : below.getOrDefault(e.to(), List.of()).stream().map(unitOf::get).filter(Objects::nonNull).distinct().sorted().toList();
            if (e.cls() != null ? cls == null : (to == null && also.isEmpty())) continue;   // lands outside the tree: a library call
            String kind = e.cls() != null ? "new" : (to != null && !units.get(to).decl() ? "static" : "dyn");
            o.append(first ? "" : ",").append("{\"from\":" + e.from() + ",\"to\":" + (to == null ? -1 : to) + (cls != null ? ",\"cls\":" + cls : "") + ",\"line\":" + e.line() + ",\"kind\":\"" + kind + "\""
                + (also.isEmpty() ? "" : ",\"also\":" + also) + "}");
            first = false;
        }
        System.out.println(o.append("],\"dynsites\":[]}"));
    }
}
