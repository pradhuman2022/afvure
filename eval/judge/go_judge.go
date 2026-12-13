// The Go compiler's own type checker as the judge of a call map: every call in a tree of Go code, with the function it really lands on.
// Usage: go run go_judge.go <root> > truth.json     root is a module (has go.mod) or a tree whose folders are import paths (a copy of GOROOT/src)
// Only the standard library is used, and nothing in the tree is run: the code is parsed and type-checked.
package main

import (
	"encoding/json"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type unit struct {
	ID   int    `json:"id"`
	File string `json:"file"`
	Line int    `json:"line"`
	End  int    `json:"end"`
	Name string `json:"name"`
	Same int    `json:"same"` // for a function in a file left out of this build (another OS): the built function of the same name, or -1
	Decl bool   `json:"decl,omitempty"` // only declared (a method of an interface): it has no body, so it calls nothing
}
type edge struct {
	From int    `json:"from"`
	To   int    `json:"to"` // -1: declared outside the tree
	Line int    `json:"line"`
	Kind string `json:"kind"` // static | dyn (through an interface)
	Also []int  `json:"also,omitempty"`
}

var (
	fset   = token.NewFileSet()
	ctx    = build.Default
	loaded = map[string]*types.Package{}
	infos  = map[string]*types.Info{}
	files  = map[string][]*ast.File{}
	root   string
)

type loader struct{}

func (loader) Import(path string) (*types.Package, error) { return loader{}.ImportFrom(path, root, 0) }
func (loader) ImportFrom(path, dir string, _ types.ImportMode) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	bp, err := ctx.Import(path, dir, 0)
	if err != nil {
		return nil, err
	}
	if p, ok := loaded[bp.ImportPath]; ok {
		return p, nil
	}
	var fs []*ast.File
	for _, name := range bp.GoFiles {
		if f, err := parser.ParseFile(fset, filepath.Join(bp.Dir, name), nil, parser.SkipObjectResolution); err == nil {
			fs = append(fs, f)
		}
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: loader{}, Error: func(error) {}, Sizes: types.SizesFor("gc", ctx.GOARCH), FakeImportC: true}
	p, _ := conf.Check(bp.ImportPath, fset, fs, info)
	loaded[bp.ImportPath], infos[bp.ImportPath], files[bp.ImportPath] = p, info, fs
	return p, nil
}

func main() {
	root, _ = filepath.Abs(os.Args[1])
	ctx.CgoEnabled = false
	prefix := ""
	if b, err := os.ReadFile(filepath.Join(root, "go.mod")); err == nil {
		prefix = regexp.MustCompile(`(?m)^module\s+(\S+)`).FindStringSubmatch(string(b))[1] + "/"
		os.Chdir(root)
	}
	dirs := map[string]bool{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			rel, _ := filepath.Rel(root, filepath.Dir(p))
			dirs[filepath.ToSlash(rel)] = true
		}
		return nil
	})
	var rels []string
	for d := range dirs {
		rels = append(rels, d)
	}
	sort.Strings(rels)

	var units []unit
	of := map[*types.Func]int{}       // the function a compiler object is
	byName := map[string]int{}        // folder + receiver.name -> the built function
	body := map[int]*ast.FuncDecl{}
	pkgOf := map[int]string{}
	judged := []string{}
	var named []*types.Named
	name := func(d *ast.FuncDecl) string {
		if d.Recv == nil || len(d.Recv.List) == 0 {
			return d.Name.Name
		}
		t := d.Recv.List[0].Type
		for {
			switch x := t.(type) {
			case *ast.StarExpr:
				t = x.X
				continue
			case *ast.IndexExpr:
				t = x.X
				continue
			case *ast.IndexListExpr:
				t = x.X
				continue
			case *ast.ParenExpr:
				t = x.X
				continue
			}
			break
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + d.Name.Name
		}
		return d.Name.Name
	}
	for _, rel := range rels {
		path := strings.TrimSuffix(prefix+rel, "/.")
		if rel == "." {
			path = strings.TrimSuffix(prefix, "/")
		}
		if _, err := (loader{}).ImportFrom(path, root, 0); err != nil {
			continue
		}
		p := loaded[path]
		if p == nil {
			continue
		}
		built := map[string]bool{}
		for _, f := range files[path] {
			fn := filepath.Base(fset.Position(f.Pos()).Filename)
			built[fn] = true
			judged = append(judged, rel+"/"+fn)
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					u := unit{len(units), rel + "/" + fn, fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line, name(fd), -1, false}
					units = append(units, u)
					if o, ok := infos[path].Defs[fd.Name].(*types.Func); ok {
						of[o] = u.ID
					}
					byName[rel+"\x00"+u.Name] = u.ID
					body[u.ID], pkgOf[u.ID] = fd, path
				} else if gd, ok := d.(*ast.GenDecl); ok { // a method an interface declares is a place too: a call through the interface names it
					for _, sp := range gd.Specs {
						ts, _ := sp.(*ast.TypeSpec)
						if ts == nil {
							continue
						}
						if it, ok := ts.Type.(*ast.InterfaceType); ok && it.Methods != nil {
							for _, m := range it.Methods.List {
								for _, id := range m.Names {
									if o, ok := infos[path].Defs[id].(*types.Func); ok {
										of[o] = len(units)
										units = append(units, unit{len(units), rel + "/" + fn, fset.Position(m.Pos()).Line, fset.Position(m.End()).Line, ts.Name.Name + "." + id.Name, -1, true})
									}
								}
							}
						}
					}
				}
			}
		}
		for _, n := range p.Scope().Names() {
			if tn, ok := p.Scope().Lookup(n).(*types.TypeName); ok && !tn.IsAlias() {
				if nt, ok := tn.Type().(*types.Named); ok && nt.TypeParams().Len() == 0 && !types.IsInterface(nt) {
					named = append(named, nt)
				}
			}
		}
		// files of this folder that this build leaves out (other systems): their functions are listed, so a link to one can be told apart
		ents, _ := os.ReadDir(filepath.Join(root, rel))
		for _, e := range ents {
			if n := e.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") && !built[n] {
				if f, err := parser.ParseFile(fset, filepath.Join(root, rel, n), nil, parser.SkipObjectResolution); err == nil {
					for _, d := range f.Decls {
						if fd, ok := d.(*ast.FuncDecl); ok {
							u := unit{len(units), rel + "/" + n, fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line, name(fd), -1, false}
							if s, ok := byName[rel+"\x00"+u.Name]; ok {
								u.Same = s
							}
							units = append(units, u)
						}
					}
				}
			}
		}
	}

	impls := map[*types.Func][]int{}
	implementers := func(m *types.Func, iface types.Type) []int {
		if r, ok := impls[m]; ok {
			return r
		}
		it, _ := iface.Underlying().(*types.Interface)
		var out []int
		if it != nil {
			for _, nt := range named {
				var t types.Type = nt
				if !types.Implements(t, it) {
					if t = types.NewPointer(nt); !types.Implements(t, it) {
						continue
					}
				}
				if sel := types.NewMethodSet(t).Lookup(m.Pkg(), m.Name()); sel != nil {
					if f, ok := sel.Obj().(*types.Func); ok {
						if id, ok := of[f.Origin()]; ok {
							out = append(out, id)
						}
					}
				}
			}
		}
		sort.Ints(out)
		impls[m] = out
		return out
	}

	var edges []edge
	dyn := [][3]any{}
	for id := 0; id < len(units); id++ {
		fd := body[id]
		if fd == nil || fd.Body == nil {
			continue
		}
		info := infos[pkgOf[id]]
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fun := ast.Unparen(call.Fun)
			for {
				if x, ok := fun.(*ast.IndexExpr); ok {
					fun = ast.Unparen(x.X)
				} else if x, ok := fun.(*ast.IndexListExpr); ok {
					fun = ast.Unparen(x.X)
				} else {
					break
				}
			}
			line := fset.Position(call.Lparen).Line
			var obj types.Object
			called := ""
			switch f := fun.(type) {
			case *ast.Ident:
				obj, called = info.Uses[f], f.Name
			case *ast.SelectorExpr:
				obj, called = info.Uses[f.Sel], f.Sel.Name
			case *ast.FuncLit:
				return true
			default:
				if tv, ok := info.Types[fun]; !ok || !tv.IsType() {
					dyn = append(dyn, [3]any{id, "", line})
				}
				return true
			}
			switch o := obj.(type) {
			case *types.Func:
				o = o.Origin()
				sig, _ := o.Type().(*types.Signature)
				if sig != nil && sig.Recv() != nil && types.IsInterface(sig.Recv().Type()) {
					to := -1
					if t, ok := of[o]; ok {
						to = t
					}
					if also := implementers(o, sig.Recv().Type()); to >= 0 || len(also) > 0 {
						edges = append(edges, edge{id, to, line, "dyn", also})
					}
				} else if t, ok := of[o]; ok {
					edges = append(edges, edge{id, t, line, "static", nil})
				}
			case *types.Var: // a call through a value (a field or variable that holds a function): the type checker cannot say where it lands
				dyn = append(dyn, [3]any{id, called, line})
			}
			return true
		})
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"lang": "go", "files": judged, "units": units, "classes": []any{}, "edges": edges, "dynsites": dyn})
}
