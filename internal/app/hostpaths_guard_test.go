package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Spec 12.6: every command uses the canonical host config, data and runtime
// directories (hostPaths), never raw paths.FromEnv: with a symlinked $HOME
// or config dir the raw spelling breaks the no-follow volume-store walks and
// the config editor. Only hostPaths itself may call paths.FromEnv. The scan
// covers every build-tagged file (doctor/setup are darwin-only).
func TestCommandsUseCanonicalHostPaths(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "hostPaths" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "FromEnv" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "paths" {
						t.Errorf("%s: %s calls paths.FromEnv; use hostPaths", fset.Position(sel.Pos()), fn.Name.Name)
					}
				}
				return true
			})
		}
	}
}
