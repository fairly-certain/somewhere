package wait

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// importPath is this package's import path, which a file must import to call it.
const importPath = "github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"

// constantWaits returns the position of each call to For, ForEvery or Until in
// src whose condition is a function literal that only returns a constant, such
// as func() bool { return false }: a wait that cannot end early is a real-time
// sleep that the time lint cannot see.
func constantWaits(fset *token.FileSet, name string, src []byte) ([]string, error) {
	file, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, err
	}
	local := ""
	for _, spec := range file.Imports {
		if path, _ := strconv.Unquote(spec.Path.Value); path == importPath {
			local = "wait"
			if spec.Name != nil {
				local = spec.Name.Name
			}
		}
	}
	if local == "" {
		return nil, nil
	}
	var found []string
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := selector.X.(*ast.Ident); !ok || pkg.Name != local {
			return true
		}
		switch selector.Sel.Name {
		case "For", "ForEvery", "Until":
		default:
			return true
		}
		for _, arg := range call.Args {
			if constantCondition(arg) {
				found = append(found, fset.Position(call.Pos()).String())
			}
		}
		return true
	})
	return found, nil
}

// constantCondition says whether expr is a function literal whose body is one
// return of true, false or a literal.
func constantCondition(expr ast.Expr) bool {
	literal, ok := expr.(*ast.FuncLit)
	if !ok || len(literal.Body.List) != 1 {
		return false
	}
	ret, ok := literal.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	switch result := ret.Results[0].(type) {
	case *ast.Ident:
		return result.Name == "true" || result.Name == "false"
	case *ast.BasicLit:
		return true
	}
	return false
}

func TestConstantWaitsFindsAConditionThatCannotChange(t *testing.T) {
	planted := []byte(`package p

import (
	"time"

	w "github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

func f(ok func() bool) {
	w.For(time.Second, func() bool { return false })
	w.ForEvery(time.Second, time.Millisecond, func() bool { return true })
	w.For(time.Second, ok)
	w.For(time.Second, func() bool { return ok() })
}
`)
	found, err := constantWaits(token.NewFileSet(), "planted.go", planted)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || !strings.HasPrefix(found[0], "planted.go:10:") || !strings.HasPrefix(found[1], "planted.go:11:") {
		t.Fatalf("found %v, want the two constant conditions on lines 10 and 11", found)
	}
}

// TestNoWaitHasAConstantCondition refuses a wait whose condition cannot change
// anywhere in the module.
func TestNoWaitHasAConstantCondition(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- the module's own sources.
		if err != nil || !bytes.Contains(src, []byte(importPath)) {
			return err
		}
		found, err := constantWaits(fset, path, src)
		for _, at := range found {
			t.Errorf("%s: a wait whose condition cannot change is a sleep; wait on what the test needs", at)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
