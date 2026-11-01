// Package errwrap has no code. It holds a repository-wide guard against one
// specific defect shape: an error wrapped with "%w: %v".
//
// That shape loses the cause. The outer sentinel still matches (the %w is on it),
// so a naive check passes, but errors.Is on the inner error is false forever. Both
// instances found in this project had exactly that property:
//
//	dialer.fail / dialer.Forward: pool.ErrCostCap was formatted with %v, so the
//	entry layer's 503 / SOCKS5 rep=0x02 branches were unreachable code. Clients
//	got "502 ... budget exhausted" for a condition that is not about the budget.
//
//	probe/syn_windows.go: the syscall cause was formatted with %v, so a caller
//	could not tell "raw sockets are denied" from any other failure.
//
// The second one was easy to miss: %w on the *outer* sentinel keeps the message
// and keeps errors.Is(sentinel) working, so reading the code looks fine and only a
// caller inspecting the cause *inside* is affected. A grep-shaped test is the cheap
// way to keep the shape from returning.
package errwrap

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestNoVerbWrappedErrorCause rejects fmt.Errorf calls whose format string
// contains both a %w and a %v.
//
// A "%w: %v" wrap is always a mistake: if the second operand is an error it should
// be %w so the chain survives; if it is not an error, pairing it with a %w is
// confusing about which operand the chain carries.
func TestNoVerbWrappedErrorCause(t *testing.T) {
	root := repoRoot(t)

	type finding struct {
		where  string
		format string
	}
	var offenders []finding

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "SunnyNet", "spike", "dist", "logs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Errorf" {
				return true
			}
			// Only the fmt.Errorf form.
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "fmt" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			fmtStr, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				return true
			}
			if strings.Contains(fmtStr, "%w") && strings.Contains(fmtStr, "%v") {
				p := fset.Position(call.Pos())
				rel, rerr := filepath.Rel(root, p.Filename)
				if rerr != nil {
					rel = p.Filename
				}
				offenders = append(offenders, finding{
					where:  rel + ":" + strconv.Itoa(p.Line),
					format: fmtStr,
				})
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	if len(offenders) > 0 {
		var lines []string
		for _, o := range offenders {
			lines = append(lines, o.where+"  fmt="+o.format)
		}
		t.Fatalf("found %d fmt.Errorf call(s) mixing %%w and %%v.\n"+
			"Use %%w for every error operand so errors.Is can reach it:\n  %s\n\n"+
			"Why this matters: with %%v the cause is formatted into a string and the\n"+
			"chain ends there. The outer sentinel still matches, so nothing looks\n"+
			"broken until a caller checks the inner error -- which is how the entry\n"+
			"layer's 503 / rep=0x02 branches became unreachable code.",
			len(offenders), strings.Join(lines, "\n  "))
	}
}

// verbPattern matches the verbs that consume an operand.
var verbPattern = regexp.MustCompile(`%[sdvwqftxX]`)

// repoRoot walks up from the test's working directory to the module root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

// TestErrorfDoesNotStringifyAnErrorOperand closes the gap the audit named: the
// %w+%v rule above only catches a format that mixes the two verbs. It does not
// catch the shape that actually caused the cleartext regression --
//
//	writeProxyError(w, fmt.Errorf("转发失败: %v", err))
//
// where a single %v silently flattens an error into a string. That reads like
// ordinary log enrichment, passes every review, and detaches the cause: the entry
// layer's errors.Is(err, pool.ErrCostCap) then misses it, and a 503 promised by
// the README becomes a 502. Wrapping with %w costs nothing and keeps the chain.
//
// The rule uses syntax only, so it is a heuristic: it flags a %v whose operand is
// a bare identifier whose name ends in "err"/"Err". Genuine non-error operands
// (reflect.Kind, numbers, ret codes) do not match, and error values that *should*
// stay strings would have to be deliberately renamed to slip through, which is a
// visible act rather than an accident.
func TestErrorfDoesNotStringifyAnErrorOperand(t *testing.T) {
	root := repoRoot(t)

	var offenders []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "SunnyNet", "spike", "dist", "logs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Errorf" {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "fmt" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			fmtStr, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				return true
			}
			// Positional verb walk: only plain %v is of interest here.
			verbs := verbPattern.FindAllString(fmtStr, -1)
			for i, verb := range verbs {
				if verb != "%v" {
					continue
				}
				argIdx := i + 1
				if argIdx >= len(call.Args) {
					continue
				}
				id, ok := call.Args[argIdx].(*ast.Ident)
				if !ok {
					continue
				}
				name := id.Name
				if !strings.Contains(name, "err") && !strings.Contains(name, "Err") {
					continue
				}
				p := fset.Position(call.Pos())
				rel, rerr := filepath.Rel(root, p.Filename)
				if rerr != nil {
					rel = p.Filename
				}
				offenders = append(offenders, rel+":"+strconv.Itoa(p.Line)+
					"  operand "+name+"  fmt="+fmtStr)
				break
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	if len(offenders) > 0 {
		t.Fatalf("fmt.Errorf stringifies an error operand with %%v in %d place(s):\n  %s\n\n"+
			"Use %%w so errors.Is can still reach the cause:\n"+
			"  fmt.Errorf(\"转发失败: %%w\", err)   // chain preserved\n"+
			"  fmt.Errorf(\"转发失败: %%v\", err)   // cause flattened, callers see only text\n\n"+
			"This is not cosmetic: it is how the cleartext path's 503 became a 502 while\n"+
			"all 15 packages stayed green.",
			len(offenders), strings.Join(offenders, "\n  "))
	}
}
