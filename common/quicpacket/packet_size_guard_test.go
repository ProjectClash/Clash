package quicpacket

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

var packetSizeGuardExceptions = map[string]string{
	"adapter/outbound/masque.go:NewMasque":     "MASQUE probes the path for its 1280-byte inner packets",
	"transport/masque/masque.go:ConnectTunnel": "MASQUE probes the path for its 1280-byte inner packets",
	"transport/masque/l4proxy.go:dialConn":     "MASQUE probes the path for its 1280-byte inner packets",
	"transport/trusttunnel/quic.go:configHTTP3Server": "a server's listener",
	"common/quicpacket/quicpackettest/server.go:Start": "the tests' server",
}

const (
	quicGoPath    = "github.com/metacubex/quic-go"
	jlsQUICGoPath = "github.com/metacubex/jls-quic-go"
	http3Path     = "github.com/metacubex/quic-go/http3"
	selfPath      = "github.com/ProjectClash/Clash/common/quicpacket"
	packetSizeGuardMinimumSites = 14
)

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate this file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestEveryQUICClientConfigDecidesItsPacketSizeHere(t *testing.T) {
	root := repositoryRoot(t)
	sites := 0
	matchedExceptions := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			switch rel {
			case ".git", "third_party", "listener", "apple", "docs", "test", "node_modules":
				return filepath.SkipDir
			}
			if strings.HasPrefix(entry.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(source), quicGoPath) && !strings.Contains(string(source), jlsQUICGoPath) {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		quicNames, http3Names, selfNames := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, spec := range file.Imports {
			importPath, _ := strconv.Unquote(spec.Path.Value)
			name := filepath.Base(importPath)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			switch importPath {
			case quicGoPath, jlsQUICGoPath:
				if spec.Name == nil {
					name = "quic"
				}
				quicNames[name] = true
			case http3Path:
				http3Names[name] = true
			case selfPath:
				selfNames[name] = true
			}
		}
		check := func(site, function string, body ast.Node) {
			sites++
			key := rel + ":" + function
			if _, ok := packetSizeGuardExceptions[key]; ok {
				matchedExceptions[key] = true
				return
			}
			if body == nil || !callsApply(body, selfNames) {
				t.Errorf("%s: %s in %s does not go through quicpacket.Apply or ApplyJLS", rel, site, function)
			}
		}
		for _, decl := range file.Decls {
			function, body := declName(decl)
			ast.Inspect(decl, func(node ast.Node) bool {
				literal, ok := node.(*ast.CompositeLit)
				if !ok {
					return true
				}
				selector, ok := literal.Type.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := selector.X.(*ast.Ident)
				if !ok {
					return true
				}
				switch {
				case quicNames[pkg.Name] && selector.Sel.Name == "Config":
					check("a quic.Config literal", function, body)
				case http3Names[pkg.Name] && selector.Sel.Name == "Transport":
					key := rel + ":" + function
					if _, ok := packetSizeGuardExceptions[key]; ok {
						sites++
						matchedExceptions[key] = true
						return true
					}
					sites++
					if !namesField(literal, "QUICConfig") {
						t.Errorf("%s: an http3.Transport literal in %s does not name its QUICConfig, so http3's default runs", rel, function)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sites < packetSizeGuardMinimumSites {
		t.Errorf("found %d QUIC configuration sites, want at least %d: the guard stopped seeing them", sites, packetSizeGuardMinimumSites)
	}
	for key := range packetSizeGuardExceptions {
		if !matchedExceptions[key] {
			t.Errorf("exception %s matches no QUIC configuration any more; remove it", key)
		}
	}
}

func declName(decl ast.Decl) (string, ast.Node) {
	function, ok := decl.(*ast.FuncDecl)
	if !ok {
		return "package scope", nil
	}
	return function.Name.Name, function.Body
}

func callsApply(body ast.Node, selfNames map[string]bool) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return !found
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := selector.X.(*ast.Ident)
		if ok && selfNames[pkg.Name] && (selector.Sel.Name == "Apply" || selector.Sel.Name == "ApplyJLS") {
			found = true
		}
		return !found
	})
	return found
}

func namesField(literal *ast.CompositeLit, field string) bool {
	for _, element := range literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := pair.Key.(*ast.Ident); ok && key.Name == field {
			return true
		}
	}
	return false
}
