// Package analyzer implements a static analysis pass that tracks which
// context.Context key types flow into each function call site, using SSA-based
// inference in both directions:
//
//   - Forward (provisions): context.WithValue(ctx, key, val) propagates the
//     key type to the returned context via SSA def-use chains.
//
//   - Backward (requirements): invoke ctx.Value(key) reveals which key types
//     the function needs in its context parameter.
//
// Facts are exported per function so interprocedural checking works across
// package boundaries (go/analysis processes packages in dependency order).
//
// # Suppressing a specific ctx.Value read
//
// Place a //ctx:optional comment on the same line as a ctx.Value call to
// exclude that particular read from requirement inference:
//
//	val := ctx.Value(traceKey{}) //ctx:optional
//
// The key is no longer inferred as required for the enclosing function, so
// callers are not checked for it. Use this for genuinely optional lookups
// (feature flags, tracing hints) where absence is handled gracefully.
//
// # Annotation escape hatch
//
// For dynamic keys (any-typed) that SSA cannot track, functions may declare
// their requirements with a doc comment:
//
//	//ctx:requires myapp/trace.Key,myapp/auth.UserKey
//	func HandleRequest(ctx context.Context, ...) { ... }
//
// Annotations are additive: they extend, not replace, SSA-inferred keys.
//
// # Known limitations
//
//   - Dynamic keys (any-typed): untrackable by static analysis; use annotations.
//   - Context stored in struct fields: requires pointer analysis, out of scope.
//   - Interface/function-value callees: treated conservatively (no facts assumed).
//   - Mutually recursive context threading: conservative (no fixpoint iteration).
package analyzer

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/ssa"
)

// Analyzer is the exported analysis.Analyzer for use with go vet,
// golangci-lint, or singlechecker/multichecker.
var Analyzer = &analysis.Analyzer{
	Name:      "contextual",
	Doc:       "tracks context.Context key types through call sites (annotation-free SSA inference)",
	Run:       run,
	Requires:  []*analysis.Analyzer{inspect.Analyzer, buildssa.Analyzer},
	FactTypes: []analysis.Fact{(*FuncCtxFact)(nil)},
}

// ─── Facts ───────────────────────────────────────────────────────────────────

// FuncCtxFact is an inter-package fact attached to a *types.Func.
// RequiredKeys: fully-qualified key type strings the function's ctx must carry.
// ProvidedKeys: key types this function guarantees to add to the ctx it holds
// (used by callers that receive a context back from this function).
type FuncCtxFact struct {
	RequiredKeys []string
	ProvidedKeys []string
}

func (*FuncCtxFact) AFact() {}
func (f *FuncCtxFact) String() string {
	var parts []string
	if len(f.RequiredKeys) > 0 {
		parts = append(parts, "requires="+strings.Join(f.RequiredKeys, ","))
	}
	if len(f.ProvidedKeys) > 0 {
		parts = append(parts, "provides="+strings.Join(f.ProvidedKeys, ","))
	}
	return strings.Join(parts, " ")
}

// ─── Key-set type ─────────────────────────────────────────────────────────────

type keySet map[string]struct{}

func newKeySet(keys ...string) keySet {
	ks := make(keySet, len(keys))
	for _, k := range keys {
		ks[k] = struct{}{}
	}
	return ks
}

func (ks keySet) add(k string) { ks[k] = struct{}{} }

func (ks keySet) union(other keySet) keySet {
	out := make(keySet, len(ks)+len(other))
	for k := range ks {
		out[k] = struct{}{}
	}
	for k := range other {
		out[k] = struct{}{}
	}
	return out
}

func (ks keySet) contains(k string) bool {
	_, ok := ks[k]
	return ok
}

func (ks keySet) slice() []string {
	out := make([]string, 0, len(ks))
	for k := range ks {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// intersectKeySet returns keys present in both a and b.
func intersectKeySet(a, b keySet) keySet {
	result := make(keySet)
	for k := range a {
		if b.contains(k) {
			result[k] = struct{}{}
		}
	}
	return result
}

// ─── Optional-line tracking ───────────────────────────────────────────────────

// optionalLines records source lines that carry a //ctx:optional marker.
// A ctx.Value call on such a line is excluded from RequiredKeys inference.
type optionalLines struct {
	fset   *token.FileSet
	byFile map[string]map[int]bool // filename → set of line numbers
}

// buildOptionalLines scans all comments in the current package for
// //ctx:optional markers and records their (filename, line) pairs.
func buildOptionalLines(pass *analysis.Pass) *optionalLines {
	ol := &optionalLines{
		fset:   pass.Fset,
		byFile: make(map[string]map[int]bool),
	}
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if !strings.Contains(c.Text, "ctx:optional") {
					continue
				}
				p := pass.Fset.Position(c.Pos())
				if ol.byFile[p.Filename] == nil {
					ol.byFile[p.Filename] = make(map[int]bool)
				}
				ol.byFile[p.Filename][p.Line] = true
			}
		}
	}
	return ol
}

// isOptional reports whether the source position pos falls on a line marked
// with //ctx:optional. The comment must be on the same line as the call.
func (ol *optionalLines) isOptional(pos token.Pos) bool {
	p := ol.fset.Position(pos)
	if !p.IsValid() {
		return false
	}
	return ol.byFile[p.Filename][p.Line]
}

// ─── Annotation parsing (escape hatch) ───────────────────────────────────────

const (
	requiresPrefix = "//ctx:requires "
	providesPrefix = "//ctx:provides "
)

func parseAnnotations(doc *ast.CommentGroup) (requires, provides []string) {
	if doc == nil {
		return
	}
	for _, c := range doc.List {
		text := c.Text
		if strings.HasPrefix(text, requiresPrefix) {
			requires = splitKeys(strings.TrimPrefix(text, requiresPrefix))
		}
		if strings.HasPrefix(text, providesPrefix) {
			provides = splitKeys(strings.TrimPrefix(text, providesPrefix))
		}
	}
	return
}

func splitKeys(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseAnnotationFacts walks FuncDecls and extracts //ctx: annotations.
// Keys in annotations are resolved to fully-qualified import-path form so they
// compare equal to the keys produced by ssaKeyType.
func parseAnnotationFacts(pass *analysis.Pass, insp *inspector.Inspector) map[*types.Func]FuncCtxFact {
	result := make(map[*types.Func]FuncCtxFact)
	insp.Preorder([]ast.Node{(*ast.FuncDecl)(nil)}, func(n ast.Node) {
		fn := n.(*ast.FuncDecl)
		requires, provides := parseAnnotations(fn.Doc)
		if len(requires) == 0 && len(provides) == 0 {
			return
		}
		obj := pass.TypesInfo.Defs[fn.Name]
		if obj == nil {
			return
		}
		fnObj, ok := obj.(*types.Func)
		if !ok {
			return
		}
		for i, k := range requires {
			requires[i] = resolveAnnotationKey(pass, k)
		}
		for i, k := range provides {
			provides[i] = resolveAnnotationKey(pass, k)
		}
		result[fnObj] = FuncCtxFact{RequiredKeys: requires, ProvidedKeys: provides}
	})
	return result
}

// resolveAnnotationKey normalises a key written in an annotation comment to the
// same fully-qualified "importpath.TypeName" format that ssaKeyType produces.
//
// Users may write short package names (e.g. "auth.UserKey") or already-qualified
// paths (e.g. "myapp/auth.UserKey"). Short names are resolved by matching against
// the current package's own name and its direct imports. Already-qualified keys
// (containing "/") are returned unchanged.
func resolveAnnotationKey(pass *analysis.Pass, key string) string {
	// Already fully qualified if it contains a slash (import path form).
	if strings.Contains(key, "/") {
		return key
	}
	dot := strings.LastIndex(key, ".")
	if dot < 0 {
		return key // no package prefix — leave as-is
	}
	pkgName, typeName := key[:dot], key[dot+1:]

	// Current package?
	if pass.Pkg.Name() == pkgName {
		return pass.Pkg.Path() + "." + typeName
	}
	// Direct import?
	for _, imp := range pass.Pkg.Imports() {
		if imp.Name() == pkgName {
			return imp.Path() + "." + typeName
		}
	}
	return key // unresolvable — leave as-is; will silently fail to match
}

// ─── SSA helpers ─────────────────────────────────────────────────────────────

// isContextIface returns true if t is the context.Context interface
// (identified by its 4 methods: Deadline, Done, Err, Value).
func isContextIface(t types.Type) bool {
	iface, ok := t.Underlying().(*types.Interface)
	if !ok || iface.NumMethods() != 4 {
		return false
	}
	methods := make(map[string]bool, 4)
	for i := 0; i < iface.NumMethods(); i++ {
		methods[iface.Method(i).Name()] = true
	}
	return methods["Deadline"] && methods["Done"] && methods["Err"] && methods["Value"]
}

// isContextWithValue returns true if fn is context.WithValue.
func isContextWithValue(fn *ssa.Function) bool {
	return fn.Name() == "WithValue" &&
		fn.Package() != nil &&
		fn.Package().Pkg.Path() == "context"
}

// ssaKeyType returns the qualified type string for an SSA value used as a
// context key. It unwraps *ssa.MakeInterface because context.Value/WithValue
// accept any (interface{}), so concrete keys are always boxed at the call site.
// Returns "" for dynamic (any-typed) keys that cannot be tracked statically.
func ssaKeyType(v ssa.Value) string {
	if mi, ok := v.(*ssa.MakeInterface); ok {
		v = mi.X
	}
	t := v.Type()
	if t == nil {
		return ""
	}
	// If still an interface after unwrapping, the key is dynamic — skip.
	if _, ok := t.Underlying().(*types.Interface); ok {
		return ""
	}
	return types.TypeString(t, func(pkg *types.Package) string {
		return pkg.Path()
	})
}

// findCtxArgSSA returns the first argument that is a context.Context, or nil.
func findCtxArgSSA(args []ssa.Value) ssa.Value {
	for _, arg := range args {
		if isContextIface(arg.Type()) {
			return arg
		}
	}
	return nil
}

// ─── SSA-based inference ──────────────────────────────────────────────────────

// inferRequiredKeysSSA finds all ctx.Value(key) interface invocations in fn
// and returns the key types, inferring backward what the function requires.
// Invocations on lines carrying a //ctx:optional comment are skipped.
func inferRequiredKeysSSA(fn *ssa.Function, optional *optionalLines) keySet {
	result := make(keySet)
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			common := call.Common()
			// context.Value is an interface method (invoke), not a static call.
			if !common.IsInvoke() || common.Method.Name() != "Value" {
				continue
			}
			if !isContextIface(common.Value.Type()) {
				continue
			}
			if len(common.Args) < 1 {
				continue
			}
			if optional.isOptional(instr.Pos()) {
				continue // caller decided this lookup is non-mandatory
			}
			if k := ssaKeyType(common.Args[0]); k != "" {
				result.add(k)
			}
		}
	}
	return result
}

// inferProvidedKeysSSA finds all context.WithValue calls in fn and returns
// the key types, capturing what keys the function adds to any context.
func inferProvidedKeysSSA(fn *ssa.Function) keySet {
	result := make(keySet)
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			common := call.Common()
			if common.IsInvoke() {
				continue
			}
			callee := common.StaticCallee()
			if callee == nil || !isContextWithValue(callee) {
				continue
			}
			if len(common.Args) < 2 {
				continue
			}
			if k := ssaKeyType(common.Args[1]); k != "" {
				result.add(k)
			}
		}
	}
	return result
}

// ─── SSA-based forward dataflow ───────────────────────────────────────────────

// buildValueKeys performs a single forward pass over fn's SSA instructions,
// tracking which key types each context.Context-typed value provably carries.
//
// Conservative choices:
//   - phi nodes: intersection of incoming edges (keys present on ALL paths).
//   - unknown callee: empty set (no keys assumed).
//   - loops: single pass yields empty keys for phi back-edges (correct: we
//     can't prove the loop body executed, so we can't prove keys were added).
func buildValueKeys(pass *analysis.Pass, fn *ssa.Function) map[ssa.Value]keySet {
	vals := make(map[ssa.Value]keySet)

	// Seed context parameters from this function's own fact (annotation keys).
	fnObj, _ := fn.Object().(*types.Func)
	var selfFact FuncCtxFact
	if fnObj != nil {
		pass.ImportObjectFact(fnObj, &selfFact)
	}
	for _, p := range fn.Params {
		if isContextIface(p.Type()) {
			// Seed with RequiredKeys: the annotation contract says callers will
			// provide these keys, so we may assume they are present inside the body.
			vals[p] = newKeySet(selfFact.RequiredKeys...)
		}
	}

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			switch v := instr.(type) {
			case *ssa.Phi:
				if !isContextIface(v.Type()) {
					continue
				}
				// Conservative intersection across all incoming paths.
				var merged keySet
				for i, edge := range v.Edges {
					edgeKeys := vals[edge]
					if edgeKeys == nil {
						edgeKeys = make(keySet)
					}
					if i == 0 {
						merged = edgeKeys
					} else {
						merged = intersectKeySet(merged, edgeKeys)
					}
				}
				vals[v] = merged

			case *ssa.Call:
				if !isContextIface(v.Type()) {
					continue
				}
				common := v.Common()
				if common.IsInvoke() {
					continue
				}
				callee := common.StaticCallee()
				if callee != nil && isContextWithValue(callee) && len(common.Args) >= 2 {
					parent := vals[common.Args[0]]
					if parent == nil {
						parent = make(keySet)
					}
					k := ssaKeyType(common.Args[1])
					if k != "" {
						vals[v] = parent.union(newKeySet(k))
					} else {
						vals[v] = parent
					}
				} else if callee != nil {
					if calleeObj, ok := callee.Object().(*types.Func); ok {
						var fact FuncCtxFact
						if pass.ImportObjectFact(calleeObj, &fact) {
							vals[v] = newKeySet(fact.ProvidedKeys...)
							continue
						}
					}
					vals[v] = make(keySet)
				}
			}
		}
	}
	return vals
}

// checkFuncSSA checks every static call site in fn: if the callee has
// RequiredKeys, verify they are provably present in the context argument.
func checkFuncSSA(pass *analysis.Pass, fn *ssa.Function) {
	valueKeys := buildValueKeys(pass, fn)

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			common := call.Common()
			if common.IsInvoke() {
				continue
			}
			callee := common.StaticCallee()
			if callee == nil {
				continue // conservative: skip dynamic/interface callees
			}
			calleeObj, ok := callee.Object().(*types.Func)
			if !ok {
				continue
			}
			var fact FuncCtxFact
			if !pass.ImportObjectFact(calleeObj, &fact) || len(fact.RequiredKeys) == 0 {
				continue
			}

			ctxArg := findCtxArgSSA(common.Args)
			if ctxArg == nil {
				continue
			}
			present := valueKeys[ctxArg]
			if present == nil {
				present = make(keySet)
			}

			for _, required := range fact.RequiredKeys {
				if !present.contains(required) {
					pass.Reportf(
						instr.Pos(),
						"call to %s requires ctx key %q but it is not provably present (have: %v)",
						calleeObj.Name(),
						required,
						present.slice(),
					)
				}
			}
		}
	}
}

// ─── Core run function ────────────────────────────────────────────────────────

func run(pass *analysis.Pass) (interface{}, error) {
	ssainput := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	// Collect annotation overrides and optional-read markers.
	annotations := parseAnnotationFacts(pass, insp)
	optional := buildOptionalLines(pass)

	// Phase 1: export a FuncCtxFact for every function in this package,
	// merging SSA-inferred keys with any annotation overrides.
	for _, fn := range ssainput.SrcFuncs {
		fnObj, ok := fn.Object().(*types.Func)
		if !ok || fnObj == nil {
			continue
		}

		annot := annotations[fnObj]

		required := newKeySet(annot.RequiredKeys...)
		for k := range inferRequiredKeysSSA(fn, optional) {
			required.add(k)
		}

		provided := newKeySet(annot.ProvidedKeys...)
		for k := range inferProvidedKeysSSA(fn) {
			provided.add(k)
		}

		req := required.slice()
		prov := provided.slice()
		if len(req) == 0 && len(prov) == 0 {
			continue // nothing to export; callers have nothing to check
		}
		pass.ExportObjectFact(fnObj, &FuncCtxFact{
			RequiredKeys: req,
			ProvidedKeys: prov,
		})
	}

	// Phase 2: check every call site in this package against callee facts.
	for _, fn := range ssainput.SrcFuncs {
		checkFuncSSA(pass, fn)
	}

	return nil, nil
}
