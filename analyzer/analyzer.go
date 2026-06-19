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
// # *http.Request exception
//
// Functions that accept *http.Request are treated identically to functions that
// accept context.Context. Key bindings via
//
//	r = r.WithContext(context.WithValue(r.Context(), key, val))
//
// are tracked through the SSA def-use chain: r.Context() propagates r's key
// set to the returned context, and r.WithContext(ctx) propagates ctx's key set
// to the returned request. Callers that pass a *http.Request are checked for
// required keys the same way as callers passing a context.Context.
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
// A function may also declare that a key must be ABSENT in any context passed
// to it (a negative requirement). If a caller provably carries that key, the
// analyzer reports an error:
//
//	//ctx:forbids myapp/firestore.transactionKey
//	func DoWork(ctx context.Context) { ... }
//
// Annotations are additive: they extend, not replace, SSA-inferred keys.
//
// # Poison keys
//
// A "poison" key is a context key where the correct usage pattern is
// read-then-write: read the key first (to guard against it already being set),
// then write it. Reading the key from a context that already provably carries
// it (i.e. after a write in the same control-flow path) is an error.
//
// Mark write sites with //ctx:poison:
//
//	ctx = context.WithValue(ctx, txKey{}, tx) //ctx:poison
//
// This produces two effects for the enclosing function:
//   - The key is added to the function's PoisonKeys fact (so the key's
//     "poison lineage" propagates to callers via buildValueKeys).
//   - Any ctx.Value call in the same function (or a caller) where the context
//     provably carries a poison-tainted value of that key is flagged.
//
// Multiple consecutive poison writes without an intervening read are allowed:
//
//	ctx = context.WithValue(ctx, txKey{}, tx1) //ctx:poison  // OK
//	ctx = context.WithValue(ctx, txKey{}, tx2) //ctx:poison  // OK – no read in between
//
// Mark read sites with //ctx:optional so the key is never counted as required:
//
//	tx := ctx.Value(txKey{}) //ctx:optional
//
// # Global config
//
// [Config.GlobalOptionalKeys] lists key types globally ignored at read sites.
// [Config.GlobalPoisonKeys]   lists key types treated as poison at every write
// site; they are also implicitly optional at every read site.
//
// Both can be set programmatically or via analyzer flags:
//
//	-global-optional-keys=k1,k2
//	-global-poison-keys=k1,k2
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

// ─── Config ───────────────────────────────────────────────────────────────────

// Config holds runtime settings for the analyzer. Both the standalone CLI
// (via Analyzer.Flags / singlechecker) and the golangci-lint plugin write
// here before analysis runs; the analyzer reads it once per pass.
var Config struct {
	// GlobalOptionalKeys lists fully-qualified key types that are silently
	// ignored at read sites. A ctx.Value call for one of these keys is never
	// counted as a requirement, so callers are never checked for it.
	GlobalOptionalKeys []string

	// GlobalPoisonKeys lists fully-qualified key types that are treated as
	// poison at every write site (context.WithValue). Reading a poison key
	// from a context that provably carries it is an error.
	// Poison keys are also automatically optional at read sites.
	GlobalPoisonKeys []string
}

// commaSepFlag implements flag.Value so that Analyzer.Flags entries can bind
// directly to []string fields in Config via a single comma-separated argument.
type commaSepFlag []string

func (f *commaSepFlag) String() string { return strings.Join(*f, ",") }
func (f *commaSepFlag) Set(s string) error {
	*f = splitKeys(s)
	return nil
}

func init() {
	Analyzer.Flags.Var((*commaSepFlag)(&Config.GlobalOptionalKeys),
		"global-optional-keys",
		"comma-separated key types never treated as required (e.g. tracing spans, feature flags)")
	Analyzer.Flags.Var((*commaSepFlag)(&Config.GlobalPoisonKeys),
		"global-poison-keys",
		"comma-separated key types that must be read before being written (poison pattern)")
}

// ─── Facts ───────────────────────────────────────────────────────────────────

// FuncCtxFact is an inter-package fact attached to a *types.Func.
//
//   - RequiredKeys:  caller must provide these keys in the context.
//   - ProvidedKeys:  callee adds these keys to the context it returns.
//   - ForbiddenKeys: caller must not have these keys present (from //ctx:forbids).
//   - PoisonKeys:    keys that this function writes with //ctx:poison semantics.
//     A key in PoisonKeys is always also in ProvidedKeys. The PoisonKeys entry
//     propagates poison lineage to callers' forward dataflow so that read-after-
//     write detection works across call boundaries.
type FuncCtxFact struct {
	RequiredKeys  []string
	ProvidedKeys  []string
	ForbiddenKeys []string
	PoisonKeys    []string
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
	if len(f.ForbiddenKeys) > 0 {
		parts = append(parts, "forbids="+strings.Join(f.ForbiddenKeys, ","))
	}
	if len(f.PoisonKeys) > 0 {
		parts = append(parts, "poison="+strings.Join(f.PoisonKeys, ","))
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

// ─── Per-line annotation tracking ────────────────────────────────────────────

// annotatedLines records source positions that carry a specific //ctx: marker.
type annotatedLines struct {
	fset   *token.FileSet
	byFile map[string]map[int]bool // filename → set of line numbers
}

func newAnnotatedLines(fset *token.FileSet) *annotatedLines {
	return &annotatedLines{fset: fset, byFile: make(map[string]map[int]bool)}
}

func (al *annotatedLines) record(pos token.Pos) {
	p := al.fset.Position(pos)
	if !p.IsValid() {
		return
	}
	if al.byFile[p.Filename] == nil {
		al.byFile[p.Filename] = make(map[int]bool)
	}
	al.byFile[p.Filename][p.Line] = true
}

func (al *annotatedLines) isMarked(pos token.Pos) bool {
	p := al.fset.Position(pos)
	if !p.IsValid() {
		return false
	}
	return al.byFile[p.Filename][p.Line]
}

// buildMarkedLines scans all comments for lines containing the given marker
// substring and returns an annotatedLines recording their positions.
func buildMarkedLines(pass *analysis.Pass, marker string) *annotatedLines {
	al := newAnnotatedLines(pass.Fset)
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, marker) {
					al.record(c.Pos())
				}
			}
		}
	}
	return al
}

// ─── Annotation parsing (escape hatch) ───────────────────────────────────────

const (
	requiresPrefix = "//ctx:requires "
	providesPrefix = "//ctx:provides "
	forbidsPrefix  = "//ctx:forbids "
)

func parseAnnotations(doc *ast.CommentGroup) (requires, provides, forbids []string) {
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
		if strings.HasPrefix(text, forbidsPrefix) {
			forbids = splitKeys(strings.TrimPrefix(text, forbidsPrefix))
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
		requires, provides, forbids := parseAnnotations(fn.Doc)
		if len(requires) == 0 && len(provides) == 0 && len(forbids) == 0 {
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
		for i, k := range forbids {
			forbids[i] = resolveAnnotationKey(pass, k)
		}
		result[fnObj] = FuncCtxFact{RequiredKeys: requires, ProvidedKeys: provides, ForbiddenKeys: forbids}
	})
	return result
}

// resolveAnnotationKey normalises a key written in an annotation comment to the
// same fully-qualified "importpath.TypeName" format that ssaKeyType produces.
func resolveAnnotationKey(pass *analysis.Pass, key string) string {
	if strings.Contains(key, "/") {
		return key
	}
	dot := strings.LastIndex(key, ".")
	if dot < 0 {
		return key
	}
	pkgName, typeName := key[:dot], key[dot+1:]

	if pass.Pkg.Name() == pkgName {
		return pass.Pkg.Path() + "." + typeName
	}
	for _, imp := range pass.Pkg.Imports() {
		if imp.Name() == pkgName {
			return imp.Path() + "." + typeName
		}
	}
	return key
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

// isHttpRequestPtr returns true if t is *net/http.Request.
func isHttpRequestPtr(t types.Type) bool {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj.Name() == "Request" && obj.Pkg() != nil && obj.Pkg().Path() == "net/http"
}

// isHttpRequestContextMethod returns true if fn is (*http.Request).Context.
// Uses fn.Signature.Recv() because fn.Params may be empty for external-package
// functions (SSA only populates Params for in-package source functions).
func isHttpRequestContextMethod(fn *ssa.Function) bool {
	if fn.Name() != "Context" {
		return false
	}
	recv := fn.Signature.Recv()
	if recv != nil {
		return isHttpRequestPtr(recv.Type())
	}
	return len(fn.Params) >= 1 && isHttpRequestPtr(fn.Params[0].Type())
}

// isHttpRequestWithContextMethod returns true if fn is (*http.Request).WithContext.
func isHttpRequestWithContextMethod(fn *ssa.Function) bool {
	if fn.Name() != "WithContext" {
		return false
	}
	recv := fn.Signature.Recv()
	if recv != nil {
		return isHttpRequestPtr(recv.Type())
	}
	return len(fn.Params) >= 2 && isHttpRequestPtr(fn.Params[0].Type())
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
	if _, ok := t.Underlying().(*types.Interface); ok {
		return ""
	}
	return types.TypeString(t, func(pkg *types.Package) string {
		return pkg.Path()
	})
}

// findCtxArgSSA returns the first argument that is a context.Context or
// *http.Request, or nil.
func findCtxArgSSA(args []ssa.Value) ssa.Value {
	for _, arg := range args {
		if isContextIface(arg.Type()) || isHttpRequestPtr(arg.Type()) {
			return arg
		}
	}
	return nil
}

// ─── SSA-based inference ──────────────────────────────────────────────────────

// inferRequiredKeysSSA finds all ctx.Value(key) interface invocations in fn
// and returns the set of required key types, skipping optional and poison keys.
func inferRequiredKeysSSA(fn *ssa.Function, optional *annotatedLines, globalOptional, globalPoison keySet) keySet {
	required := make(keySet)
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			common := call.Common()
			if !common.IsInvoke() || common.Method.Name() != "Value" {
				continue
			}
			if !isContextIface(common.Value.Type()) {
				continue
			}
			if len(common.Args) < 1 {
				continue
			}
			if optional.isMarked(instr.Pos()) {
				continue
			}
			k := ssaKeyType(common.Args[0])
			if k == "" || globalOptional.contains(k) || globalPoison.contains(k) {
				continue
			}
			required.add(k)
		}
	}
	return required
}

// inferWriteSitesSSA finds all context.WithValue calls in fn and returns:
//   - provided:       all keys added (the returned context carries them).
//   - poisonProvided: keys whose write sites are annotated //ctx:poison or
//     are in globalPoison. These are a subset of provided.
func inferWriteSitesSSA(fn *ssa.Function, poison *annotatedLines, globalPoison keySet) (provided, poisonProvided keySet) {
	provided = make(keySet)
	poisonProvided = make(keySet)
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
			k := ssaKeyType(common.Args[1])
			if k == "" {
				continue
			}
			provided.add(k)
			if poison.isMarked(instr.Pos()) || globalPoison.contains(k) {
				poisonProvided.add(k)
			}
		}
	}
	return provided, poisonProvided
}

// ─── SSA-based forward dataflow ───────────────────────────────────────────────

// buildValueKeys performs a single forward pass over fn's SSA instructions,
// tracking which key types each context.Context-typed (or *http.Request) value
// provably carries.
//
// It returns two parallel maps:
//   - vals:      all keys provably in the context (used for RequiredKeys checking).
//   - poisonVals: keys that reached the context via a //ctx:poison write site or
//     a callee's PoisonKeys fact. A ctx.Value call on a context that has a non-
//     empty poisonVals entry for that key is flagged as a read-after-write error.
//
// Poison lineage propagates forward: if ctx1 carries poison key K and you call
// context.WithValue(ctx1, ...) or a callee that threads ctx1 through, the result
// also carries K in poisonVals.
//
// Conservative choices for both maps:
//   - phi nodes: intersection of incoming edges (keys present on ALL paths).
//   - unknown callee: empty set (no keys assumed).
func buildValueKeys(pass *analysis.Pass, fn *ssa.Function, poisonMarks *annotatedLines, globalPoison keySet) (vals, poisonVals map[ssa.Value]keySet) {
	vals = make(map[ssa.Value]keySet)
	poisonVals = make(map[ssa.Value]keySet)

	fnObj, _ := fn.Object().(*types.Func)
	var selfFact FuncCtxFact
	if fnObj != nil {
		pass.ImportObjectFact(fnObj, &selfFact)
	}
	for _, p := range fn.Params {
		if isContextIface(p.Type()) || isHttpRequestPtr(p.Type()) {
			vals[p] = newKeySet(selfFact.RequiredKeys...)
			poisonVals[p] = make(keySet) // incoming params carry no poison lineage
		}
	}

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			switch v := instr.(type) {
			case *ssa.Phi:
				if !isContextIface(v.Type()) && !isHttpRequestPtr(v.Type()) {
					continue
				}
				// Conservative intersection across all incoming paths for both maps.
				var mergedVals, mergedPois keySet
				for i, edge := range v.Edges {
					ev := vals[edge]
					if ev == nil {
						ev = make(keySet)
					}
					ep := poisonVals[edge]
					if ep == nil {
						ep = make(keySet)
					}
					if i == 0 {
						mergedVals = ev
						mergedPois = ep
					} else {
						mergedVals = intersectKeySet(mergedVals, ev)
						mergedPois = intersectKeySet(mergedPois, ep)
					}
				}
				vals[v] = mergedVals
				poisonVals[v] = mergedPois

			case *ssa.Call:
				common := v.Common()
				if common.IsInvoke() {
					continue
				}
				callee := common.StaticCallee()

				if isContextIface(v.Type()) {
					if callee != nil && isContextWithValue(callee) && len(common.Args) >= 2 {
						parent := vals[common.Args[0]]
						parentPois := poisonVals[common.Args[0]]
						if parent == nil {
							parent = make(keySet)
						}
						if parentPois == nil {
							parentPois = make(keySet)
						}
						k := ssaKeyType(common.Args[1])
						if k != "" {
							vals[v] = parent.union(newKeySet(k))
							if poisonMarks.isMarked(instr.Pos()) || globalPoison.contains(k) {
								poisonVals[v] = parentPois.union(newKeySet(k))
							} else {
								poisonVals[v] = parentPois
							}
						} else {
							vals[v] = parent
							poisonVals[v] = parentPois
						}

					} else if callee != nil && isHttpRequestContextMethod(callee) && len(common.Args) >= 1 {
						// r.Context(): propagate both maps from r.
						reqVals := vals[common.Args[0]]
						reqPois := poisonVals[common.Args[0]]
						if reqVals == nil {
							reqVals = make(keySet)
						}
						if reqPois == nil {
							reqPois = make(keySet)
						}
						vals[v] = reqVals
						poisonVals[v] = reqPois

					} else if callee != nil {
						if calleeObj, ok := callee.Object().(*types.Func); ok {
							var fact FuncCtxFact
							if pass.ImportObjectFact(calleeObj, &fact) {
								// ProvidedKeys + PoisonKeys both end up in the returned context.
								result := newKeySet(fact.ProvidedKeys...)
								for _, k := range fact.PoisonKeys {
									result.add(k)
								}
								vals[v] = result
								// Poison lineage: parent's poison + callee's poison keys.
								parentArg := findCtxArgSSA(common.Args)
								pois := newKeySet(fact.PoisonKeys...)
								if parentArg != nil {
									if pp := poisonVals[parentArg]; pp != nil {
										pois = pp.union(pois)
									}
								}
								poisonVals[v] = pois
								continue
							}
						}
						vals[v] = make(keySet)
						poisonVals[v] = make(keySet)
					}

				} else if isHttpRequestPtr(v.Type()) && callee != nil {
					if isHttpRequestWithContextMethod(callee) && len(common.Args) >= 2 {
						// r.WithContext(ctx): propagate ctx's keys and poison lineage to r.
						ctxVals := vals[common.Args[1]]
						ctxPois := poisonVals[common.Args[1]]
						if ctxVals == nil {
							ctxVals = make(keySet)
						}
						if ctxPois == nil {
							ctxPois = make(keySet)
						}
						vals[v] = ctxVals
						poisonVals[v] = ctxPois
					} else {
						if calleeObj, ok := callee.Object().(*types.Func); ok {
							var fact FuncCtxFact
							if pass.ImportObjectFact(calleeObj, &fact) {
								result := newKeySet(fact.ProvidedKeys...)
								for _, k := range fact.PoisonKeys {
									result.add(k)
								}
								vals[v] = result
								parentArg := findCtxArgSSA(common.Args)
								pois := newKeySet(fact.PoisonKeys...)
								if parentArg != nil {
									if pp := poisonVals[parentArg]; pp != nil {
										pois = pp.union(pois)
									}
								}
								poisonVals[v] = pois
							}
						}
					}
				}
			}
		}
	}
	return vals, poisonVals
}

// checkFuncSSA checks every relevant instruction in fn:
//
//   - ctx.Value(K) where poisonVals[ctx] contains K → read-after-write error.
//   - Callee RequiredKeys: context must provably carry the key.
//   - Callee ForbiddenKeys: context must not carry the key (from //ctx:forbids).
//
// Consecutive poison writes without an intervening read are always allowed;
// the error is solely about reading a key whose poison lineage includes K.
func checkFuncSSA(pass *analysis.Pass, fn *ssa.Function, poisonMarks *annotatedLines, globalPoison keySet) {
	vals, poisonVals := buildValueKeys(pass, fn, poisonMarks, globalPoison)

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			common := call.Common()

			if common.IsInvoke() {
				// ── Read-site check: ctx.Value(K) after a poison write ────────
				if common.Method.Name() != "Value" || !isContextIface(common.Value.Type()) {
					continue
				}
				if len(common.Args) < 1 {
					continue
				}
				k := ssaKeyType(common.Args[0])
				if k == "" {
					continue
				}
				ctxVal := common.Value
				if pv := poisonVals[ctxVal]; pv != nil && pv.contains(k) {
					pass.Reportf(instr.Pos(),
						"ctx.Value reads poison key %q from context that already carries it (context carries: %v)",
						k, vals[ctxVal].slice())
				}
				continue
			}

			// ── Static call: check RequiredKeys and ForbiddenKeys ─────────────
			callee := common.StaticCallee()
			if callee == nil {
				continue
			}
			calleeObj, ok := callee.Object().(*types.Func)
			if !ok {
				continue
			}
			var fact FuncCtxFact
			if !pass.ImportObjectFact(calleeObj, &fact) {
				continue
			}
			if len(fact.RequiredKeys) == 0 && len(fact.ForbiddenKeys) == 0 {
				continue
			}

			ctxArg := findCtxArgSSA(common.Args)
			if ctxArg == nil {
				continue
			}
			present := vals[ctxArg]
			if present == nil {
				present = make(keySet)
			}

			for _, required := range fact.RequiredKeys {
				if !present.contains(required) {
					pass.Reportf(instr.Pos(),
						"call to %s requires ctx key %q but it is not provably present (have: %v)",
						calleeObj.Name(), required, present.slice())
				}
			}
			for _, forbidden := range fact.ForbiddenKeys {
				if present.contains(forbidden) {
					pass.Reportf(instr.Pos(),
						"call to %s must not have ctx key %q present (context carries: %v)",
						calleeObj.Name(), forbidden, present.slice())
				}
			}
		}
	}
}

// ─── Core run function ────────────────────────────────────────────────────────

func run(pass *analysis.Pass) (interface{}, error) {
	ssainput := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	annotations := parseAnnotationFacts(pass, insp)
	optionalMarks := buildMarkedLines(pass, "ctx:optional")
	poisonMarks := buildMarkedLines(pass, "ctx:poison")

	globalOptional := newKeySet(Config.GlobalOptionalKeys...)
	globalPoison := newKeySet(Config.GlobalPoisonKeys...)

	// Phase 1: export a FuncCtxFact for every function in this package,
	// merging SSA-inferred keys with any annotation overrides.
	for _, fn := range ssainput.SrcFuncs {
		fnObj, ok := fn.Object().(*types.Func)
		if !ok || fnObj == nil {
			continue
		}

		annot := annotations[fnObj]

		ssaRequired := inferRequiredKeysSSA(fn, optionalMarks, globalOptional, globalPoison)
		required := newKeySet(annot.RequiredKeys...)
		for k := range ssaRequired {
			required.add(k)
		}

		provided, poisonProvided := inferWriteSitesSSA(fn, poisonMarks, globalPoison)
		for k := range newKeySet(annot.ProvidedKeys...) {
			provided.add(k)
		}

		forbidden := newKeySet(annot.ForbiddenKeys...)

		req := required.slice()
		prov := provided.slice()
		forb := forbidden.slice()
		poison := poisonProvided.slice()
		if len(req) == 0 && len(prov) == 0 && len(forb) == 0 && len(poison) == 0 {
			continue
		}
		pass.ExportObjectFact(fnObj, &FuncCtxFact{
			RequiredKeys:  req,
			ProvidedKeys:  prov,
			ForbiddenKeys: forb,
			PoisonKeys:    poison,
		})
	}

	// Phase 2: check every call site in this package against callee facts.
	for _, fn := range ssainput.SrcFuncs {
		checkFuncSSA(pass, fn, poisonMarks, globalPoison)
	}

	return nil, nil
}
