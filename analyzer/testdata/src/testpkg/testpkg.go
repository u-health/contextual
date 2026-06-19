// Package testpkg is the analysistest fixture for the contextual analyzer.
// Lines with want comments assert expected diagnostics ("regexp") or
// object facts (funcName:"regexp matching fact.String()").
package testpkg

import (
	"context"
	"fmt"
)

// ─── Key types (idiomatic unexported struct keys) ─────────────────────────────

type traceKeyType struct{}
type authKeyType struct{}

var TraceKey = traceKeyType{}
var AuthKey = authKeyType{}

// ─── Functions whose requirements are inferred via SSA ctx.Value invocations ──

func NeedsTrace(ctx context.Context) { // want NeedsTrace:"requires=testpkg.traceKeyType"
	fmt.Println(ctx.Value(TraceKey))
}

func NeedsAuth(ctx context.Context) { // want NeedsAuth:"requires=testpkg.authKeyType"
	fmt.Println(ctx.Value(AuthKey))
}

// NeedsBoth infers both keys from two Value calls; keys appear sorted.
func NeedsBoth(ctx context.Context) { // want NeedsBoth:"requires=testpkg.authKeyType,testpkg.traceKeyType"
	fmt.Println(ctx.Value(TraceKey), ctx.Value(AuthKey))
}

// ─── Happy path: keys added before use ───────────────────────────────────────

func GoodHandlerSingle(ctx context.Context) { // want GoodHandlerSingle:"provides=testpkg.traceKeyType"
	ctx = context.WithValue(ctx, TraceKey, "trace-123")
	NeedsTrace(ctx) // OK: traceKeyType present
}

func GoodHandlerBoth(ctx context.Context) { // want GoodHandlerBoth:"provides=testpkg.authKeyType,testpkg.traceKeyType"
	ctx = context.WithValue(ctx, TraceKey, "trace-123")
	ctx = context.WithValue(ctx, AuthKey, "user-456")
	NeedsTrace(ctx) // OK
	NeedsBoth(ctx)  // OK: both present
}

// ─── Bad path: missing keys ───────────────────────────────────────────────────

func BadHandlerNoKeys(ctx context.Context) {
	NeedsTrace(ctx) // want `requires ctx key "testpkg.traceKeyType"`
	NeedsBoth(ctx)  // want `requires ctx key "testpkg.authKeyType"` `requires ctx key "testpkg.traceKeyType"`
}

func BadHandlerPartial(ctx context.Context) { // want BadHandlerPartial:"provides=testpkg.traceKeyType"
	ctx = context.WithValue(ctx, TraceKey, "t")
	NeedsTrace(ctx) // OK: traceKeyType present
	NeedsBoth(ctx)  // want `requires ctx key "testpkg.authKeyType"`
}

// ─── Multi-hop propagation through SSA def-use chains ────────────────────────

// Keys accumulate across chained WithValue calls.
func MultiHopOK(ctx context.Context) { // want MultiHopOK:"provides=testpkg.authKeyType,testpkg.traceKeyType"
	ctx1 := context.WithValue(ctx, TraceKey, "t")
	ctx2 := context.WithValue(ctx1, AuthKey, "a")
	NeedsBoth(ctx2) // OK: both keys accumulated
}

func MultiHopMissingSecond(ctx context.Context) { // want MultiHopMissingSecond:"provides=testpkg.traceKeyType"
	ctx1 := context.WithValue(ctx, TraceKey, "t")
	NeedsBoth(ctx1) // want `requires ctx key "testpkg.authKeyType"`
}

// ─── Alias: SSA represents ctx2 := ctx1 as the same value ────────────────────

func AliasOK(ctx context.Context) { // want AliasOK:"provides=testpkg.traceKeyType"
	ctx1 := context.WithValue(ctx, TraceKey, "t")
	ctx2 := ctx1     // SSA: ctx2 IS ctx1 (same SSA value)
	NeedsTrace(ctx2) // OK
}

func AliasBad(ctx context.Context) { // want AliasBad:"provides=testpkg.traceKeyType"
	ctx1 := context.WithValue(ctx, TraceKey, "t")
	_ = ctx1
	ctx2 := ctx      // ctx2 aliases original param (no keys)
	NeedsTrace(ctx2) // want `requires ctx key "testpkg.traceKeyType"`
}

// ─── Annotation escape hatch ──────────────────────────────────────────────────
//
// Use //ctx:requires when the key lookup happens indirectly (e.g. via a helper)
// and SSA cannot infer the requirement from a direct ctx.Value call.

func helper(ctx context.Context) { // want helper:"requires=testpkg.traceKeyType"
	fmt.Println(ctx.Value(TraceKey))
}

// NeedsTraceAnnotated delegates to helper; the annotation declares the requirement
// that SSA cannot infer from the function body alone (no direct ctx.Value call here).
//
//ctx:requires testpkg.traceKeyType
func NeedsTraceAnnotated(ctx context.Context) { // want NeedsTraceAnnotated:"requires=testpkg.traceKeyType"
	helper(ctx) // OK: ctx is seeded with RequiredKeys so helper's check passes
}

func UseAnnotatedGood(ctx context.Context) { // want UseAnnotatedGood:"provides=testpkg.traceKeyType"
	ctx = context.WithValue(ctx, TraceKey, "t")
	NeedsTraceAnnotated(ctx) // OK
}

func UseAnnotatedBad(ctx context.Context) {
	NeedsTraceAnnotated(ctx) // want `requires ctx key "testpkg.traceKeyType"`
}

// ─── //ctx:optional suppression ──────────────────────────────────────────────

// AllOptional reads two keys but marks both as optional; no fact is exported.
func AllOptional(ctx context.Context) {
	_ = ctx.Value(TraceKey) //ctx:optional
	_ = ctx.Value(AuthKey)  //ctx:optional
}

func CallAllOptional(ctx context.Context) {
	AllOptional(ctx) // OK: no required keys on AllOptional
}

// MixedOptional marks only AuthKey as optional; TraceKey is still required.
func MixedOptional(ctx context.Context) { // want MixedOptional:"requires=testpkg.traceKeyType"
	_ = ctx.Value(TraceKey)           // required: inferred normally
	_ = ctx.Value(AuthKey) //ctx:optional // optional: excluded from requirements
}

func CallMixedGood(ctx context.Context) { // want CallMixedGood:"provides=testpkg.traceKeyType"
	ctx = context.WithValue(ctx, TraceKey, "t")
	MixedOptional(ctx) // OK: only TraceKey required, and it is present
}

func CallMixedBad(ctx context.Context) {
	MixedOptional(ctx) // want `requires ctx key "testpkg.traceKeyType"`
}
