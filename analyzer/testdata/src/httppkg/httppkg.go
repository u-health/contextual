// Package httppkg is an analysistest fixture for the contextual analyzer's
// *http.Request exception: requests are treated as context carriers, so keys
// bound via r = r.WithContext(context.WithValue(...)) are tracked just like
// keys bound directly on a context.Context.
package httppkg

import (
	"context"
	"fmt"
	"net/http"
)

// ─── Key types ───────────────────────────────────────────────────────────────

type traceKeyType struct{}
type authKeyType struct{}

var TraceKey = traceKeyType{}
var AuthKey = authKeyType{}

// ─── Functions whose requirements are inferred from r.Context().Value ────────

func NeedsTrace(r *http.Request) { // want NeedsTrace:"requires=httppkg.traceKeyType"
	fmt.Println(r.Context().Value(TraceKey))
}

func NeedsAuth(r *http.Request) { // want NeedsAuth:"requires=httppkg.authKeyType"
	fmt.Println(r.Context().Value(AuthKey))
}

func NeedsBoth(r *http.Request) { // want NeedsBoth:"requires=httppkg.authKeyType,httppkg.traceKeyType"
	fmt.Println(r.Context().Value(TraceKey), r.Context().Value(AuthKey))
}

// ─── Happy path: keys added before use ───────────────────────────────────────

func GoodHandlerSingle(r *http.Request) { // want GoodHandlerSingle:"provides=httppkg.traceKeyType"
	r = r.WithContext(context.WithValue(r.Context(), TraceKey, "trace-123"))
	NeedsTrace(r) // OK: traceKeyType present
}

func GoodHandlerBoth(r *http.Request) { // want GoodHandlerBoth:"provides=httppkg.authKeyType,httppkg.traceKeyType"
	r = r.WithContext(context.WithValue(r.Context(), TraceKey, "trace-123"))
	r = r.WithContext(context.WithValue(r.Context(), AuthKey, "user-456"))
	NeedsTrace(r) // OK
	NeedsBoth(r)  // OK: both present
}

// ─── Bad path: missing keys ───────────────────────────────────────────────────

func BadHandlerNoKeys(r *http.Request) {
	NeedsTrace(r) // want `requires ctx key "httppkg.traceKeyType"`
	NeedsBoth(r)  // want `requires ctx key "httppkg.authKeyType"` `requires ctx key "httppkg.traceKeyType"`
}

func BadHandlerPartial(r *http.Request) { // want BadHandlerPartial:"provides=httppkg.traceKeyType"
	r = r.WithContext(context.WithValue(r.Context(), TraceKey, "t"))
	NeedsTrace(r) // OK: traceKeyType present
	NeedsBoth(r)  // want `requires ctx key "httppkg.authKeyType"`
}

// ─── Multi-hop via chained WithContext calls ──────────────────────────────────

func MultiHopOK(r *http.Request) { // want MultiHopOK:"provides=httppkg.authKeyType,httppkg.traceKeyType"
	r1 := r.WithContext(context.WithValue(r.Context(), TraceKey, "t"))
	r2 := r1.WithContext(context.WithValue(r1.Context(), AuthKey, "a"))
	NeedsBoth(r2) // OK: both keys accumulated
}

func MultiHopMissingSecond(r *http.Request) { // want MultiHopMissingSecond:"provides=httppkg.traceKeyType"
	r1 := r.WithContext(context.WithValue(r.Context(), TraceKey, "t"))
	NeedsBoth(r1) // want `requires ctx key "httppkg.authKeyType"`
}

// ─── Mixed: context.Context callee, *http.Request caller ─────────────────────

func NeedsTraceCtx(ctx context.Context) { // want NeedsTraceCtx:"requires=httppkg.traceKeyType"
	fmt.Println(ctx.Value(TraceKey))
}

// RequestCallsCtxCallee passes r.Context() to a function that expects context.Context.
func RequestCallsCtxCallee(r *http.Request) { // want RequestCallsCtxCallee:"provides=httppkg.traceKeyType"
	r = r.WithContext(context.WithValue(r.Context(), TraceKey, "t"))
	NeedsTraceCtx(r.Context()) // OK: traceKeyType is present in r's context
}

func RequestCallsCtxCalleeBad(r *http.Request) {
	NeedsTraceCtx(r.Context()) // want `requires ctx key "httppkg.traceKeyType"`
}
