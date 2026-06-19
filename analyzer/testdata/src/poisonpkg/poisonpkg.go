// Package poisonpkg is an analysistest fixture for the //ctx:poison write-site
// annotation.
//
// A poison key enforces a read-before-write ordering: the correct pattern is
// to read (guard-check) the key before writing it. The only error the analyzer
// produces is reading a poison key from a context that already provably carries
// it (read-after-write). Consecutive writes without an intervening read are
// always allowed.
package poisonpkg

import (
	"context"
	"fmt"
)

// ─── Key types ───────────────────────────────────────────────────────────────

type txKeyType struct{}
type normalKeyType struct{}

var TxKey = txKeyType{}
var NormalKey = normalKeyType{}

// ─── Functions that write the poison key ─────────────────────────────────────

// BeginTx: guard-reads TxKey (optional), then writes it as poison.
func BeginTx(ctx context.Context) context.Context { // want BeginTx:"provides=poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	_ = ctx.Value(TxKey) //ctx:optional — guard: check if already active
	return context.WithValue(ctx, TxKey, "tx") //ctx:poison
}

// BeginTxAndNormal: poison write of TxKey + plain write of NormalKey.
func BeginTxAndNormal(ctx context.Context) context.Context { // want BeginTxAndNormal:"provides=poisonpkg.normalKeyType,poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	_ = ctx.Value(TxKey) //ctx:optional
	ctx = context.WithValue(ctx, TxKey, "tx")         //ctx:poison
	ctx = context.WithValue(ctx, NormalKey, "normal") // plain write — not poison
	return ctx
}

// ─── Happy path: no TxKey in context before BeginTx ──────────────────────────

// GoodCaller calls BeginTx once on a fresh context — no error.
func GoodCaller(ctx context.Context) {
	ctx = BeginTx(ctx)
	_ = ctx
}

// ─── Consecutive poison writes: always OK ────────────────────────────────────

// ConsecutivePoisonWrite writes the same poison key twice in a row without a
// read in between — this is always allowed.
func ConsecutivePoisonWrite(ctx context.Context) { // want ConsecutivePoisonWrite:"provides=poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	ctx = context.WithValue(ctx, TxKey, "tx1") //ctx:poison
	ctx = context.WithValue(ctx, TxKey, "tx2") //ctx:poison — no read in between: OK
	_ = ctx
}

// ConsecutiveFunctionPoisonWrite calls a poison-writing function twice without
// reading in between — no error.
func ConsecutiveFunctionPoisonWrite(ctx context.Context) {
	ctx = BeginTx(ctx) // OK
	ctx = BeginTx(ctx) // OK: no read in between, consecutive writes are allowed
	_ = ctx
}

// ─── Error: read-after-write ──────────────────────────────────────────────────

// DoubleTx calls BeginTx, then reads the key, then calls BeginTx again.
// The read is flagged because the context provably carries txKey (set by the
// first BeginTx). The second BeginTx is NOT flagged — consecutive writes without
// an intervening read are allowed.
// DoubleTx has no direct WithValue, so it exports no function fact.
func DoubleTx(ctx context.Context) {
	ctx = BeginTx(ctx)                   // OK: txKey not yet in context
	_ = ctx.Value(TxKey) //ctx:optional  // want `reads poison key "poisonpkg.txKeyType"`
	ctx = BeginTx(ctx)                   // OK: consecutive write without a read
	_ = ctx
}

// ReadAfterWrite writes TxKey then reads it — the read sees the value we just
// wrote, which is the wrong ordering for a poison key.
func ReadAfterWrite(ctx context.Context) { // want ReadAfterWrite:"provides=poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	ctx = context.WithValue(ctx, TxKey, "tx") //ctx:poison
	_ = ctx.Value(TxKey)                       //ctx:optional // want `reads poison key "poisonpkg.txKeyType"`
}

// ─── Correct read-before-write pattern ───────────────────────────────────────

// ReadBeforeWrite reads TxKey (as a guard), then writes it. No error.
func ReadBeforeWrite(ctx context.Context) { // want ReadBeforeWrite:"provides=poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	_ = ctx.Value(TxKey) //ctx:optional — guard
	ctx = context.WithValue(ctx, TxKey, "tx") //ctx:poison
	_ = ctx
}

// ─── Print-using read: demonstrates read-after-write via a non-blank ─────────

// PrintAfterWrite writes TxKey then passes it to fmt.Println — also flagged.
func PrintAfterWrite(ctx context.Context) { // want PrintAfterWrite:"provides=poisonpkg.txKeyType poison=poisonpkg.txKeyType"
	ctx = context.WithValue(ctx, TxKey, "tx") //ctx:poison
	fmt.Println(ctx.Value(TxKey))              //ctx:optional // want `reads poison key "poisonpkg.txKeyType"`
}

// ─── Normal key is unaffected ────────────────────────────────────────────────

// NormalWrite writes a non-poison key — no constraint on callers, no errors.
func NormalWrite(ctx context.Context) context.Context { // want NormalWrite:"provides=poisonpkg.normalKeyType"
	return context.WithValue(ctx, NormalKey, "val")
}

// NormalDoubleWrite writes the same non-poison key twice — OK.
func NormalDoubleWrite(ctx context.Context) context.Context { // want NormalDoubleWrite:"provides=poisonpkg.normalKeyType"
	ctx = context.WithValue(ctx, NormalKey, "first")
	ctx = context.WithValue(ctx, NormalKey, "second")
	return ctx
}
