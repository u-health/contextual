# ctxlint — context key row-type tracker

A Go static analysis linter that tracks which `context.Context` key types
are provably present at each call site, and reports calls to functions that
require keys the context doesn't carry.

## Conceptual model

`context.Context` is a heterogeneous map at runtime (`context.WithValue` adds
entries keyed by arbitrary `interface{}`). This linter treats it as a **row
type**: the "row" is the set of key *types* the context carries at a given
program point.

```
ctx₀ : {}
ctx₁ = WithValue(ctx₀, traceKey, …)  →  ctx₁ : {traceKeyType}
ctx₂ = WithValue(ctx₁, authKey, …)   →  ctx₂ : {traceKeyType, authKeyType}
```

A function annotated `//ctx:requires T1,T2` is like a row-typed function:

```
NeedsTrace : ({traceKeyType | ρ} Context) → ()
```

The linter performs a **forward dataflow analysis** within each function body,
maintaining `var → keySet` state and checking it at each annotated call site.

## Annotation syntax

### `//ctx:requires`

Declares that the `context.Context` argument to this function must provably
carry the listed key types:

```go
//ctx:requires myapp/trace.traceKeyType,myapp/auth.authKeyType
func HandleRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) {
    …
}
```

Key type strings use the same format as `go/types.TypeString` with full import
paths, e.g. `myapp/trace.traceKeyType`.

### `//ctx:provides`

Declares that this function enriches the context it passes downstream with the
listed key types (for functions that wrap `context.WithValue` internally and
pass the enriched ctx to others, but where the linter cannot see the body —
e.g. across package boundaries before facts are computed):

```go
//ctx:provides myapp/trace.traceKeyType
func WithTracing(ctx context.Context) context.Context {
    return context.WithValue(ctx, traceKey{}, newSpan())
}
```

In practice, `//ctx:provides` is usually inferred automatically from
`context.WithValue` calls within the function body. Use the explicit annotation
for exported functions in packages consumed by others.

## How the analysis works

```
Phase 1 — Fact collection (per function):
  • Parse //ctx:requires and //ctx:provides annotations.
  • Walk body for context.WithValue calls → infer ProvidedKeys.
  • Export FuncCtxFact{RequiredKeys, ProvidedKeys} as an inter-package fact.

Phase 2 — Call site checking (per function body):
  • Seed state: ctx params get the ProvidedKeys of the enclosing function.
  • Walk statements in order:
      AssignStmt  ctx2 := context.WithValue(ctx1, key, val)
                    → state[ctx2] = state[ctx1] ∪ {typeof(key)}
      AssignStmt  ctx2 = ctx1
                    → state[ctx2] = state[ctx1]
      CallExpr    f(ctx, …)
                    → look up FuncCtxFact for f
                    → for each required key: if not in state[ctx] → DIAGNOSTIC
```

## Limitations

1. **Intra-package only for the body walk.** The forward dataflow runs within
   one function body at a time. Cross-function flow (e.g. a helper that
   conditionally adds a key) is approximated by the `ProvidedKeys` fact.

2. **No path-sensitivity.** The linter does not distinguish "key added in the
   `if` branch but not the `else` branch". It takes the union of keys seen
   along all paths (conservative: may miss some real bugs, won't false-positive
   if you add the key before the call).

3. **Key identity is type-based.** Two distinct keys of the same type are
   treated as the same row label. This matches idiomatic Go (use a private
   struct type per key) but breaks for packages that reuse `string` as a key
   type.

4. **No alias analysis.** If you store a ctx in a struct field and retrieve it
   later, the linter won't track it through the struct.

## Running

```sh
# Install
go install github.com/example/ctxlint/cmd/ctxlint@latest

# Run on a package
ctxlint ./...

# As a golangci-lint custom linter (golangci-lint v2+)
# Add to .golangci.yml:
#   linters-settings:
#     custom:
#       ctxlint:
#         path: /path/to/ctxlint.so
#         description: "context key row-type tracker"
```

## Integration with golangci-lint

Build as a plugin:

```sh
go build -buildmode=plugin -o ctxlint.so ./cmd/ctxlint
```

Then reference `ctxlint.so` in your `.golangci.yml` under `linters-settings.custom`.

## Example output

```
./handler.go:42:3: call to HandleRequest requires ctx key
    "myapp/auth.authKeyType" but it is not provably present
    in the context (have: ["myapp/trace.traceKeyType"])
```
