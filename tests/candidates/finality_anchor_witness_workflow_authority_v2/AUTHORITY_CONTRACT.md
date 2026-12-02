# Authority contract

The production constructor may accept only a protected PostgreSQL store and a
fixed operation registry compiled by the application. It must not accept a raw
Witness client, `DispatchObservationV2`, caller-selected handler, SQL text,
table name, endpoint, policy, clock, or arbitrary payload decoder.

Proposed Go boundary:

```go
type EffectHandleV2 struct { /* sealed immutable business-effect locator */ }

type StoreV2 interface {
    ApplyOrResolve(ctx context.Context, handle EffectHandleV2) ResultV2
}
```

`ResultV2` is sealed and has only these outcomes:

- `APPLIED_EXACT`: the exact canonical receipt was already or newly committed;
- `MANUAL_CONFLICT`: a permanent mismatch/tombstone exists;
- `UNAVAILABLE`: COMMIT is proven not attempted and local retry is safe;
- `UNKNOWN_COMMIT`: COMMIT may have succeeded; only `ApplyOrResolve` on the same
  stable handle may resolve it.

No result returns a reusable execution permit. APPLIED replay returns the
stored receipt and performs no second transition. UNKNOWN never exposes a
business callback or permits rebuilding the effect under another identity.

The protected SQL implementation, rather than Go, owns the allowlisted
business transition. This keeps the authority decision, aggregate CAS,
consumer-outbox acknowledgement, receipt, and permanent effect tombstone at
one PostgreSQL authorization linearization point.

Until production promotion is explicitly reviewed, every repository
production package outside the isolated PostgreSQL candidate is forbidden from
importing this core. Production migrations and commands must not reference the
candidate schema, and the ordinary release ceiling remains Schema 54.
