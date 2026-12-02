# M29 V2 unknown-commit resolver client boundary

Status: client state machine only, BLOCKED and unwired. The database resolver/fence ABI is not frozen, so this change intentionally provides no SQL resolver adapter and makes no claim of end-to-end commit resolution.

The caller supplies and durably retains a canonical nonzero RFC UUID `RequestID`; generation is intentionally outside the repository so a process restart cannot lose the identity needed for resolution. The pgx argument is an explicit valid `pgtype.UUID`; the named Go byte array is never passed directly through an implicit codec. A future PostgreSQL 16 integration gate must round-trip golden UUID values through the real command/resolver ABI.

For a non-explicit commit failure, the client invokes `UnknownCommitResolver` with the same ID. Implementations must acquire a separate primary connection and transaction. Its states are:

- `COMMITTED`: proof binds request ID, expected limit, exact pre-commit counters, ABI/evidence versions, nonzero 32-byte effects digest, proof digest and database committed timestamp. Go recomputes SHA-256 using the frozen order and terminal-NUL domain `W2CPAY_M29_V2_PROOF\x00`, with four-byte network-order length prefixes for every field, then constant-time compares the digest.
- `ABSENT`: only the frozen two-statement advisory-lock/read protocol may emit this state; replay uses the same request ID.
- `UNKNOWN` or resolver transport/timeout: return `ErrCommitOutcomeUnknown`; do not replay.

A plain absence query is forbidden. The resolver receives request ID plus expected limit and must use an independent bounded primary transaction. It does not inherit caller cancellation, because commit proof remains necessary after a canceled socket; the client applies its own five-second bound. Normal COMMIT success is also resolved and compared—the ledger proof, not the socket response, is the completion boundary. `ABSENT` after an explicitly successful COMMIT is contract corruption and never replayed. No production resolver adapter or cmd/process/config wiring exists yet.
