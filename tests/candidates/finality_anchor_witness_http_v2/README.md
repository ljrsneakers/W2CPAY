# Finality anchor mTLS Witness HTTP V2 and fenced V3 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This candidate exercises `internal/finalityanchorwitnesshttpv2`. It is absent
from production commands, migrations, Workflow, payment paths, and
`ReleaseSchemaMax`.

The handler terminates TLS 1.3 mTLS directly, maps only the verified leaf SPKI
through an immutable startup registry, and never derives `principal_id` from
certificate names, forwarded headers, or request JSON. Every mapped service
owns distinct mutator and resolver Engines and distinct Prepare and Finalize
factories. The PostgreSQL Store remains responsible for rechecking and locking
the current runtime role, principal authorization, opaque principal binding,
authorization generation, Trust policy, state, and ancestry.

The HA generation-promotion permission is an exclusive control-plane binding:
`NewPeerRegistryV2` rejects any leaf SPKI that combines it with Prepare,
Finalize, or Resolve permissions. A data-plane client certificate therefore
cannot be accidentally promoted into a failover-control credential through a
broad permission mask.

`HandlerV2` exposes exact HTTP/1.1 POSTs to `/v2/prepare`, `/v2/finalize`, and
`/v2/idempotency-results/resolve`. `HandlerV3` disables both V2 mutation paths,
accepts fenced envelopes only at `/v3/prepare` and `/v3/finalize`, and preserves
the historical V2 Resolve path. They reject redirects, alternate paths,
query strings, forwarded identity, hop-by-hop framing, content encoding,
duplicate content types, chunking, missing/oversized lengths, and noncanonical
JSON. Keep-alive and TLS session tickets are disabled.

HTTP 200 returns only the canonical persisted `RecordV2` bytes taken from a
sealed Engine outcome after a known commit or exact replay. The handler
independently re-parses the Record and binds its protected principal,
idempotency key, operation, and complete request digest before writing any
success header. First execution, replay, and Resolve therefore have the same
body. Conflict, Gone, NotFound, Unavailable, timeout, and internal failure have
a fixed empty body. Mutation transport failure, HTTP 500, or HTTP 503 always
requires a new-context exact Resolve and never authorizes a blind mutation
retry.

The tests include a real in-process TLS listener and ephemeral test PKI, strict
TLS/SNI/ALPN/Host and raw HTTP framing negatives, exact first/replay/Resolve
bytes over a real Engine, factory-call cardinality, persisted-record binding
drift, and proof that non-success responses cannot expose supplied signer
material.

The fenced handler parses the canonical V3 deployment-root, cluster-epoch, and
authorization-generation envelope, independently binds its nested canonical V2
request digest and route operation, and invokes `FencedMutationExecutorV3`
exactly once. That executor contract requires the current epoch and generation
comparison to occur atomically at the Witness mutation linearization point; a
separate HTTP-layer check followed by the legacy V2 backend is forbidden. No
concrete PostgreSQL/Witness epoch authority implements that contract yet, so
this closes only the transport/protocol seam and does not close the HA fence.
Repository-wide AST checks also require zero production references to
`NewHandlerV3`, `NewHandlerV3WithPromotion`, and `NewServerV3`, including
aliased imports and function-value extraction. Merely importing the interface
package to implement the fenced executor cannot assemble or expose the V3 HTTP
authority before the restore/startup/epoch composition is complete.

The registry is immutable for the life of one process. It supplies no
distributed certificate rotation/revocation fence. A registry change therefore
requires stop-accept, `Shutdown` drain, dependency-preserving wait, and process
restart; it is not a hot reload. Normal shutdown must use `Shutdown` and keep
the signer and Store alive until all handlers drain. `Close` is a forced-fault
path and does not wait for a server-owned in-flight mutation context. The
candidate also supplies no production signer/HSM, PostgreSQL migration,
HA/failover proof, external restore high-water, tombstone retention proof,
admission/rate limiting, or typed Workflow consumer.

Run with the repository lifecycle and locally available digest-pinned image:

```powershell
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_http_v2/run.ps1
```

The runner creates only one short-lived, non-root, read-only Go test container
on no network. It labels the container with the exact random run ID, runs
`gofmt`, `go test -race -count=1`, atomic coverage with an independent 80%
floor, exact cleanup, and zero-residue assertion. It never prunes broadly.
