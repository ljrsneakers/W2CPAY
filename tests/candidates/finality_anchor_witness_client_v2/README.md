# Finality anchor Witness client V2 candidate

Status: **isolated, non-authorizing candidate; H1 remains open**.

This candidate exercises `internal/finalityanchorwitnessclientv2`. It is absent
from production commands, migrations, Workflow, payment paths, and
`ReleaseSchemaMax`.

The client opens a fresh direct TLS 1.3 mutual-TLS connection for each bounded
HTTP/1.1 attempt. It verifies the ordinary CA/SNI chain, exact `http/1.1` ALPN,
and one immutable server leaf-SPKI pin. It writes a fixed one-shot POST without
redirects, proxies, HTTP/2, replayable bodies, or a transport-managed retry.

One Prepare or Finalize call can place its mutation request on the wire at most
once. Any ambiguous 5xx, timeout, connection loss, EOF, or truncated framing is
reconciled only by a fresh-context POST to the exact Resolve endpoint, derived
from the original canonical request. Resolve may retry within a small bounded
budget; mutation is never retried and there is no `/latest` fallback.
After any mutation dispatch, every Binding, Protocol, NotFound, Unknown, or
other failure also remains resolve-only; callers must never submit that
canonical mutation again. In particular, a recovery Resolve 404 is only an
instantaneous missing observation: the already accepted mutation may still
reach the per-key barrier later, so the client keeps resolving and ultimately
reports unknown rather than terminal not-found.

The V3 generation-promotion transport is separately frozen to one exact
`postOnceV2` call on `/v3/ha-generation/advance`, with no loop or goroutine.
Repository-wide production AST checks require zero direct callers of
`AdvanceGenerationV3`; promotion remains a candidate transport primitive and
cannot bypass restore reconciliation, startup enablement, or external epoch
fencing.

The same repository-wide gate permits the raw client package to be imported by
only `finalityanchorwitnessdispatchv2`. A production package cannot construct
or retain a raw client directly; endpoint material, one-shot permit ownership,
and mutation routing must remain behind the isolated dispatch bridge.

The client AST contract also freezes the complete exported declaration
surface: Config fields, Dialer, Client lifecycle and request methods, sealed
Result, Failure fields and classifiers, exact paths/limits/status literals,
pointer/value receivers, and exported methods on private failure types. A raw
transport/TLS accessor, caller-supplied HTTP policy, alternate mutation or
promotion method, exposed failure cause, or widened retry authority therefore
requires an explicit security-contract change.

HTTP success requires strict HTTP/1.1 status and header framing, a unique
canonical Content-Length, `Cache-Control: no-store`, no transfer/content
encoding or trailers, `Connection: close`, an exact-length body, and EOF. The
body must be the canonical persisted `RecordV2` and is independently bound to
the configured protected principal, request idempotency key, operation, and
complete request digest. Its stored response is also verified against the
original canonical request. Direct and Recovered are client observations kept
outside the Record bytes; Direct cannot distinguish first application from an
exact server replay.

`MaxInFlight` bounds a whole logical mutation-plus-recovery operation. Graceful
`Shutdown` first stops admission, then waits for every detached bounded Resolve
to drain. Certificate or SPKI changes require Shutdown, dependency-preserving
drain, and construction of a new client; there is no hot reload.

This package intentionally does not perform local threshold-signed receipt or
Prepare/Checkpoint admission. It has no protected current-policy and rollback-
floor transaction, no durable resolve-only intent, and no atomic Workflow
consumer. The legacy recovery coordinator, mutation retry, and `/latest` are
not production dependencies. Therefore a valid Record remains consistency
evidence and cannot authorize Workflow, local floor mutation, or payment use.

Run with the repository lifecycle and locally available digest-pinned image:

```powershell
pwsh -NoProfile -File tests/candidates/finality_anchor_witness_client_v2/run.ps1
```

The runner creates one short-lived, non-root, read-only Go test container on no
network. It applies the exact randomized ownership labels, checks formatting,
runs race/count-one tests and independent atomic coverage at an 80% floor, and
asserts exact cleanup with zero owned residue. It never prunes broadly and does
not create PostgreSQL fixtures.
