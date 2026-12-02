# Finality anchor Witness one-shot dispatch V2 candidate

This candidate joins one `KNOWN_NEW_DISPATCH_PERMIT` from
`finalityanchorwitnessintentv2` to one strict `Prepare` or `Finalize` call on
`finalityanchorwitnessclientv2`. It is isolated from Workflow, production
commands, migrations, payment paths, and `ReleaseSchemaMax`. It remains
non-authorizing and H1 remains open.

## Frozen entry and ordering

`DispatcherV2.Dispatch(ctx, creation)` accepts one opaque `CreationResultV2`,
not a separately supplied intent and permit. Before consuming anything it
seal-revalidates that result as known-new, obtains its exact durable intent,
and honors an already-cancelled caller context. It then atomically consumes the
pointer-shared one-shot permit. `ConsumeV2` still returns only an error and
never releases request or endpoint authority.

The permit CAS occurs before the first call to either the protected endpoint
Store or a client builder. Every later failure permanently loses availability
for that permit. There is no second mutation send, permit replacement, or
fallback to explicit Resolve. The raw client performs one mutation wire at
most; its bounded recovery uses only the Resolve path. A recovery 404 remains
`UNKNOWN` and never clears the durable resolve-only obligation.

After the CAS, caller cancellation is intentionally detached. The bridge owns
a fixed 75-second service budget. The additional bounded pre-wire slice is for
durable dispatch-fence Arm and protected endpoint acquisition; it does not
increase any client wire/recovery budget:

- a callback may start only with at least 55 seconds remaining;
- the mutation gets at most 30 seconds;
- raw-client recovery gets at most 15 seconds;
- concrete-client shutdown has a separate 5-second margin; and
- Store completion/rollback has a final separate 5-second margin.

The mutation deadline is the outer deadline minus recovery, shutdown, and
Store-completion margins. If Store completion crosses the outer deadline after
a wire attempt, the bridge returns only terminal `UNKNOWN`, even if the Store
eventually reports success.

`DispatcherV2` has its own bounded in-flight admission and `Shutdown`. Shutdown
stops new admission and waits for all admitted detached callbacks. A Shutdown
wait timeout does not cancel those callbacks.

## Protected current endpoint callback

`CurrentEndpointStoreV2.WithCurrentEndpointForDispatch` receives a comparator
selector containing every non-raw durable scalar: durable-intent digest,
intent, global effect, stable principal, namespace, operation, idempotency key,
mutation-request digest, endpoint-manifest digest, and policy revision. The
selector is not authority.

The Store contract must independently revalidate and lock:

- the exact durable intent row;
- global EffectID and `(principal,idempotency)` association rows;
- active effect authorization;
- the current policy root and revocation state;
- the immutable endpoint manifest and CA-generation mapping; and
- the current client-principal/SPKI mapping.

It must require exact current policy revision/digest and manifest digest, and
hold every lock through the one bounded client mutation and its recovery. A
protected failure before endpoint material exists returns an error with zero
callbacks. Otherwise the callback runs exactly once, cannot escape, and its
private non-zero-size token must be returned by exact pointer identity. A
wrapped, joined, swallowed, duplicated, concurrent, or escaped callback fails
closed; after a possible wire it is `UNKNOWN`.

No production Store implementation is supplied here. Production rollback and
lock release must use their own detached bounded cleanup context and cannot be
triggered by caller cancellation. The production signer/key handle must also
be stable, concurrency-safe, and provider-bounded/cancellable for every Sign;
Go's `crypto.Signer` cannot be deep-copied or forcibly interrupted by this
package.

## Exact endpoint and TLS material

The bridge never accepts a caller `ConfigV2` or a prebuilt `ClientV2`. The raw
client has no public configuration fingerprint, so accepting one could not
prove its content-addressed association. Instead the bridge constructs a fresh
concrete client from the protected callback snapshot and shuts it down after
the one operation.

The endpoint snapshot binds and revalidates HTTPS authority, SNI, HTTP/1.1
ALPN, all three fixed paths, server leaf SPKI, stable client principal,
namespace, current policy revision and digest, immutable CA generation, client
leaf SPKI, and client-SPKI mapping generation.

The CA bundle has one canonical schema. It is canonical JSON containing strict
unpadded base64url DER certificates, sorted by each DER SHA-256 digest with no
duplicates. Every certificate must parse exactly as a CA with certificate-sign
usage. The SHA-256 of those exact canonical bytes must equal the manifest
digest. `CertPool.Subjects` is never used as content identity.

The client leaf SPKI digest is derived from
`x509.Certificate.RawSubjectPublicKeyInfo` and compared in constant time. The
private key must implement `crypto.Signer`, and its public PKIX SPKI must equal
the leaf SPKI bytes. Protected endpoint serialization is rejected, and all
`fmt` verbs render a fixed redacted value so software private keys cannot leak
through recursive logging.

## Sealed observation and terminal errors

Success returns a canonical sealed `DispatchObservationV2`, not the raw client
result alone. It binds durable-intent SHA-256, intent, effect, principal,
namespace, operation, idempotency key, request digest, endpoint-manifest digest,
policy revision, client completion, and exact Record bytes.

Both construction and every accessor independently parse the canonical Record,
check its key principal/idempotency, operation, request digest, exact embedded
canonical request, and verify its response against that request. The
observation is consistency evidence only; no local signed-result admission or
payment authority is granted.

After permit consumption the bridge never unwraps raw Store/client errors to
callers. It exposes only terminal bridge sentinels for conflict, gone, unknown,
or non-retryable failure. This prevents a generic retry classifier from
mistaking an internal transport or Store error for permission to dispatch a
new mutation.

## Candidate evidence and STOPs

The pure-Go suite covers canonical CA ordering/duplicates/limits, exact
manifest/generation/TLS-key binding, secret redaction, permit-before-source
ordering, full selector binding, 100-way copied-permit concurrency, callback
identity and cardinality failures, caller-cancel detachment, Shutdown waiting,
observation tamper/rebinding rejection, valid Finalize routing, and real TLS
1.3 mTLS direct and lost-response recovery. The real recovery test observes
exactly one mutation request and one Resolve request, including caller
cancellation after the mutation starts.

The AST contract additionally freezes the complete exported Go declaration
surface: constructors, exact function and method signatures, pointer/value
receivers, the Store callback interface, protected endpoint/observation field
types, private sealed layouts, protocol and budget constants, and fixed error
initializers. Any alternate constructor, raw client accessor, caller-selected
endpoint authority, certificate/signer carrier, or observation shortcut now
requires an explicit security-contract change.

The candidate still does **not** provide:

- a production current-endpoint Store, ACL, lock-timeout, or rollback proof;
- production CA/key provisioning, HSM timeout proof, DNS/admission authority,
  leader/failover proof, or crash recovery;
- a process-crash durable dispatch lease or physical cross-process
  exactly-once guarantee;
- a Witness deployment, Workflow integration, local signed admission,
  production migration, or payment authorization; or
- a repository-wide language mechanism that makes the still-public raw
  client methods uncallable. The AST gate proves only the current production
  callgraph snapshot.

Therefore `H1_STATUS=OPEN` and `ReleaseSchemaMax` remains 54.
