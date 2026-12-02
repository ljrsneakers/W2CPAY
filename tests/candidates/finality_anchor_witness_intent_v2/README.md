# Finality Anchor Witness Intent V2 candidate

This candidate is isolated and non-authorizing. It adds no command, migration,
database adapter, Workflow edge, payment action, network call, or release-schema
change. It models only durable intent creation and the narrow process-local gate
that may follow one known-new commit.

## Frozen API boundary

`CreatorV2.Create(ctx, spec)` accepts only a context and `IntentSpecV2`.
`IntentSpecV2` contains an intent locator, an intended global content-derived effect key,
a protected principal identifier, and one canonical mutation request. It contains
no policy, endpoint authority, caller time, Record, callback, or network client.

Inside one authoritative-primary transaction, the Store must:

1. acquire stable barriers for `IntentID`, global `EffectID`, and
   `(principal,idempotency)` and hold them through commit or rollback;
2. lock the current policy root, endpoint manifest, protected business-effect
   row, and request authorization;
3. load a `ProtectedIntentAuthorityV2` whose effect, namespace, principal
   binding, operation, idempotency key, request digest, policy digest, endpoint
   manifest, and monotonic policy revision exactly match the candidate;
4. perform one exact insert-or-load operation, without transaction retry; and
5. validate every durable row against both unique association sets before
   returning either a new or existing disposition. Missing, duplicate, partial,
   or wrong-target associations are invariants requiring manual handling.

The durable row is `RESOLVE_ONLY` from its first committed image. There is no
durable `MUTATING` phase. Required uniqueness is `UNIQUE(intent_id)`, global
`UNIQUE(effect_id)`, and an immutable
`(principal,idempotency)->(intent,request,effect)` binding. Global effect
uniqueness deliberately does not use a rotatable Witness principal as its
partition key. A real adapter must derive the effect key from a protected
business-effect row; trusting a caller-selected digest is a production stop.

## Endpoint manifest

The content-addressed manifest freezes all of these values:

- HTTPS authority and exact lowercase DNS SNI;
- HTTP/1.1 ALPN;
- server leaf SPKI digest;
- canonical server CA DER/root-set bundle digest and a monotonic CA generation;
- protected client principal, client leaf SPKI digest, and immutable mapping
  generation;
- Witness namespace and current Witness-policy digest; and
- exact Prepare, Finalize, and Resolve paths from the strict Witness V2 profile.

The Store contract makes `ServerCAGeneration -> ServerCABundleSHA256` immutable.
CA replacement creates a new bundle digest, generation, endpoint-manifest
digest, and protected policy revision; a mutable generation alias is forbidden.
The protected current-policy scalar must independently equal the policy digest
inside the locked manifest.

This package does not implement the production manifest bridge. Production must
derive one sealed manifest from canonical CA certificate DER, the actual client
leaf SPKI, the configured authority/SNI/ALPN/server pin, protected principal and
mapping generation, namespace/policy, and exact paths. That same digest must be
captured by intent creation, the trusted dispatch client, result observation,
and local admission. `x509.CertPool.Subjects()` and a caller-provided manifest
digest are not sufficient preimages.

## Creation outcomes

- `KNOWN_NEW_DISPATCH_PERMIT`: the outer Store call returned success after a
  genuinely new insert. Exactly one process-local gate object is constructed.
- `EXISTING_RESOLVE_ONLY`: the exact committed row and all associations already
  exist. No new gate is constructed, including after process restart.
- `UNKNOWN`: commit acknowledgement was ambiguous. No row or gate is exposed.
  The only recovery is the exact same create operation through the same stable
  barriers/unique insert; it must wait for the earlier transaction's outcome.
- `UNAVAILABLE`: no known commit. Local creation may be retried with the exact
  same input, but this status grants no remote action.
- `CONFLICT_MANUAL`: protected authority, exact binding, or Store invariants did
  not match. It grants no remote action.

For an ambiguous first transaction A and exact recovery B:

- B cannot return before A's commit decision;
- if A committed, A is `UNKNOWN` and B is `EXISTING_RESOLVE_ONLY`, both without
  a new gate;
- if A rolled back, A is `UNKNOWN` and B may be the sole
  `KNOWN_NEW_DISPATCH_PERMIT`; a later C is `EXISTING_RESOLVE_ONLY`.

A missing `SELECT` result is never proof of rollback or permission to insert.

## Process-local gate and crash matrix

`DispatchPermitV2` has no request/endpoint accessor, cannot be serialized, and
all value copies share one atomic spent bit. `ConsumeV2` releases no material
and exactly one copy can change the bit from unused to spent.

| Event | Durable state | New gate allowed? |
|---|---|---:|
| New insert commits and Create returns | exact `RESOLVE_ONLY` row | once, in that process |
| Existing exact row | exact `RESOLVE_ONLY` row | no |
| Commit acknowledgement is lost, actual commit | exact row, caller sees `UNKNOWN` | no; exact recovery observes existing |
| Commit acknowledgement is lost, actual rollback | no row, caller sees `UNKNOWN` | only a later known-new exact insert |
| Gate is lost before dispatch | exact row | no reconstruction; Resolve-only/manual |
| Process exits after commit but before gate delivery | exact row | no reconstruction; Resolve-only/manual |
| Gate is spent and process exits before wire | exact row | no reconstruction; Resolve-only/manual |
| Store association is missing or inconsistent | corrupt/partial state | no; manual invariant |

The atomic gate proves only that opaque gate release occurred once. It does not
prove physical mutation-wire cardinality: arbitrary code that already owns
request bytes could send them independently. Production wire-at-most-once is a
stop until the gate is consumed only inside a trusted strict-client adapter that
captures the same sealed endpoint manifest and does not expose replayable
material. Nothing in this candidate grants callers permission to retry a remote
mutation.

## Production stops

This candidate must not become Workflow or payment authority until all of the
following exist and are reviewed together:

- a durable primary-Store adapter implementing the exact barriers, immutable
  policy-root revision, global effect uniqueness, association-integrity scan,
  and commit-unknown semantics;
- a protected business authorization row that derives the global effect and
  exact request rather than trusting caller identity fields;
- the endpoint-manifest bridge described above;
- a trusted dispatch adapter proving physical mutation-wire-at-most-once;
- durable observation of the exact returned Record before local admission;
- current signed-result admission, rollback floor, local consumption resolver,
  consumer atomicity, and outbox/effect commitments; and
- operational crash, replication, failover, revocation, and key/CA-rotation
  evidence.

## Candidate runner

`run.ps1` uses the shared W2CPAY Docker lifecycle, one labeled read-only
networkless Go container, a pinned image digest, `-race -count=1`, atomic
coverage of at least 80%, AST isolation checks, and exact run-label cleanup with
zero residue. It creates no PostgreSQL fixture because this package has no DB
adapter.
