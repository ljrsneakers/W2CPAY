# Signed anchor exact-result V2 candidate

This isolated candidate adds a threshold-signed result receipt around the
canonical exact-result V2 request and response ABI. It does not implement a
Witness server, HTTP resolver, idempotency state machine, Workflow adapter,
Store or database mutation.

The receipt independently signs the exact request/evidence identity, stable
state namespace, opaque principal audience, original authorization generation,
artifact type and digest, exact before/after Witness state, anchor trust
snapshot, and completion time. Prepare and Finalize verification additionally
replays the existing full Floor-anchor signature and transition verifiers at
the signed historical completion time. Finalize is bound to the exact retained
Prepare and pending State digest from the canonical exact-result evidence.
`MinimumAnchorTrustSequence` is a deliberately coarse fail-closed policy: any
protected trust advance sends an older receipt to manual recovery. The sealed
claims record the floor checked during verification but are not durable live
authority. A future consumer must recheck the current protected policy and
consume the proof while holding the same protection lock or transaction; it
must not carry a verified proof across a policy revision.

The signed verifier three-way binds the receipt, immutable canonical request,
and protected Audience for state namespace, principal binding, before-state
sequence, current checkpoint, and before-pending Prepare. The response must be
the exact next sequence committed by the request. Audience is therefore a
protected expected value, not a bypass around request-bound context.
The receipt, Audience, and sealed claims also carry complete before/after
pending tuples: pending Prepare, pending State digest, and pending transition
operation. A zero pending State requires an empty operation. Prepare moves from
the all-zero tuple to the typed evidence's State and transition; Finalize must
start from that authoritative tuple and return to zero. Neither request can
self-report a replacement pending State as signed truth.

All receipt and protected-Audience counters that are persisted or compared by
SQL are bounded to PostgreSQL `bigint` (`1..math.MaxInt64`): policy version,
anchor trust sequence, authorization generation, and before/after state
sequences. The receipt transition still requires `after = before + 1`, with
the boundary checked before addition; values above `math.MaxInt64` fail closed
in canonical parsing or protected-Audience verification.

Historical replay continues to use `VerifyPrepareExactResultV2` and
`VerifyFinalizeExactResultV2`, which validate Trust, keys, and anchor artifacts
at the signed receipt's `completed_at`. A new mutation must instead use the
corresponding `...AtAdmissionV2` API with an authoritative clock sample taken
after its factory returns. Those APIs first perform the complete historical
verification, reject a future `completed_at`, then revalidate receipt Trust and
signing keys plus the retained Prepare and Checkpoint chain at `admissionNow`.
Validity intervals are start-inclusive and end-exclusive. In particular,
Finalize admission requires its retained Prepare to remain active even though
the historical replay verifier intentionally permits finalized recovery after
Prepare expiry.

An ordinary response SHA-256 is storage integrity metadata, not authentication.
The independent receipt signature domain prevents a valid artifact from being
silently rebound to another request, principal, or Witness state. It does not,
by itself, prove that a signed-but-orphaned candidate was committed. A future
real Witness must serve receipts only from a linearizable, atomic COMPLETED
record and must implement durable idempotency, authorization replay, retention,
tombstone, replication, and failover contracts. H1 therefore remains open.
The verifier proves threshold and semantic validity, not byte-identical replay
of the original signer subset by itself. That property requires the atomic
result ledger to retain and return the exact receipt digest and receipt bytes;
the sealed claims separately retain the exact canonical mutation-response
SHA-256 for comparison.

Run the isolated race and coverage gate with:

```powershell
pwsh -NoProfile -File tests/candidates/finality_anchor_signed_result_v2/run.ps1
```

The runner uses the shared W2CPAY Docker lifecycle, a random exact run label,
the pinned Go image, no network, and mandatory zero-residue cleanup.
