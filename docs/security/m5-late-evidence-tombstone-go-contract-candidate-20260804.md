# M5 late-evidence tombstone Go contract candidate

Date: 2026-08-04

Status: **capability-disabled, unregistered, and not deployable**

This document describes `internal/lateevidencetombstone`. The package is an
isolated Go proof contract for the acceptance baseline in
`docs/security/m5-late-evidence-tombstone-acceptance-contract-20260804.md`.
It does not contain a PostgreSQL adapter, exported executor, HTTP handler,
runtime registration, migration, grant, or production constructor. Schema 54
and `ReleaseSchemaMax = 54` remain unchanged.

The package cannot mutate an invoice. Its repository interface and successful
database result types are private, so another package cannot implement the
owner-command boundary with fabricated rows. A future PostgreSQL adapter would
have to live inside the package and be
reviewed together with its SQL owner functions and external-attestation
verifiers.

## 1. Two fixed commands and no caller-derived scope

There are exactly two sealed concrete command shapes:

1. `CloseNoValidPaymentCommand` contains a stable command ID, the locked
   manual-review business-root identity, and an optimistic invoice identity.
   The invoice identity keeps general invoice version and settlement
   generation separate.
2. `RecordLateEvidenceCommand` contains a stable command ID and an immutable
   blockchain-transaction root identity with a fixed candidate-universe
   commitment; that commitment is only structurally bound until a future
   package-private adapter rederives it under database locks.

Neither shape contains a target status, network, asset, address, amount,
matching window, candidate invoice, tombstone, epoch, current time, SQL,
transaction, callback, or arbitrary operation. The database derives those
facts after taking the protocol locks. The private `repository` interface has
two named owner-command methods and returns private types; there is no generic
`Execute` API.

The close result is fixed to database-derived `EXPIRED`. The package has no
`PENDING` or `CANCELLED` status constant, no reopen constructor, and no `g+1`
path. A tombstone proof is rejected unless `reopen_allowed=false`,
`next_settlement_generation=0`, `tuple_reuse_allowed=false`, and
`replacement_invoice_count=0`.

## 2. Lock, epoch, activity, and absence proof

`GlobalEpochProof` structurally binds the first four stages of the mandatory
order:

```text
locked runtime-disposition row
  -> stable gate derived from locked runtime generation
  -> independent money-epoch singleton
  -> complete evidence-activity scopes
```

`StableGateGeneration` must equal the locked runtime generation; the separate
money epoch cannot select the gate. The money epoch locked after that gate and
its post-gate observation must be identical. A claim's historical epoch cannot
select the gate. M5 uses the
exclusive mode and advances the independent money epoch exactly once. Both M5
and late-evidence writers increment their complete activity-version scope
exactly once. Counts and digests bind the full scope.

The runtime-disposition row is the pre-activity gate and is bound only by
`GlobalEpochProof`, its runtime lock digest, and locked generation. It is not
repeated in the post-activity business-row set, so the contract does not imply
a second acquisition of that physical lock.

`LockedScopeProof` then binds locked-root identity/generation/intent/authority
rederivation, zero caller-declared or underdeclared scope, the complete activity
scope/version, chain-asset and exact-tuple sets, canonical signed-key asset ->
tuple -> business lock order, post-lock scope recheck, zero scope drift, and
zero cross-domain key collision. The close row set is exactly invoice,
tombstone, review resolution, history, audit, expired outbox, wallet, and
reservation. Each late disposition contributes invoice, tombstone,
disposition, finding, review case, history, audit, manual-review outbox, wallet,
and reservation before physical-row deduplication.

The Go validator recomputes these digests from package-private, strictly typed
and ordered business-row evidence. References with the same `(row kind, row
ID)` are deduplicated only when generation and canonical subject are identical;
otherwise the proof is rejected. This permits legitimate candidates to share a
wallet or reservation without acquiring the same physical lock twice. V1
fails closed if two dispositions in one command name the same review case;
there is no aggregate review-case transition proof in this candidate. Tuple
and business-row references to the same reservation are likewise
one physical lock: reservation evidence remains in the complete row set, but
the post-tuple business-lock digest excludes that already acquired row. A
signed-key collision is reported only when distinct
physical rows or lock domains map to the same signed key. Reservation or review-
case omission and cross-domain collisions are rejected.

The late review-case subject binds the complete candidate set, its one
created/appended case mode, disposition, tombstone, version transition, and
manual-review effect. Supporting a shared case in a future version requires one
aggregate CAS/version transition plus a complete finding/disposition-set proof,
not repeated per-disposition claims of the same physical mutation. This is
still a structural contract: it does not prove that
PostgreSQL supplied or locked those rows. A future package-private adapter must
construct the row evidence from the locked database scope. Its timestamps
follow the activity increment and precede the close epoch advance or ordinary-
writer epoch validation.

The exclusive gate is not treated as an absence snapshot. A separate
`AbsencePredicateProof` binds the complete candidate set, SERIALIZABLE
snapshot, writer-coverage contract, phantom fence, the locked-scope proof,
and the activity version
before and after its required increment. Its successful structural shape
requires zero valid, provisional,
partial, overpaid, detected, confirming, unresolved, allocated, pending-
finality, and pre-epoch-lease facts. Database time must be strictly later than
the locked inclusive `matching_until` value.

A stale epoch may appear in a successful retry trace only as transaction-
aborting SQLSTATE `40001`; deadlock `40P01` is the only other retryable state.
Every retry reuses the same command ID and reruns the full owner command in a
new SERIALIZABLE transaction. Proof fields require zero stale `BLOCKED`
effects, cursor advances, or fail-path writes. Business SQLSTATE `55000` and
unknown states cannot appear in a successful retry trace. Old workers cannot
clean up their own leases; a future current-epoch reaper remains a required SQL
capability.

## 3. Exact historical tuple and safe-through evidence

`ExactMatchTupleProof` binds:

- chain-asset UUID, `TRON`, `tron-mainnet`, `USDT`, the official TRC20
  contract, and six atomic decimals;
- wallet and reservation IDs and locked versions;
- reservation reuse boundary;
- canonical TRON address and positive integer atomic amount; and
- the inclusive historical window `[invoice_created_at, matching_until]`.

There is intentionally no `expires_at` substitute. Reservation reuse must be
strictly after `matching_until`. Address validation decodes Base58Check,
requires the TRON mainnet `0x41` payload prefix, and verifies the double-SHA256
checksum; length and alphabet alone are insufficient.

`SafeThroughProof` requires at least two provider groups and at least two
independent operators, trust roots, and infrastructure domains. It binds the
common finalized head, block hash/time, provider identities, complete
manifests, observations, independence policy, and external attestation. Hashes
are not signatures: a future package-private adapter must verify actual
provider identities, operator ownership, trust roots, infrastructure control,
manifests, and signatures. Simulated digests do not authorize production.

## 4. Immutable close result

The tombstone is unique in the future database on
`(invoice_id, closed_settlement_generation)`, independent of command ID. Its
record proof binds:

- invoice, review root/case, actor, authority, command, and idempotency
  fingerprint;
- exact tuple, independent safe-through, evidence snapshot, paid-escape
  snapshot, locked-scope proof, original resolution, and closure-effect
  digests;
- committed money epoch and incremented activity version;
- deployment UUID, separate cluster-incarnation UUID, system identifier,
  external primary epoch/lease, owner transaction ID, and pre-COMMIT observed
  WAL position; and
- the fixed no-reopen/no-next-generation/no-tuple-reuse policy.

The pre-COMMIT tombstone and command ledger do not claim to contain their own
commit LSN. The post-COMMIT resolver supplies that value and binds it back to
the exact result digest and ledger proof in a separately identified immutable
resolution record. The resolver therefore uses a narrow write-capable owner
boundary on a distinct backend/session; it is not modeled as a read-only
transaction and receives no generic DML authority.

The close effect set binds business root/generation, command, invoice,
settlement generation, tombstone, and the fixed `payment.expired` semantic. It
requires exactly one resolution, history row, audit row, and deduplicated
outbox row. `ImmutabilityProof` structurally requires
insert-only constraints, restrictive foreign keys, immutable triggers, and
denial of update/delete/truncate/cascade and direct owner/runtime DML. These Go
checks do not replace the required future catalog, ACL, role-inheritance, and
direct-DML tests.

## 5. Paid side-effect escape fence

`PaidSideEffectEscapeProof` binds invoice, settlement generation, exact tuple,
locked-scope proof, and complete scope count/digest. It rejects closure if its
structural result reports any materialized paid
event, delivery, attempt, positive attempt count, `PROCESSING`, `PUBLISHED`,
may-have-escaped marker, or fulfillment hold/release. An epoch increment cannot
recall an HTTP request.

The only suppressible paid outbox is an unmaterialized `PENDING` row. Every such
row must be atomically moved to a terminal non-deliverable state, leaving zero
pending rows, while the proof binds the materializer lock and state recheck.
The future materializer must use the reciprocal lock/recheck protocol.

`EvidenceSnapshotProof` independently binds the same invoice, settlement
generation, exact tuple, locked scope, and complete scope. Its payment-side-
effect count/set is canonically rederived from `PaidSideEffectEscapeProof`;
that paid proof binds the evidence snapshot identity/scope/count/set, while the
evidence snapshot binds the resulting paid-proof digest. This prevents swapping
two internally consistent snapshots between invoices or scopes after resealing
their outer result hashes.

## 6. Late and ambiguous evidence

The late-evidence command supplies only a blockchain-transaction root. The
database must return the complete, canonically ordered plausible candidate
set. Every disposition proves the same candidate-set count/digest and binds the
closed chain asset, token contract, canonical destination address, inclusive
historical window, transaction root, tombstone, and settlement generation.
There is no `LIMIT 1`, processing-time choice, or caller-selected invoice.

The result additionally requires one `LateCandidateSelectionProof`; hashing
the returned slice is not treated as completeness. The selection rule equals a
contract-known canonical digest, and the post-lock reread digest is recomputed
from the evidence root, locked-scope proof, money epoch/activity versions, and
canonical complete candidate count/set. The command fingerprint also fixes an
evidence-root candidate-universe count/digest, so deleting a candidate and
resealing only result proofs is rejected.

That command commitment is not independently trustworthy merely because the
public constructor accepts it. Before any activation, a future package-private
database adapter must rederive the candidate universe under the required locks
from database state and compare it with the immutable evidence-root
commitment. Until that adapter exists and is reviewed, these Go comparisons
prove internal binding only, not database completeness.

The amount proof covers every positive inbound shape:

- single exact, underpaid, or overpaid transfer; and
- split/cumulative underpaid, exact, or overpaid transfer.

Amount relation is calculated from canonical atomic-integer strings; no float
is present. Exact amount is not a prerequisite for protection.

The immutable origin, earliest observation, latest claim, and effective
evidence epochs are all bound. Effective epoch must be the minimum of the
original and earliest epochs; replay, recovery, finality, or a new claim cannot
launder provenance into the current epoch.

Only two classifications can be committed by this candidate:
`LATE_TOMBSTONED` and `AMBIGUOUS_CUTOVER`. The broader shared-ledger taxonomy is
enumerated, but `CURRENT_ELIGIBLE`, `CURRENT_PARTIAL`, `CURRENT_OVERPAID`, and
`UNRELATED` are rejected here. Address reuse, amount reuse, overlapping
windows, multiple invoices, unprovable generation, or unprovable boundary
forces `AMBIGUOUS_CUTOVER`. Multi-candidate ambiguity requires at least two
bound candidates, forces every result to `AMBIGUOUS_CUTOVER`, and gives every
affected invoice/generation its own immutable disposition and effect set. Each
manual-review effect set binds invoice, settlement generation, transaction,
disposition, and the complete candidate-set count/digest; finding, history,
audit, and outbox identities cannot be reused across dispositions.
Every case effect is bound to the tombstone's exact review-case ID. `CREATED`
is valid only for `version_before=0 -> version_after=1`. `APPENDED` requires
`version_before>=1 -> version_after=version_before+1`, with overflow rejected.
A fully rehashed effect set cannot substitute another case identity or claim an
append without one exact CAS step. Different dispositions in one V1 command
must use different review-case IDs.

The canonical review-case business lock is a pre-effect CAS reference:
`APPENDED` uses `ReviewCaseVersionBefore`, never the after version. `CREATED`
uses generation zero as a canonical insert-intent/advisory fence for the exact
`0 -> 1` expected shape; generation zero remains invalid for every other
business-row kind and case shape. The subject and immutable result still bind
the complete effect, including the after version. This structural insert intent
does not prove row absence or perform a CAS: a production PostgreSQL adapter
must verify existence/absence and execute the exact insert/CAS while holding the
corresponding database/advisory lock.

Every accepted late/ambiguous disposition requires:

- the historical tombstone review-case identity to equal its review business
  root identity and its creation time not to predate the original resolution;
- current invoice state `MANUAL_REVIEW` with the same closed generation;
- exactly one finding/case effect, history, audit, and deduplicated
  `payment.manual_review` outbox effect; and
- zero provisional or confirmed allocation, partial, overpaid, detected,
  confirming, paid, or fulfillment effect.

The immutable original resolution remains `EXPIRED`. An idempotent replay
returns it separately from the current invoice state, which may now be
`MANUAL_REVIEW`; the old terminal presentation is never mislabeled as current.

Each disposition contains an immutable `LateInvoiceTransitionProof` bound to
the command, chain transaction, disposition, tombstone, invoice, and closed
generation. It records `VersionAtLock`, `VersionAfterEffect`, prior/result
status, row-lock time, and effect time. `VersionAtLock` cannot precede the
original close version; `VersionAfterEffect` is exactly one greater with
overflow rejected. Equality with the original close version requires prior
`EXPIRED`; a later locked version requires prior `MANUAL_REVIEW`; every result
is `MANUAL_REVIEW`. The row lock lies inside the canonical acquisition window,
the effect follows the locked-scope recheck and precedes the ledger record, and
the disposition cannot predate that effect.

The immutable invoice business-lock reference uses `VersionAtLock`, while its
canonical subject and result digest bind the post-effect version and complete
transition proof. A later `Current.InvoiceVersion` must be at least
`VersionAfterEffect` but may advance further without re-sealing the ledger.

## 7. Idempotency, ambiguous COMMIT, and durability

The command ID is the immutable ledger key. A successful receipt requires an
exact private database result, exact command fingerprint, immutable ledger
proof, an immutable resolution-record ID/catalog proof, and an independent
resolver proof. A valid `COMMITTED` proof wins over
post-call cancellation. A private-repository panic is classified as unknown outcome.

The immutable close and late result digests deliberately exclude dynamic
`CurrentInvoiceState`. Validation is two-stage: the complete immutable business
result, ledger, resolution record, durability witness, and their digests are
validated first; only then is the current state accepted through a separate
`CurrentStateReadbackProof`. Advancing `Current` therefore cannot alter or
re-seal the original `commandProof`.

`CurrentStateReadbackProof` is exported as audit-only receipt data and carries
no repository or execution capability. It binds command/fingerprint, ledger
and resolution identities/digests, immutable result, original resolution,
invoice/generation, tombstone, current-state digest, and the exact readback
authority/transaction/time. The readback is a distinct resolver transaction
using `READ COMMITTED` and `ReadOnly=true`, while an external attestation binds
the underlying authoritative writable non-recovery primary, lease owner,
fencing authority/key version, and lease-validity window. Its ordering is:

```text
immutable resolution time
  <= readback transaction start
  <= Current.ObservedAt
  <= readback completion time
```

The readback WAL position cannot precede either committed or resolver-observed
WAL. Database OID, deployment, cluster incarnation, and system identity must
remain identical; the external primary epoch cannot roll back. A canonical
`LeaseAuthorityBindingDigest` independently binds the complete observed
authority snapshot, WAL/transaction, lease owner, fencing authority/key,
half-open lease window, authoritative-writable flag, external attestation, and
readback time. If the lease digest is unchanged, epoch, owner, fence/key, and
validity window must exactly equal the immutable durability witness. A renewed
lease uses a different digest, retains owner/fencing identity, does not roll
back the fencing key or epoch, starts no earlier than the old lease, and ends
strictly later. An epoch advance therefore cannot reuse the old lease digest.
Both immutable resolution and current readback times must be strictly before
their respective `LeaseValidUntil`; equality is expired. This proof version
fails closed on every timeline change because it does not yet carry an
independently verified timeline-ancestry witness.

`ABSENT` and `UNKNOWN` ledger results are explicit errors. The coordinator
makes one repository call and never blindly resubmits either command. A future
adapter must resolve a transport-ambiguous COMMIT by querying the authoritative
writable primary with the same command ID; it may not use a new command ID.
A missing current readback is the separate
`errCurrentReadbackUnavailable`, never ledger `ABSENT`/`UNKNOWN`, and never
causes command replay. A present nonzero but inconsistent readback remains an
invalid database proof.
When the private repository returns the exact readback-unavailable sentinel
alongside an immutable result, the immutable ledger is validated first; an
invalid ledger wins as `errInvalidDatabaseProof`. Joined readback plus ledger
errors are not treated as that exact sentinel and cannot be downgraded.

The resolution proof structurally binds a separate backend/session and
transaction plus:

- database OID, deployment UUID, cluster incarnation, system identity, and
  external primary epoch;
- continuously valid external lease and owner identity from before owner
  transaction start through commit and resolver validation;
- enforcement of that lease at the write/storage boundary;
- timeline and ancestry, exact commit marker/LSN, synchronous standby identity
  set, quorum, and minimum apply LSN; and
- authoritative writable, non-recovery primary status.

These are structural field/digest checks, not verification of a real lease,
external attestation/signature, provider identity, PostgreSQL catalog, standby,
or storage fence. Authenticity and independent verification of every external
attestation remain explicit production activation gates.
`synchronous_commit=remote_apply`, a nonzero bigint epoch, or a self-reported
digest alone cannot become production durability evidence. The future
package-private adapter and deployment verifier remain mandatory.

## 8. Candidate tests

Package tests cover the structural contract (not real external attestations or
database locking):

- fixed `EXPIRED`, strict `matching_until`, no reopen/generation/tuple reuse;
- current-singleton gate selection, separate epoch advance, and activity CAS;
- structural locked-root rederivation from the exact close/late row lists,
  canonical physical-row deduplication, shared wallet/reservation acceptance,
  shared review-case fail-closed rejection, content-drift and omission rejection,
  canonical business lock
  order, scope-drift rejection, and distinct-domain signed-key collision
  rejection;
- absent partial/provisional/overpaid/finality/lease facts;
- paid event/delivery/attempt/processing/published/escape/fulfillment rejection
  and atomic pending-to-dead proof;
- immutable tombstone and direct-DML denial flags;
- same-ID committed replay presentation with byte-identical immutable command
  proof while a later current state advances, plus no retry on absent/unknown
  ledger or unavailable current readback;
- stale `40001` whole-command retry and rejection of stale side effects or
  business `55000` retry;
- exact, partial, split/cumulative, and overpaid late transfers;
- first and subsequent late invoice CAS transitions, at-lock business-lock
  generation, replay with a later Current, overflow/gap/status/time/causality
  and current-version rejection after full reseal;
- canonical candidate-rule/reread binding, result-deletion rejection against a
  fixed command commitment, ambiguous candidate sets, canonical ordering, and
  provenance anti-laundering;
- zero allocation/payment/fulfillment effects for every late result; and
- `CREATED`/`APPENDED` case identity and version semantics, including fully
  re-sealed wrong-case and invalid before/after rejection;
- deployment/cluster/primary/timeline/commit/apply/quorum/continuous-lease
  durability binding, canonical lease-authority binding, current-readback lease
  renewal acceptance, and close/late timeline change, epoch rollback, lease
  window/owner/fence drift, expired lease, non-authoritative primary, and cached-
  state rejection;
- immutable-first repository readback-error ordering, joined-error
  non-downgrade, and no replay; and
- review-case `CREATED 0 -> 1` insert-intent and `APPENDED` before-version lock
  generation, including fully re-sealed wrong-generation rejection; and
- exported-surface AST rejection of function- and channel-valued capabilities.

The tests are contract-level tests. PostgreSQL isolation, race, restore,
failover, webhook-materializer, role/ACL, writer-inventory, and direct-DML
proofs require the future isolated SQL candidate and remain production gates.

## 9. Production activation blockers

This candidate remains unreachable until all of the following are separately
implemented, exercised, and independently approved:

1. append-only tombstone, disposition, ledger, epoch, activity, history,
   audit, and outbox schema with restrictive foreign keys;
2. fixed owner functions and a package-private adapter implementing the complete
   lock order, constructing canonical business-row evidence, rederiving the
   candidate universe under those locks, and denying direct DML, including
   table-owner and inherited-role paths;
3. every V27/V37/V38/finality/V28/V29/V49/reorg/activation/invoice and paid-
   outbox/fulfillment writer adopting epoch, activity, origin-generation, and
   generation-bound allocation/disposition rules, or losing all execution
   capability;
4. current-epoch reaper behavior and stale-worker fail/complete/renew/cursor
   rejection before DML;
5. reciprocal paid-outbox materializer fencing and proof that possibly escaped
   effects always reject M5;
6. independently verified provider and external primary/failover/durability
   attestations, including restore incarnation/epoch advance and authoritative
   current-state readback leases/timeline ancestry;
7. an aggregate review-case CAS/version and complete finding-set proof before
   any future relaxation of the V1 unique-case-per-disposition rule;
8. the full deterministic concurrency, replay, restart, restore, rewind,
   catalog fingerprint, ACL, and webhook matrix; and
9. a separate authorization decision for any production migration, runtime
   grant, API wiring, or release-ceiling change.

Until then, no production `000056`, grant, handler registration, constructor,
or `ReleaseSchemaMax` change is authorized.
