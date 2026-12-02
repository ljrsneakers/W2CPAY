# Late-evidence tombstone candidate

Status: **isolated, capability-disabled, non-deployable Schema54 candidate**.

This directory is an executable PostgreSQL design experiment for the M5
`no-valid-payment` boundary. It is not a migration, grants no runtime role, and
does not change `ReleaseSchemaMax = 54`. It follows the frozen acceptance
contract in
`docs/security/m5-late-evidence-tombstone-acceptance-contract-20260804.md`
(SHA-256 `60cd0ab3789d4a9779046214a2991a642fd1cd0c55f2282a9d54b11ec488124a`).

## Implemented protocol

The candidate uses one fixed lock order:

1. Schema54 `infra.runtime_disposition_v1` row `FOR SHARE`;
2. stable global advisory gate derived from its locked runtime generation
   (`SHARED` for ordinary writers, `EXCLUSIVE` for M5);
3. separate candidate `money_epoch` row (`FOR SHARE` or M5 `FOR UPDATE`);
4. unavoidable per-asset activity/version CAS rows;
5. signed-key ordered asset locks;
6. address predicate-scope locks;
7. generation-specific invoice locks and business rows.

Stale commit/fail paths acquire the gate from the current runtime singleton,
then compare the persistent claim epoch. They raise `40001` before activity,
cursor, safe-height, failure, transaction, allocation, or outbox DML. Only the
current-epoch reaper changes an old lease. Claim commit invokes an under-lock
ingestion core, requires its returned set to contain the claimed
invoice/generation, advances activity exactly once, and treats a post-fence
`COMMITTED` observation as `40001`; a retry then uses the zero-mutation early
readback. Claim and cursor transitions both require one affected row.

M5 runs only at `SERIALIZABLE`, accepts a locked `MANUAL_REVIEW` invoice and
derives the result `EXPIRED` after its locks,
requires database time strictly after the inclusive matching window, closes
the current settlement generation, and never creates `g+1`. The immutable
tombstone binds the locked asset/wallet/reservation tuple, structurally
distinct source
identities and manifests, safe-through head, epoch/activity/database/fencing
witness, pre-COMMIT XID/WAL observation, exact scope digest, and separate
canonical transaction, finality, allocation/disposition, reconciliation, and
payment-effect digests. It also binds the append-only resolution of the
original manual-review source case (case version/reason, command, actor,
history, audit, outbox, and effect digest).
Safe-through heads and provider/operator/trust-root/infrastructure observations
are derived from locked immutable database roots; the M5 caller supplies only
their set ID. Those rows are locked only after M5 holds the exclusive global
gate; their protocol writer takes the corresponding shared gate. Snapshot and
candidate digests use canonical JSONB arrays, stable primary-key ordering,
hexadecimal bytea, and epoch-microsecond timestamps, so delimiters, newlines,
`TimeZone`, and `DateStyle` cannot change their meaning. The tombstone
deliberately does not claim its own commit-record
LSN. The post-COMMIT proof table models the future boundary, while its writer
is hard fail-disabled (`55000`) because one local fixture cannot prove primary
lineage or synchronous-standby application.

Every positive inbound amount routed through these isolated candidate writers
on the closed asset/address/historical window is protected. Exact, partial,
split, and overpaid facts produce generation-bound
`LATE_TOMBSTONED` dispositions and `MANUAL_REVIEW`; no allocation or money-state
outbox is created. If more than one invoice/generation is plausible, every
candidate receives `AMBIGUOUS_CUTOVER` with one common candidate-set digest.
Ingestion time and row order never choose a winner.

An unattempted `PENDING` paid outbox can be moved atomically to `DEAD`. Any
materialized event/delivery/attempt, processing/published state, positive
attempt count, may-have-escaped flag, or fulfillment effect rejects closure.
The materializer participates in the same fence and rechecks after locking.

The historical lower bound is the persisted, immutable invoice `created_at`;
matching is inclusive at both ends. `matching_from` is constrained to equal
that root, and address reuse is strictly later than `matching_until` (the
candidate uses a positive 15-minute quarantine). The non-test create entry
captures `created_at` from the database clock after holding the address lock
and rejects a new row unless it is strictly later than every prior live or
tombstoned reuse boundary. Only `test_seed_invoice_v1` can supply historical
timestamps or deliberately overlap windows for fixture ambiguity coverage.

Atomic values are unconstrained PostgreSQL `numeric` guarded by a canonical
positive 1-to-78 digit predicate. This prevents typmod rounding and rejects
NULL, fractions, zero/negative values, `NaN`, infinities, and oversized values
at tables and create/record/commit entries.

The command records original status `MANUAL_REVIEW` separately from target
`EXPIRED`. Immutable readback accepts a renewed or now-expired original lease
when deployment and database-system identity are unchanged and the current
external-primary epoch has not retreated; true restore/failover lineage proof
remains intentionally outside this candidate.

Immutable commands, tombstones, dispositions, chain facts, histories, audits,
outbox facts, findings, and commit proofs reject `UPDATE`, `DELETE`, and
`TRUNCATE`; all foreign keys use restrictive deletion behavior.

## Executable coverage

The static and concurrency contracts cover acceptance §9 gates:

- claim-before/M5-before-commit and stale fail (`40001`, no progress DML);
- activity-version serialization retry for an old shared pure insert;
- M5-first closed-generation claim/materializer rejection;
- exact, partial, split, overpaid, ambiguity, and duplicate replay behavior;
- command idempotency/unknown-result readback;
- same-claim same/different-transaction races, payload-bound replay, one
  activity increment, one transition/cursor, missing-cursor rollback, and
  concurrent reaper ownership;
- all non-canonical atomic classes, out-of-window claimed-result rollback, and
  exact-`created_at` boundary evidence;
- DB-clock create, equal/earlier/strictly-later reuse boundaries, and concurrent
  address quarantine;
- source-case resolution/effect binding, strict reuse quarantine, and
  scope-specific canonical JSONB digest set-swap/newline/time-setting behavior;
- expired-lease renewal readback with unchanged activity, epoch, and effects;
- tombstone/disposition mutation, truncate, and cascade rejection;
- pending versus escaped paid-outbox behavior and materializer race;
- future-window rejection and fixed database-derived `EXPIRED` result;
- backend termination atomic rollback;
- reverse-order lock smoke coverage and complete single-asset
  global/asset/address/exact collision-set checking;
- public/runtime role denial, M52 hard-disable, M53 read-only seal;
- pre/post production-catalog fingerprint equality;
- one labeled PostgreSQL 16 fixture with exact-label zero-residue cleanup.

## Deliberately not claimed

This minimal candidate does **not** satisfy production activation inventory.
It does not patch or wrap the real V27/V37/V38/V49/finality/V28/V29/reorg,
wallet, activation, invoice lifecycle, V30 renew/complete/fail/requeue, or
fulfillment functions. Their per-writer race matrix remains an activation
blocker. It also does not prove real provider independence, synchronous
standby durability, timeline ancestry, primary failover fencing, backup
restore/incarnation rotation, or the exact commit LSN; simulated safe-through
facts are only structurally bound and durability-proof minting remains
disabled. Restart/restore/rewind, real HTTP
in-flight delivery, complete role-inheritance diffing, and a production owner
role split remain uncovered. Complete multi-asset command scope discovery,
collision proofs, and per-writer races are also an activation blocker; the
reverse-order smoke test is not a multi-asset safety claim.

No production migration, runtime grant, HTTP registration, or release-ceiling
change is authorized by a passing run.

## Run

From the repository root in PowerShell:

```powershell
$env:W2CPAY_RUN_LATE_EVIDENCE_TOMBSTONE_CANDIDATE =
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/late_evidence_tombstone/run.ps1
```

The runner applies exactly migrations `000001..000054`, uses the mandatory
Docker lifecycle module, one PG16 fixture, random ownership labels, an explicit
data volume, bounded failure logs, and exact-label cleanup.
