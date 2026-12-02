# M55 V3 funding assertion test design

## Authoritative prerequisite

`tests/sql/070_authoritative_v3_finality_fixture.sql` is the reusable positive
fixture. It creates the facts only through Activation, independent V3 discovery,
aggregation, promotion, and two finality-attestor entry points. It finishes with
a transaction bound to a two-group `SATISFIED` decision and zero allocations.

The M55 owner assertion test must run inside that transaction before its final
rollback. It must receive fact identifiers, not caller-supplied copies of fact
values. The assertion must re-read and lock the authoritative rows.

## Positive assertion contract

The positive case must bind one tuple containing all of the following:

* promoted blockchain transaction and canonical V3 provenance;
* exact, non-revoked production Activation and its two immutable manifests;
* `PROMOTED` promotion for the provenance aggregation;
* canonical evidence digest equality;
* transaction-bound `SATISFIED` finality decision with two independent groups;
* the same transaction identifier throughout every relation;
* active wallet compliance check whose validity covers assertion time;
* invoice/reservation/classifier facts required by M55;
* zero pre-existing allocation for the candidate idempotency identity.

The assertion is owner-only and read-only. It returns an eligibility result or
validated evidence record. It never inserts an allocation.

### Complete positive invariants

The locked positive graph must additionally prove all of these predicates:

* the asset is the enabled official USDT asset for the exact network, chain id,
  token standard, canonical contract, and decimals used by the transaction;
* the wallet is the invoice payment wallet, is uniquely resolved, and has one
  authoritative passing compliance check valid at the assertion clock;
* the payment intent points to this invoice as `current_invoice_id`; superseded
  or cross-store invoices cannot fund the intent;
* the amount reservation binds the same invoice, wallet, chain asset, expected
  amount, suffix, validity window, and active reservation lifecycle;
* aggregation and both observations bind the same range, transaction event,
  canonical result and Activation; observations have distinct provider groups,
  manifests, collectors, operators, trust roots and infrastructure controls;
* the finality decision uses the transaction asset's current active policy and
  policy version; every attestation binds the currently authorized principal,
  group version, provider version and endpoint version captured by its lease;
* quorum evidence has distinct groups and identical event fingerprints, and no
  fresh pre-decision or post-decision contradictory attestation exists;
* every time-window predicate is evaluated against one `v_now` captured only
  after all authorization and candidate locks have been acquired.

The assertion locks the invoice, intent, reservation, wallet compliance,
transaction/provenance/promotion/Activation, finality decision/evidence and
existing allocations in a documented global order. While holding those locks it
computes `SUM(allocated_amount_atomic)` for the same invoice. Exceeding the
invoice expectation is never grounds to discard an independently verified real
transfer. Two same-invoice candidates must serialize and both valid, distinct
transactions must produce idempotent, non-duplicate Allocations. After the
second lock-holder recomputes the sum, an excess transitions the invoice to
`OVERPAID` or `MANUAL_REVIEW` and creates a durable fulfillment hold. It must not
emit `payment.paid` and must not authorize fulfillment while that hold exists.

### Evidence digest contract

M55 must define a versioned, domain-separated digest (for example
`W2CPAY/M55/V3-FUNDING-EVIDENCE\0`) over canonical length-delimited encodings.
The positive vector is fixed in SQL and in the application implementation.
Create one negative vector per field by changing exactly one of: invoice,
intent, reservation, wallet, compliance check, transaction, provenance,
aggregation, promotion, Activation attestation, finality decision, policy,
expected/received/allocated amount, sequence, eligibility class, and assertion
clock. Reordering observations/finality evidence must either canonicalize to the
same digest or be rejected; concatenation ambiguity must be impossible.

### Time boundaries

Run the positive graph at each transaction `block_timestamp` boundary:

1. exactly the invoice/reservation lower bound (accepted);
2. exactly the configured upper bound according to the documented inclusive or
   exclusive rule;
3. one microsecond outside each bound (rejected).

Repeat compliance, Activation, manifest and intent validity boundaries.
Use a lock-holding session to delay the assertion across expiry and prove that
the clock is captured after the lock wait, not before it.

M55 does not revalidate a rate source's current TTL and does not reinterpret the
invoice's locked historical exchange rate. Rate freshness belongs to invoice
creation. Funding binds the immutable quoted amounts and rate snapshot already
recorded on the invoice; later market movement or source expiry cannot rewrite a
real transfer's meaning.

## Negative matrix

Each case starts from a fresh savepoint of the complete positive graph. Immutable
production rows are never updated with disabled triggers. A negative is produced
through a supported revocation capability, a separately-created internally valid
counter-fact, an alternate identifier, or an assertion-time override accepted by
the owner test helper. The assertion must reject each case atomically.

| Case | Supported construction | Required rejection |
|---|---|---|
| Revoked Activation | Invoke the Activation revocation capability after finality | Activation is revoked at assertion time |
| Revoked manifest | Invoke manifest revocation for either bound provider manifest | Discovery/finality evidence no longer has valid independent manifests |
| Ambiguous attribution | Produce a second overlapping valid Activation before discovery in an isolated positive-fixture variant | Provenance attribution is not exactly one Activation |
| Promotion not PROMOTED | Pass the id of a separately-created non-promoted promotion/candidate | Promotion state or identity is invalid |
| Digest mismatch | Pass a different promoted transaction/provenance identity; never update immutable digest columns | Canonical digest/identity binding fails |
| Finality not SATISFIED | Stop the fixture after provider A or use its PENDING decision id | Finality quorum is not satisfied |
| Wrong transaction | Pair the positive provenance/finality identifiers with a second authoritative transaction id | Cross-relation transaction identity fails |
| Compliance expired | Create a legitimate compliance check whose `valid_until` precedes assertion time | Compliance is not valid at assertion time |
| Non-official asset | Use a valid second asset or altered canonical contract identity | Official network/asset identity fails |
| Wallet/compliance ambiguity | Provide a second current check or a wallet not uniquely bound to the invoice | Unique wallet compliance resolution fails |
| Intent moved | Advance `current_invoice_id` through its supported lifecycle | Invoice is no longer current for the intent |
| Reservation mismatch | Use a valid reservation for another invoice/wallet/asset/amount/suffix | Full reservation tuple binding fails |
| Observation/result mismatch | Use a separately valid aggregation whose observation result or provider independence differs | Aggregation/observation identity or independence fails |
| Current finality config changed | Advance policy, provider, endpoint, or principal config after the decision | Current-policy/config requirement fails |
| Post-decision contradiction | Add a supported fresh contradictory attestation after `SATISFIED` | Contradiction fence rejects funding |
| Concurrent invoice sum | Validate two distinct real transfers for one invoice while one session holds allocation locks | Both create exactly one Allocation; the second locked SUM produces `OVERPAID` or `MANUAL_REVIEW` plus fulfillment hold, with no `payment.paid` or fulfillment |

After every rejection, assert that allocation count and all source facts are
unchanged. Force all deferred constraints before releasing the savepoint.

## Two-session TOCTOU and linearization suite

Use two independent database sessions coordinated by advisory barriers, never
`pg_sleep` as the sole ordering primitive. Exercise both legal linearizations:

1. B commits the revocation/config transition first. A waits for the row lock,
   resumes, captures its authorization clock, re-reads the new state and rejects
   invalid evidence without creating an Allocation.
2. A locks, validates and commits the real Allocation first. B then commits the
   revocation/config transition. The already-recorded money fact is not erased;
   an asynchronous reconciliation must detect the retroactive contradiction,
   move the invoice/allocation to review, and establish a fulfillment hold.

Run both orders for:

* Activation revocation;
* either discovery/finality manifest revocation;
* wallet compliance expiry or replacement;
* payment intent `current_invoice_id` advancement;
* reservation release, expiry or replacement.
* finality policy-version advancement;
* provider-group, provider, endpoint or principal config advancement;
* a fresh contradictory attestation arriving after the finality decision.

For the second order assert that reconciliation is idempotent, preserves the
Allocation, emits no `payment.paid`, prevents fulfillment, and records the exact
revocation/config/contradiction evidence that caused the hold.

For same-invoice allocation concurrency, sessions A and B start with a sum that
allows either distinct candidate individually but not both together. Both real,
valid transactions must cross the owner assertion/commit boundary and each must
create exactly one Allocation. The second session observes the first committed
Allocation under the lock, recomputes the total, records `OVERPAID` or
`MANUAL_REVIEW`, and establishes a real fulfillment hold. Assert that no
`payment.paid` event, paid webhook, or fulfillment authorization is produced.
Capture lock acquisition, allocation commit, state transition and assertion
completion in an append-only trace to prove the linearization order. Repeat with
reversed session order and after one session rollback; retries of either tx must
return its existing Allocation without duplication.

Only a duplicate transaction, ambiguous invoice attribution, or invalid
authority/evidence may be rejected without creating a new Allocation. Amount
excess, partial payment, late payment and other valid money facts must remain
recorded and must flow to their explicit review/hold state rather than disappear.

## Required anti-bypass checks

The M55 test must additionally prove that the assertion function is owned by the
state owner, is `SECURITY DEFINER` with a fixed safe search path and row security,
is not executable by public/API/watcher/attestor/matcher roles, and contains no
trigger-disable or replication-role dependency. Direct DML against provenance,
promotion, finality evidence, Activation, manifests, and allocations remains
denied or trigger-rejected.
