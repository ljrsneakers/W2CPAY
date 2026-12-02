# Exact-paid post-lock authority reread PostgreSQL candidate A25

A25 is the test-only complete raw result for the mandatory final post-lock
reread. In the same pinned PostgreSQL 16 `SERIALIZABLE` transaction, after A22
has acquired the complete lock chain, its authority prefix starts with four
fixed no-relock queries in order:

- session-bound workflow-authority business-root binding;
- A2 owner source and durable intent;
- A2 protected effect carrier;
- A3 Admission journal, tombstone, transition, outbox and consumed fence.

The reread reconstructs `StoredConsumptionV2`, `ConsumedFenceV2` and the sealed
authority anchor only from the second raw reads. The prior A22 result supplies
only immutable root/effect/intent locator and comparator identities. Mutating
A22 business fields does not change the reread result.

Every SQL literal has a fixed digest and contains no row-lock clause, DML,
clock, dynamic SQL or eligibility filter. The final unexported A25 result holds
the reconstructed authority anchor and the complete nested raw graph/collision
result, and revalidates their root, effect, intent, ChainAsset, transaction,
finality-decision and Invoice linkages before returning. A25 is therefore
assigned as `H1_FINAL_POST_LOCK_REREAD=A25_TEST_ONLY_COMPLETE_NO_RELOCK_RAW_RESULT_V1`.
The final A23 V2 projector now accepts this A25 type. Owner clock, generated
IDs, materializer, retry, production activation and H1 closure remain absent.
Schema stays at 54.

The runner also verifies the next A4-A7 money-head slice: ChainAsset,
transaction, finality policy, finality decision, provider groups, providers and
endpoints. Only the locked ChainAsset and transaction UUIDs are root locators;
policy, decision and topology scopes are derived from reread parent rows.

The following A8-A10 slice rereads provenance, aggregation, promotion,
semantic observation A/B, exact provider-group/manifest sets, activation
attestation and request. A24 quorum and post-decision attestations are now
located from the reread decision/transaction before A7; manifest and activation
revocations are located from the reread manifests/attestation at their frozen
positions. The old A24 orchestration helper is not called.

The A11-A13 slice then rereads Wallet, latest compliance, the exact StoreWallet
pair, Store, Merchant, PaymentIntent, Invoice, Reservation and suffix policy.
Merchant is scoped by matching reread Wallet/Store parents, Invoice is scoped
by reread PaymentIntent.current_invoice_id and checked against the canonical
authority carrier locator/version, and suffix policy is scoped only by the
reread Reservation tuple.

The A14-A15 slice next rereads the complete existing Allocation set, active
delivery attempts, all `payment.paid` deliveries, unpublished `payment.paid`
Outbox rows and every fulfillment Hold, in that order. Every query is scoped
only by the reread Invoice UUID. The Allocation total is recomputed in Go after
the complete set has been scanned; no prior A22 collection is reused.

The activation family now also rereads every attestation/request for the exact
semantic A/B provider pair and every revocation for that pair. These sets are
not filtered by target identity, request status, validity time or revocation,
so competing evidence cannot disappear in SQL.

After A15, the target-generation slice derives Invoice versions `v+1..v+3`
with checked arithmetic and rereads every History and logical Outbox row in
those unique-constraint slots. Outbox event type and mutable dispatch state are
deliberately unfiltered, so wrong-type and already-published collisions remain
visible. Non-target historical versions remain outside this scope.

The runner now emits the sealed final A25 marker and verifies the A23 input
cutover. The final A23 projector accepts only the complete A25 result, ignores
later mutations to the old A22 value, fails closed on a spliced A25 graph, and
maps terminal source state, evidence revocation/contradiction, competing
activation, and target-generation collision facts to containment. The older
A22-input V1 projector remains only as the pre-A25 structural core used by the
earlier A24 evidence-supplement candidate; it is no longer the runner's final
post-lock projector assignment.

A26 now owns the fresh path's one `SELECT clock_timestamp()` read after the
complete A25 result and pure A23 classification. The same microsecond database
time is checked against half-open `[start,end)` windows for both manifests
(`approved_at/valid_until`), attestation/request, compliance
(`checked_at/valid_until`) and Reservation (`reserved_at/expires_at`). A source already
classified for containment does not read a clock; a boundary that expires at
the owner clock is contained. No caller, function-entry or transaction-start
time is accepted.

A27 freezes the next test-only boundary without choosing an identity source.
It defines one package-private bundle in the exact frozen order: Allocation,
three History, three Outbox, three public `evt_` identities, Hold and canonical
`fack_` acknowledgement identity. The validator accepts the bundle only after
a fresh, valid A26 result, rejects invalid or colliding UUIDs and malformed or
duplicate public identities, and can recover the exact same bundle from the
permanent receipt for replay comparison. Its PG16 check confirms the Schema54
UUID and bounded-text column ABI. A27 contains no randomness, UUID generator,
clock, SQL write, plan build or transaction capability.

A28 assigns a test-only generator candidate without changing production ACLs.
After a fresh A26 result it executes exactly one fixed `SELECT` returning one
complete A27 bundle: eight explicit UUIDv4 values from
`pg_catalog.gen_random_uuid()`, three `evt_` values from independent 16-byte
`public.gen_random_bytes` values, and one `fack_` value from 32 random bytes.
The query has no clock, UUID default, DML, commit or local retry. It returns no
partial bundle on failure, while pre-clock containment executes zero identity
queries. PG16 evidence verifies the qualified function namespaces, volatility,
pgcrypto extension membership and effective test-runtime execution before the
real fresh-path query. Replay still uses receipt-bound identities rather than
generating another bundle.

Generation materializer, whole-transaction retry, authoritative production
consumption and H1 closure remain separate and unassigned.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_AUTHORITY_REREAD_A25_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_AUTHORITY_REREAD_PG16_FIXTURE'
& .\tests\candidates\finality_authority_exact_paid_post_lock_authority_reread_pg_a25\run.ps1
```
