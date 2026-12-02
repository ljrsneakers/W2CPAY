# Exact-paid M45 effect-suffix PostgreSQL raw ABI candidate A15

This is a newly assigned test-only candidate, not a historically approved
A15. It proposes the frozen step-12 mutable suffix in one retained transaction:
active delivery attempts, payment-paid deliveries, unpublished paid Outbox
rows, then the fulfillment Hold. Every family is UUID-ID ascending and `FOR
UPDATE`; the suffix may never be acquired partially or in reverse order.

The scope comes only from the locked A14 Invoice. Immutable `webhook.events`
bridges the Invoice to deliveries and attempts but is not added to the mutable
lock family. The four literal queries select every Schema54 physical column:
20 attempt, 18 delivery, 15 Outbox and 22 Hold columns. Attempt filtering is
limited to `IN_PROGRESS`; Outbox filtering is limited to the target Invoice's
unpublished `payment.paid` rows. Delivery rows are not status-filtered and Hold
rows are not state-filtered, preserving `DELIVERED` and `ACKNOWLEDGED` evidence.

The managed proof creates one randomly named and exactly labeled PostgreSQL 16
fixture with an explicit volume, applies migrations 000001 through 000054, and
commits SQL071's legal full-funding fixture. One current-primary SERIALIZABLE
transaction retains the A14 prefix and executes all four empty-set queries in
the required order, fully iterates every result, and rolls back with zero
business side effects.

SQL071 contains no positive paid effect graph. Therefore A15 does not claim
positive-row locking, complete downstream phantom convergence, a real
`40001`, or coverage of all DETECTED/CONFIRMING/PAID collision slots. The
mandatory post-lock semantic reread, whole-transaction `40001`/`40P01` retry,
loader, migration, role, command and production consumer remain absent. H1
remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_EFFECT_SUFFIX_RAW_ABI_A15_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_EFFECT_SUFFIX_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_effect_suffix_pg_raw_abi_a15/run.ps1
```
