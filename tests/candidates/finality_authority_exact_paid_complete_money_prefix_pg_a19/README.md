# Exact-paid complete money-prefix PostgreSQL candidate A19

A19 is a test-only prerequisite for the final post-lock semantic projector. It
acquires and retains the complete money-side raw graph in one current-primary
PostgreSQL 16 `SERIALIZABLE` transaction, starting with ChainAsset and ending
with the Allocation/effect gap sets.

The frozen order is A4 ChainAsset; A5 Transaction and finality policy; A6
finality decision; A7 provider groups, providers and endpoints; A8 provenance,
aggregation and promotion; A9 observation A, observation B, provider groups and
manifests; A10 activation attestation and request; A11 Wallet and latest
compliance; A16 StoreWallet; A11 Store and Merchant; A12 PaymentIntent and
Invoice; A13 Reservation and suffix policy; A14 Allocations; and A15 active
attempts, paid deliveries, unpublished paid Outbox and Holds.

Unlike A18, the A19 return value retains the A4-A7 rows and the complete A9
group/manifest rows instead of retaining only identifiers. Cross-family UUID,
policy-version, ChainAsset, provider and manifest bindings fail closed. The
managed SQL071 proof requires both provider paths and every raw row to survive
through the empty Allocation/effect suffix, observes the Allocation predicate
lock, rolls back, and verifies zero writes.

A19 does not join the separate A2/A3 sealed-authority prefix, read an owner
clock, perform final semantic eligibility projection, retry, mutate, commit,
add migrations, grant authority, or create a production consumer. Those remain
explicitly unassigned and H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_COMPLETE_MONEY_PREFIX_A19_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_COMPLETE_MONEY_PREFIX_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_complete_money_prefix_pg_a19/run.ps1
```
