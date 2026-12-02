# Exact-paid retained-prefix PostgreSQL candidate A18

A18 is the test-only integration gate for the StoreWallet position proposed by
A16 and bounded by A17. It splits the existing A11 acquisition into a
Wallet/latest-compliance head and a Store/Merchant tail, then acquires the exact
four-column StoreWallet row once between them. A12 through A15 retain that row
through their existing nested prefix; none may reacquire it.

The frozen local order is Wallet `FOR UPDATE`, latest compliance `FOR SHARE`,
exact StoreWallet `FOR SHARE`, Store `FOR SHARE`, Merchant `FOR SHARE`, followed
by PaymentIntent, Invoice, Reservation, suffix policy, the complete Allocation
set, active attempts, paid deliveries, unpublished paid Outbox and Hold. The
Store/Wallet pair remains the only mapping locator, status is evaluated only
after the row is locked, and the A11/A16 query bytes and digests do not change.

The managed PostgreSQL 16 proof uses one current-primary SERIALIZABLE SQL071
transaction from the retained A10 prefix through the A15 effect suffix. It
requires the exact ACTIVE mapping to remain nested in the final prefix, proves
the mapping is not reacquired, and keeps the legitimate empty Allocation/effect
suffix unchanged. Missing and disabled disposable mappings fail before Store;
a concurrent Store `FOR UPDATE` remains available, and a spliced mapping is
rejected. With the full prefix held, StoreWallet UPDATE and DELETE still block.

The runner executes A11 through A18 on one Schema54 fixture. This retains A16's
migration22 `SKIP LOCKED` case and A17's catalog/writer/INSERT-FK proof. A18 does
not implement the final post-lock semantic reread/projector, owner clock,
whole-transaction `40001`/`40P01` retry, loader, migration, role, command or
production consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_RETAINED_PREFIX_INTEGRATION_A18_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_RETAINED_PREFIX_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_retained_prefix_integration_pg_a18/run.ps1
```
