# Exact-paid Reservation/suffix-policy PostgreSQL raw ABI candidate A13

This is a newly assigned test-only candidate, not a historically approved A13.
It proposes the frozen step-10 family: complete Invoice Reservation `FOR
UPDATE`, then the exact versioned Store/asset suffix policy `FOR SHARE`.

The Reservation UUID comes from the protected candidate pre-read corresponding
to `Allocation.ReservationID`. Only after its complete 16-column row is locked
does the second query receive the scanned `(store_id, chain_asset_id,
suffix_config_version)` tuple. That tuple has a Schema54 unique constraint and
locates one complete 12-column policy row. Neither query uses status, release,
Wallet, Invoice, amount or clock predicates; `ACTIVE` and unreleased are
lock-after semantics.

The managed proof creates one randomly named and exactly labeled PostgreSQL 16
fixture with an explicit volume, applies migrations 000001 through 000054, and
commits SQL071's legal full-funding fixture. One current-primary SERIALIZABLE
transaction retains the local A5/A8/A9/A10/A11/A12 suffix, locks Reservation
then Policy, rejects missing and spliced rows, proves a competing Reservation
`FOR UPDATE` and Policy status update are blocked, and rolls back with zero
Allocation or business side effects.

A18 now carries the exact StoreWallet row through the retained A11/A12 prefix;
A13 does not reacquire it. This candidate does not close the full
A4/A5-policy/A6/A7 prefix, step 11 Allocation set, step 12 mutable suffix,
final semantic reread/projector, whole-transaction `40001`/`40P01` retry, or
any loader, migration, role, command or production consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_RESERVATION_SUFFIX_POLICY_RAW_ABI_A13_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_RESERVATION_SUFFIX_POLICY_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_reservation_suffix_policy_pg_raw_abi_a13/run.ps1
```
