# Exact-paid chain-asset PostgreSQL raw ABI candidate A4

This candidate freezes only the physical `chain.chain_assets` observation that
follows the already-reviewed authoritative-consumption step in the V28
exact-paid lock order. It is test-only and does not assign BusinessRoot or a
production locked-facts loader.

The literal query projects all 14 Schema54 columns in physical order and uses
one UUID lookup plus `FOR SHARE`. UUID, bytea, smallint, integer and timestamptz
values retain native pgx/Go scan types. Wildcard, row-text, JSON-text and
dynamic projections are forbidden.

`run.ps1` creates one randomly named, labeled PG16 fixture with an explicit
test-owned data volume, applies the exact historical migrations 000001 through
000054, checks the physical catalog order/type/nullability, inserts one
currency and one chain asset inside a current-primary SERIALIZABLE transaction,
round-trips every physical cell, then rolls the fixture rows back. The managed
Docker lifecycle removes every resource owned by the exact run label.

The proof does not select a transaction, finality policy row, finality
decision, provider/provenance/observation/activation row, commerce row,
Invoice, reservation, allocation, attempt, delivery, outbox or Hold. It creates
no loader, SQL facade, migration, role, grant, command, runtime path or
production consumer. Missing/duplicate/conflict and fresh/replay semantics
remain unassigned.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_CHAIN_ASSET_RAW_ABI_A4_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_CHAIN_ASSET_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_chain_asset_pg_raw_abi_a4/run.ps1
```
