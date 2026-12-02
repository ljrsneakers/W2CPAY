# Schema56 disposable candidate evidence

This directory contains unnumbered, disposable-only Schema56 evidence. Files
here are not migrations and must never be copied into `migrations/` without a
separate review.

Current guarantees:

- no production role, LOGIN, grant or scheduler is created;
- the PostgreSQL tests use a random, exact-label Docker lifecycle and expose no
  host port;
- every run removes its container, network and volume in `finally`, then
  asserts zero run residue;
- the Allocation, Transaction, public Transaction receipt and legacy
  typed-payload goldens are read-only
  after the test fixture installs `pgcrypto`;
- one PostgreSQL fixture runs all four codec families, rather than creating a
  new container per golden.

`public_transaction_projection_golden.sql` independently reconstructs the
Review J item and set preimages in PostgreSQL 16. It fixes the 23-key public
JSON surface (including V1 JSON `null` topology), verifies the Go length and
SHA-256 goldens, checks canonical membership ordering and duplicate rejection,
and proves that `COMPLETE` and `DELTA` are distinct scopes with an empty set
allowed only for `COMPLETE`.

Run the projection goldens from the repository root:

```powershell
$env:W2CPAY_RUN_SCHEMA56_PROJECTION_TEST = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_A_DISPOSABLE_PG16_FIXTURE'
./tests/candidates/schema56/run_allocation_projection_golden.ps1
```

This evidence does not authorize `000056`, a target-forward descriptor, or a
runtime adapter.

`legacy_paid_payload_inventory.sql` is a separate read-only upgrade inventory
for a database that already has the Schema54/55 Outbox and Webhook relations.
It is not run against the empty literal-golden fixture. Any `UNKNOWN_*` payload
shape or `REJECT_*` materialization result is a hard activation refusal;
`PRE_M35_EXACT` requires the explicit original V28 codec branch.

Validate that inventory with its minimal disposable fixture:

```powershell
$env:W2CPAY_RUN_SCHEMA56_LEGACY_INVENTORY_TEST = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_A_DISPOSABLE_PG16_FIXTURE'
./tests/candidates/schema56/run_legacy_paid_payload_inventory_fixture.ps1
```

The five fixture rows cover exact pre-M35 and M35 payloads, an unknown key, a
bad JSON field type, and a PUBLISHED outbox row without a materialized webhook
event. The runner uses the shared exact-label lifecycle and asserts zero run
residue.
