# Exact-paid authority plus money-prefix PostgreSQL candidate A20

A20 is the test-only integration seam between the existing authority-side raw
observations and A19's complete money-lock prefix. One current-primary
PostgreSQL 16 `SERIALIZABLE` transaction acquires A2 owner source, A2 immutable
carrier, A3 Admission plus CONSUMED fence, and only then A19's A4-A15 graph.
Every query uses the same pre-read `effect_id`; the pre-read selects only the
candidate and is not authority.

The integration rejects cross-effect or cross-intent splices and compares the
principal, namespace, operation, idempotency key, mutation digest, policy
revision, durable-intent digest, record digest, outcome digest, outbox identity,
payload bytes and payload digest across A2 and A3. It parses the immutable
Candidate-A envelope and requires its protected Invoice locator to equal the
freshly retained A19 Invoice identifier and predecessor version.

The managed fixture reuses the reviewed Candidate-A SQL path and commits only
the pre-existing proof transaction before running A20. SQL071 uses the fixed
locator Invoice UUID and its original predecessor version 1 solely as test
setup; the unrelated workflow mechanics version remains 7. The A20 read transaction
rolls back and verifies the authority fixture remains exactly five anchor rows
and that Allocation, paid-Outbox and Hold sets remain empty.

A20 returns private raw observations. It does not manufacture
`StoredConsumptionV2`, `ConsumedFenceV2`, an `exactPaidSealedAuthorityAnchorV1`,
a BusinessRoot or Handle. It does not read an owner clock, project eligibility,
retry, mutate, commit, add migrations, grant authority or activate a production
consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_AUTHORITY_MONEY_PREFIX_A20_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_AUTHORITY_MONEY_PREFIX_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_authority_money_prefix_pg_a20/run.ps1
```
