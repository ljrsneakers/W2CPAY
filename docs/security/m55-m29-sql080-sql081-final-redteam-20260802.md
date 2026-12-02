# M55 / M29 SQL080, SQL081 and pgx final red-team review

## Verdict

**BLOCK — not yet acceptable as the final model/unwired DB integration
foundation.** The disposable PostgreSQL execution is useful evidence, but three
fundamental claims remain unproved or unsafe.

Reviewed exact artifacts:

- SQL080 SHA-256
  `AE60378DBA6D8ECEAA9F21D0D609F72311F2D17F0FA23FBCCA8039B8A061EA52`
- SQL081 SHA-256
  `FBF5339DFD295E25AEB4B837379A3EEF1F68B63772A2DCB046A789D9B3AB0FF9`
- Go integration test SHA-256
  `781C82910375932D967D9C18C414B5B129AF8FC5E8F83F0AEA6BB2CA1CB1ADBC`
- public constructor/runtime SHA-256
  `24136BD1B81E36E1DE287573086733C0F2EF5DC2A1FC9EBD30CE8AEAAC38CDAF`
- shell runner SHA-256
  `360608787AB50E3F3019D0111C31573D9BF468FCCEAC93F69EF090036FF20191`
- PowerShell runner SHA-256
  `4A812089B14263D173DAAB867CC78B5EB1F361E524431C69F6D3705131FC0573`

The reported PostgreSQL 16.14, SQL080, integration, unit, vet and formatting
passes are acknowledged but do not override the source findings below.

## H1-1 — SQL081 does not prove raw-token-to-digest binding

SQL081's journal table has no constraint on `lease_token_digest` length or
state/null pattern. The Go integration verifies that there is no column named
`lease_token` and that the stored value happens to be 32 bytes. It never hashes
the raw token returned by Claim and compares that result byte-for-byte with the
stored digest. An arbitrary 32-byte value, or a fixture implementation that
stores unrelated material, can pass. The table also permits direct persistence
of a raw token or a malformed digest.

**Gate:** add a table constraint requiring token digest NULL or exactly 32
bytes, plus the relevant state constraints. Before destroying the returned
credential, fetch the stored bytes and independently assert:

- `stored == SHA256(returned_raw_token)`;
- `stored != returned_raw_token`;
- no raw-token column/audit field exists;
- reclaim returns a new raw token, replaces the digest, and the old token no
  longer authenticates.

The Go token is intentionally opaque; a package-local integration helper may
perform the comparison without adding a production export. Include malformed
direct-insert negatives. Server/error-log absence remains a later production
test; table inspection cannot establish it.

## H1-2 — ledger-absence transitions retain a check/use race

SQL080 now validates and locks the live journal fence before checking ledger,
which correctly closes the existence oracle. However, `NOT EXISTS` cannot lock
a missing ledger row. Requeue and terminalize check absence and then mutate the
journal without acquiring the same request advisory transaction lock used by
the payment owner command. A concurrent command can insert the invocation
ledger after the absence check and before journal commit, yielding PENDING or
TERMINAL beside a committed ledger.

**Gate:** requeue and every absence-dependent terminal transition acquire the
exact frozen request advisory xact lock used by
`payments.process_paid_reconciliation_v2`, then validate the live journal fence,
reread ledger absence and mutate in that transaction. Lock order must match the
global contract. Add two-session tests that pause on both sides of the race and
prove only one of ledger commit or absence transition can win. A second UPDATE
rechecking the lease does not fence a ledger insert.

## H1-3 — completion accepts a self-consistent but invalid ledger proof

The expanded SQL080 completion projection and deferred equality assertion are
good improvements. They prove the journal copied the selected ledger row. The
model ledger itself, however, lacks the frozen counter partition/bounds,
supported ABI/evidence versions and canonical proof-digest validation. The
deferred trigger compares fields but does not recompute the canonical digest.
A forged but internally self-consistent ledger row can therefore become a valid
COMPLETED projection in the model.

**Gate:** constrain/validate the authoritative model ledger exactly like the
frozen payment-proof contract: nonnegative bounded counters and subtraction
equalities, supported versions, 32-byte nonzero effects digest, canonical
length-prefixed proof digest and nonzero committed time. Completion must reject
one-field counter/version/effects/proof tampering. Cross-check the existing Go
and SQL golden digest vector rather than inventing another encoding.

## Findings that pass this review

- SQL080 now explicitly rejects important NULL and bounds cases, including
  NULL batch/owner/lease and NULL epoch expected value.
- Claim order includes RESOLVING priority between next-attempt time and the
  created/request tie-breakers, with a fixture asserting that priority.
- Fence validation occurs before ledger lookup, removing the stale-caller
  ledger existence oracle.
- LOST_FENCE retains exactly one row with all trailing fields NULL.
- Completion copies the expanded proof projection and uses a deferred binding;
  ledger rows in the model are update/delete immutable.
- Requeue and terminal success paths and stale-fence behavior now have fixtures.
- Public pool and transaction constructors are genuinely callable through
  package-owned pgx adapters.
- SQL081 is clearly named a fixture and guards PostgreSQL major version,
  disposable database name and fixture mode. The Go test explicitly rejects
  cross-session pg_temp assumptions.
- Both runners create randomized disposable resources and install cleanup
  handlers. The observed zero residual resources support test hygiene.

## Still-uncovered production gates

Even after the three H1 gates pass, acceptance remains **model/unwired only**.
Production still requires:

1. reviewed migration and exact real owner functions, not SQL080/081 models;
2. separate dispatcher and promotion credentials/pools plus startup role checks;
3. catalog proof for NOLOGIN owners, SECURITY DEFINER, fixed search paths, exact
   EXECUTE grants, PUBLIC revocation and relation DML/TRUNCATE denial;
4. non-superuser integration tests. SQL081 currently runs as PostgreSQL
   superuser and cannot prove role/pool separation;
5. server and application log capture proving token bind values are absent on
   success and deliberately induced errors; safe logging configuration;
6. real multi-session ABA, SKIP LOCKED, starvation and advisory-lock races;
7. integration with the immutable M29 process/resolver ledger and complete
   unknown-commit crash matrix;
8. primary promotion, replica lag, split-brain, backup/restore and PITR drills;
9. migration upgrade/refusal-to-down and restore consistency validation;
10. scheduler/runtime wiring, monitoring, shadow operation and reversible
    cutover. Repository type separation alone is not a database privilege
    boundary.

The test output should continue to state `FIXTURE/MODEL — NOT PRODUCTION`.
Neither a disposable superuser fixture nor zero residual containers constitutes
production security acceptance.
