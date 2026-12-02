# Exact-paid existing-Allocation-set PostgreSQL raw ABI candidate A14

This is a newly assigned test-only candidate, not a historically approved
A14. It proposes the frozen step-11 family: query every Allocation belonging
to the locked Invoice, order by `(allocation_sequence NULLS FIRST, id)`, and
hold `FOR UPDATE` through the transaction.

The Invoice UUID comes only from the retained A13 prefix. The literal query
selects all 24 Schema54 physical columns and has no status, contract-version,
sequence, transaction, amount, evidence or clock predicate. The caller must
fully iterate the result and check `rows.Err()` before computing the allocated
amount total.

The managed proof creates one randomly named and exactly labeled PostgreSQL 16
fixture with an explicit volume, applies migrations 000001 through 000054, and
commits SQL071's legal full-funding fixture. One current-primary SERIALIZABLE
transaction retains the A5/A8/A9/A10/A11/A12/A13 suffix and performs the
complete Allocation-set query. SQL071's fresh path legitimately returns zero
rows; the proof observes a PostgreSQL `SIReadLock` on the Allocation relation
or one of its indexes, computes zero only after the result has been exhausted,
then rolls back with zero business side effects.

There is no approved capability-driven positive Allocation-set fixture in
Schema54. Therefore A14 does not claim real positive-row ordering/locking or a
concurrent `40001` proof. An Invoice parent-row FK conflict is also not a
substitute for that SSI proof. Step 12, the final semantic reread/projector,
whole-transaction `40001`/`40P01` retry, loader, migration, role, command and
production consumer remain absent. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_EXISTING_ALLOCATIONS_RAW_ABI_A14_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_EXISTING_ALLOCATIONS_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_existing_allocations_pg_raw_abi_a14/run.ps1
```
