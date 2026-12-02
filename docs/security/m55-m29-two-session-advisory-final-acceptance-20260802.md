# M55 / M29 two-session advisory concurrency final acceptance

## Verdict

**ACCEPT — disposable two-session concurrency model only. Production remains
BLOCKED.**

Reviewed exact artifacts:

- SQL082 fixture:
  `F4139833FAB4CD8429F51C2DC78CB781944153EF2485F89B7917F90FD40E2C0E`
- Go concurrency integration:
  `765C127BCB6CF205954D0BB945933CC98BD5348CE6BDADF1D111C2B6AF93A308`
- shell runner:
  `E4C8EABAF740A073FE022D419B163780543A422BABAA0CFB4D9725CF583E00BB`
- PowerShell runner:
  `7F077D3AD8E027B9914FD4C0FA22770CA12EB29682307425FC0B19E77645232B`

The reported PostgreSQL 16.14 four-scenario and stale-fence passes are
consistent with the source. This acceptance applies only to the model behavior
and test transport.

## Accepted evidence

### Independent backends and evidence ownership

Writer, mutator and observer are separate `pgx.Conn` instances and their three
backend PIDs are asserted pairwise distinct before scenarios run. Writer uses
an explicit transaction. Stale mutator also uses an explicit transaction; each
atomic mutator call otherwise executes in its own real implicit PostgreSQL
transaction.

The completion channel is buffered and has only one consumer at a time.
`advisoryWaitEvidence` may consume it only to fail if the mutator returned before
writer release; after successful wait evidence it leaves the result for the
scenario's final receive. There is no competing channel consumer or evidence-
loss race.

### Same-key advisory wait

Observer requires all of the following simultaneously:

- writer has a granted advisory lock;
- mutator has an ungranted lock with the same full advisory lock identity;
- `pg_blocking_pids(mutator)` contains writer;
- writer's lock reconstructs to the expected signed 64-bit request key;
- mutator reports `wait_event_type='Lock'` and `wait_event='advisory'`.

The `classid << 32 | objid` reconstruction is compared with the signed key and
the shared-lock join also binds the mutator's ungranted request to the writer's
exact lock identity. The PostgreSQL 16.14 wait-event value is correctly treated
as lowercase `advisory`; earlier checklist wording implying uppercase Advisory
is superseded by this report.

### Commit, rollback and snapshot behavior

Four primary scenarios exercise atomic requeue and terminalization:

- writer commit -> exact `55000`, journal remains RESOLVING, ledger present,
  lease digest retained, audit count zero;
- writer rollback -> exact REQUEUED/PENDING or TERMINALIZED/TERMINAL, ledger
  absent, lease digest cleared and one audit row.

The model deliberately performs advisory wait and ledger read inside one
VOLATILE owner-function call. Actual PostgreSQL 16.14 commit scenarios return
`55000`, proving the later SPI query observed the writer commit after the wait
for this exact model. The post-outcome state is read by the independent observer
backend, not inferred from the mutator response.

### Stale-fence non-interference

The stale scenario holds writer's transaction advisory lock and uncommitted
ledger insertion while a wrong-token mutator runs in its own explicit
transaction. It returns one-row NULL-state LOST_FENCE within a bounded context.
While that transaction remains open, observer finds zero advisory locks and
zero ledger relation locks owned by the stale backend. PostgreSQL relation
AccessShare locks persist to transaction end, so the zero ledger-lock result is
meaningful evidence that the stale path did not read ledger. Journal, visible
ledger state, token digest and audit remain unchanged.

### Lock graph

The writer function takes request advisory lock then inserts ledger. Observer
asserts writer holds no journal relation lock. Mutator validates/locks journal,
then waits for advisory. The demonstrated graph contains only
`mutator -> writer`; writer has no `writer -> mutator` journal edge. Therefore
the current model does not introduce a deadlock cycle.

This conclusion is conditional: any production FK, trigger, deferred assertion
or writer query that touches journal creates a possible reverse edge and
invalidates this acceptance.

### Guarding, search path and cleanup

SQL082 checks PostgreSQL 16, exact disposable database name and fixture-mode
GUC; its comments/schema label it MODEL ONLY. Every fixture function is checked
for the exact fixed `pg_catalog, fixture-schema` search path. Raw deterministic
fixture-token helper has PUBLIC EXECUTE revoked. Runners require an explicit
destructive-fixture opt-in, use randomized container/network names, stable
readiness checks and exit/signal cleanup. Reported post-run zero residual
resources support runner hygiene.

## Limits and production blockers

This test uses a superuser-owned disposable model, deterministic fixture tokens
and simplified journal/ledger/audit tables. It does not prove production
security. Production remains blocked pending:

1. exact migration/owner-function review and non-superuser catalog/ACL tests;
2. distinct dispatcher, reconciler and promotion credentials/pools with startup
   role assertions;
3. proof that the real payment writer, ledger triggers/FKs and deferred checks
   never acquire journal locks after taking the advisory key;
4. repeated real production-candidate commit/rollback races with lock graphs,
   timeouts and no swallowed `40P01`;
5. the complete process/resolver/journal unknown-commit crash matrix;
6. unpredictable production tokens and captured server/application logs proving
   raw bind values never leak on induced errors;
7. real SKIP LOCKED, ABA, lease expiry, epoch promotion and starvation tests;
8. immutable audit/effects proof, upgrade/refusal-to-down and restore checks;
9. failover, replica lag, split-brain, PITR and readiness drills;
10. scheduler wiring, monitoring, shadow operation and reversible cutover.

Any change to the advisory mapping, atomic function statement boundaries, lock
order, fixture guard, or production writer's no-journal-lock invariant requires
re-review.
