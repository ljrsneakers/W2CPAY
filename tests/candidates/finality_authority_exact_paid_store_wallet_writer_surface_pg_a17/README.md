# Exact-paid StoreWallet writer-surface PostgreSQL candidate A17

A17 is a test-only closed-world audit gate after A16. It does not approve the
global StoreWallet lock position, modify the A11-A15 retained prefix, or
implement the final post-lock projector.

The managed Schema54 catalog proof requires `w2cpay_table_owner` to be the
NOLOGIN relation owner and the only W2CPAY role with StoreWallet write
reachability. Recursive membership, table and column INSERT/UPDATE, DELETE,
TRUNCATE, relation ACLs and wallet-schema default ACLs are checked. State owner,
readonly and backup retain SELECT only; API, watcher and worker retain no direct
read or write. PostgreSQL's `postgres` superuser/migration session is recorded
as an external admin-plane writer boundary, not incorrectly treated as absent.

The same proof enumerates catalog functions/procedures, views/materialized
views, triggers, rules and policies. The only function containing a literal
StoreWallet reference must remain migration 22's read-only PaymentIntent
admission function. A repository scan separately rejects direct StoreWallet DML
from non-test Go or SQL.

For the missing-row phantom case, one SERIALIZABLE matcher transaction locks
the Wallet `FOR UPDATE`, locks the latest compliance row, and obtains an empty
exact-pair StoreWallet result plus an observable predicate lock. A concurrent
ordinary INSERT of that exact missing pair must time out on the Wallet foreign
key. The missing mapping produces no Allocation, paid Outbox, or Hold. Once the
matcher releases its Wallet lock, the same INSERT must succeed and is then
cleaned up. The runner also enables A16's UPDATE, DELETE, inactive/splice and
migration22 `SKIP LOCKED` matrix against the same fixture.

This proves only the exact Schema54 repository/catalog closed world. External
superuser, migration-admin, table-owner and session-replication controls remain
an explicit administrative boundary. A18 must separately integrate the
proposed mapping position through A11-A15 before any final projector work.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_STORE_WALLET_WRITER_SURFACE_A17_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_STORE_WALLET_WRITER_SURFACE_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_store_wallet_writer_surface_pg_a17/run.ps1
```
