# Exact-paid BusinessRoot, EffectHandle and sealed-anchor PostgreSQL candidate A22

A22 is a test-only source and lock-order candidate. In the same current-primary
SERIALIZABLE transaction it first reads the existing Workflow
`runtime_bindings` row selected only by `database_role = session_user` and
locks that row `FOR SHARE`. The literal query has no arguments. It requires an
active `WORKFLOW_AUTHORITY` binding, treats the claimed business root only as a
constant-time comparator, then runs the A21/A20 lock chain. `EffectHandleV2` is
constructed only from the database binding's root and A2's locked effect ID.
The handle, A21 `StoredConsumptionV2`, and A21 `ConsumedFenceV2` form the
private test-only sealed anchor after the exact protected envelope root/effect
has been compared with the independent sources.

The PG16 proof uses the existing Workflow runtime login so `session_user` is
real rather than an administrator-supplied role parameter. The historical
Workflow candidate intentionally denies that runtime direct table reads.
Therefore the disposable runner adds a broad row-lock proof seam only inside
its labeled one-run PostgreSQL container. PostgreSQL requires `UPDATE`
privilege even for `SELECT ... FOR SHARE/UPDATE`, so this seam grants
`SELECT, UPDATE` while the machine-checked A22 path contains no INSERT, UPDATE,
DELETE, projector, or commit. These proof-only grants are not added to
candidate SQL, migrations, roles, production configuration, or a runtime
consumer; they explicitly do not approve a production ACL or SQL source. The
test also proves `FOR SHARE` blocks a second session's update and releases on
rollback.

A22 does not call the final projector or generation plan, choose an owner
clock, mutate business rows, commit, retry, add migration 56/57, or activate a
production consumer. The exact-paid SQL source and production identity/ACL
seam remain unassigned, and H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_BUSINESS_ROOT_HANDLE_PG16_FIXTURE'
& .\tests\candidates\finality_authority_exact_paid_business_root_handle_pg_a22\run.ps1
```
