# M55 Schema54 final-bytes independent delta review

Date: 2026-08-02  
Verdict: **candidate execution PASS; freeze still REJECTED; M55 remains BLOCKED**.  
Method: candidate SQL, runner and audit note were read-only. Only this independent
delta report was added.

## Exact bytes

| Artifact | SHA-256 |
|---|---|
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `71392EE1042F8597751E6BC98F1657DF056B26F62803A64532A334A214548D67` |
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `7F7DC59F09D8A0366A71F05450F25F6C0A144DCC3481274C9EA2325C73374D10` |
| `docs/security/m55-schema54-upgrade-compatibility-audit-20260802.md` | `F465F09BC6FE874DA59F09E278C6E5ABE03500821AFDE403F657418848D6F29A` |

These identifiers are not frozen production constants.

## Fresh execution

The runner was executed twice against separate disposable PostgreSQL 16.14
clusters. Both runs completed with exit code zero. Each run also performs a
same-cluster positive repeat and a post-mutation restoration equality check.
All emitted values agreed across both clusters:

* `M29_V1.catalog = 9d57dbd1dd2f57486d554cf5e0f0f5d940f3e6afd24f8ed5ca12144911889c59`
* `M29_V1.acl = a05a50f8dea4564d2ff479ceffc97ed11bc2a59c6575d10b9f661f8b8a99a9a4`
* `M52_STUB.catalog = 9f0e9937dd779b2f9036d69565d913609e24290ec566d7c4071d169e93e8f503`
* `M52_STUB.acl = 2f56709d231ffb7e0da458d9cafd14bae4f1121e7692f5b430a9d72568725e69`
* `M29_M34_EXPLICIT_V1 = c0b7ab258fc2db2c7b1f43254a833a0c93c0bbe68706a902fbd2404f515c70c1`
* `AUTH_CLOSURE_V1 = 19425ee6fce3fb33400e76019d56f81b178f0bf8cf1d8d945eb35922b826e599`
* migration collection `001..054 = 5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`
  over exactly 54 files.

The runner's two implemented negative mutations passed: disabling the M34
invoice/manual-review trigger changed the explicit digest, and changing the
cost of `build_paid_reconciliation_history_v1(uuid)` changed it. Both objects
were restored and the four baseline digests returned exactly.

## Closure re-check

The explicit inventory now has exactly 30 names and 21 relations. It adds
`fulfillment.create_paid_hold_v1()` and `audit.audit_logs`. It also adds a
pgcrypto document containing extension name/version/owner/schema/config plus
the definitions of extension-member `digest` and `gen_random_bytes` overloads.
This closes the concrete omissions identified in the preceding review.

For the invoice update fan-out, `payments.invoices` relation documentation
records every non-internal trigger's name, enabled state, trigger definition,
trigger-function owner and full `pg_get_functiondef`. Thus changes to direct
invoice trigger bodies, including older guard/deferred constraint triggers,
alter the relation digest. The relations used by the transition-completeness
trigger (`invoice_status_history` and `infra.outbox_events`) and the M34 triggers
(`fulfillment.holds` and `audit.audit_logs`) are in the 21-relation set. Direct
M29 functions and their cross-migration callable helpers are present in the
30-name set. No remaining concrete missing dependency was established by this
static pass.

This remains an explicit, reviewed boundary rather than an automatically
proved PL/pgSQL call graph. PostgreSQL function bodies and trigger bodies can
contain references that `pg_depend` does not close recursively.

## Remaining blockers

### P0: the runner does not implement a per-member mutation matrix

The runner is byte-identical to the prior candidate and contains only two
mutations. It does not mutate each of the 30 function members, 21 relation
members, pgcrypto extension/function contract fields, AUTH roles/edges/settings,
or each invoice trigger. Consequently its final message, "trigger/helper
mutation detection: PASS", must not be interpreted as evidence that every
manifest member is digest-sensitive.

Before freezing, generate an external inventory from the reviewed list and
execute at least one reversible, semantically relevant mutation per member
class, with explicit assertions identifying the changed output. Priority cases
are `audit.audit_logs` column/ACL, `fulfillment.create_paid_hold_v1` metadata,
the `trg_invoice_create_fulfillment_hold` enabled state, pgcrypto function ACL
or extension presence/version contract, every protected role attribute and
membership/default-ACL edge.

### P1: pgcrypto presence has no explicit cardinality guard

`extension_doc` filters for `pgcrypto`, but the counts CTE validates only the
30 function names and 21 relations. If the extension row is absent,
`"pgcrypto": null` is still hashable and SQL086 can reach its PASS banner.
An externally frozen expected digest would reject that value, but the candidate
manifest itself does not fail closed. Add an explicit exactly-one pgcrypto row
and required-overload cardinality assertion, then prove it with a negative
test. Until external constants and their comparison gate exist, this matters.

### P1: transcript success still performs no external constant comparison

SQL086 emits candidate values; the runner checks repeatability and mutation
sensitivity but does not compare the baseline values with independently stored
approved constants. This is consistent with the audit note's BLOCKED status,
but it means a PASS transcript is evidence generation only and cannot authorize
Schema55.

## Decision

The final bytes are reproducible on pinned PostgreSQL 16.14 and materially close
the previously demonstrated invoice-trigger and pgcrypto omissions. They are
not ready to freeze because negative coverage is two samples rather than a
per-member matrix, pgcrypto presence/cardinality is not fail-closed, and no
external approved constant gate exists.

## Pgcrypto fail-closed delta re-review

Later candidate bytes were independently reviewed and executed read-only:

* SQL086 SHA-256:
  `E7D1A09A25C9503CDE4743727504D2BEFCBDFAA7DCBC032DAFBA3C4472D557EC`
* legacy runner SHA-256:
  `9FB4F3D7A8A3136CB1D7A06B746737B455C73E08DD47E084701C74432E123766`

The new SQL guard closes the earlier pgcrypto cardinality issue. It requires
exactly one `pgcrypto` extension row, requires these three exact regprocedures
to exist and have extension membership (`deptype='e'`):

1. `public.digest(bytea,text)`
2. `public.digest(text,text)`
3. `public.gen_random_bytes(integer)`

It also rejects every additional extension-owned `digest` or
`gen_random_bytes` overload. Because PostgreSQL cannot contain duplicate
function identities, the required-membership check plus unexpected-member
check is equivalent to an exact three-member set for these two names. An
unrelated, non-extension-owned function with another name is intentionally
outside this contract; a non-extension-owned extra overload of these names is
also outside the stated *extension-member* set and should be explicitly
documented if that distinction is intended.

The runner detaches `public.digest(bytea,text)` with `ALTER EXTENSION ... DROP
FUNCTION`, requires SQL086 to return nonzero, adds the membership back, reruns
SQL086, and requires exact restoration of all four baseline digest lines. Its
`finally` block also attempts membership restoration before deleting the
disposable container, network, volume, image and temporary secret files.

One complete real run returned exit code zero. Positive repeat, detached-member
negative failure, membership restoration, trigger mutation, helper mutation,
and final restoration all passed. The emitted digests remained:

* `M29_M34_EXPLICIT_V1 = c0b7ab258fc2db2c7b1f43254a833a0c93c0bbe68706a902fbd2404f515c70c1`
* `AUTH_CLOSURE_V1 = 19425ee6fce3fb33400e76019d56f81b178f0bf8cf1d8d945eb35922b826e599`
* migration collection `001..054 = 5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`

The run-specific suffix was `1cadb4256862`. Independent post-run queries found
no container, network, volume, image, `.dsn`, or `.pg.env` artifact with that
suffix. Thus normal-success cleanup for this run is verified.

### Pgcrypto decision

The pgcrypto exactly-one/exact-member P1 from the preceding review is
**cleared for these exact candidate bytes**. This does not freeze SQL086 or the
overall Schema54 baseline. The per-member mutation matrix and external approved
constant comparison remain unresolved.

### New independent cleanup finding

The global temp-directory check found two pre-existing artifacts from a
different suffix, `57416c27a7e8`, while no Docker resource with that suffix
existed. They are a `.dsn` and `.pg.env`, have nonzero lengths, and their ACLs
include inherited access for additional sandbox principals. Their contents
were not read and the files were not modified or deleted.

This demonstrates that `finally` cleanup is not crash/forced-termination safe.
The runner creates secret files with ordinary `WriteAllText`/`WriteAllLines`
before Docker resources and relies on normal PowerShell unwinding to overwrite
and remove them. A killed shell, host failure, or earlier interrupted run can
leave credentials behind. Before treating the runner as production-quality
evidence infrastructure, create secrets with an explicit owner-only ACL and
add a narrowly scoped stale-artifact cleanup/incident procedure. This finding
does not invalidate the pgcrypto guard result, but it remains a security and
test-hygiene blocker.
