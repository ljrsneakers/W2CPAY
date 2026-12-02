# M55 Schema54 expanded mutation runner independent delta

Date: 2026-08-03  
Scope: read-only review and one real disposable execution. No candidate runner,
SQL, audit or inventory file was modified.  
Decision: **three new mutation cases PASS for exact Schema54; do not freeze**.

## Exact bytes reviewed

| Artifact | SHA-256 |
|---|---|
| legacy runner | `349FE1F9FDEB94A0D47A3AB58CC1B82F56D633444AAAA3DBC55CCA27FD0DFF90` |
| upgrade audit | `BFE9523D1565E34F06439CD11895945A339AD738660E2BC5ED60170F58E38827` |
| trigger dependency inventory | `D809AB090FF27D9EB10FADCDCCE2C93B4513C9B9E9CA7BDC805A37A44B464029` |
| SQL086 | `247F68365A60D9CD6F5AEF659D5F25099E3C01125F94588309B5BB1405238229` |

## New mutation cases

The runner adds three distinct tests after restoring the prior M45
function/row-trigger mutations:

1. disables `infra.outbox_events.contained_paid_outbox_no_truncate`;
2. enables RLS on `chain.chain_activation_impacted_invoices_v1`;
3. enables RLS on `chain.chain_activation_impact_assessments_v1`.

Each test runs SQL086 independently, extracts only
`M29_M34_EXPLICIT_V1`, and requires that value to differ from the original
baseline. Each then restores the changed property, reruns SQL086 and requires
all four digest rows to be byte-for-byte equal to baseline before proceeding to
the next mutation. Therefore the three PASS results cannot be satisfied by a
single later mutation or by comparing a mutation with another mutated state.

The no-truncate test exercises the previously unmutated statement-level trigger
binding. The two RLS tests independently exercise `relrowsecurity` for each new
M45 containment relation. SQL086 relation documents include trigger enabled
state and relation RLS state, so these are semantically relevant mutations.

## Finally-state review

Separate flags track the no-truncate disabled state and each RLS-enabled state.
They are set only after successful setup and cleared only after successful
restore. `finally` restores the two RLS states first, then the no-truncate
trigger, function cost, row trigger and pgcrypto membership before deleting the
container/network/volume/image. The flags match their mutations and no crossed
table/trigger restoration was found.

The RLS restore commands assume both relations begin with RLS disabled. That is
true for the exact clean Schema54 replay and the real run proves each ENABLE
changed the digest and each DISABLE returned all digests to baseline. It is not
a generally safe mutation primitive: if a future baseline starts with RLS
enabled, ENABLE would not change the digest and the test would fail, while
`finally` could disable the original state before destroying the disposable
database.

This cannot produce a false PASS, and destruction bounds the side effect, but
the harness should explicitly query/assert the initial `relrowsecurity=false`
or capture and restore the original state. That would improve diagnostics and
make the finally contract independent of an implicit baseline assumption.

## Real execution and cleanup

One fresh PostgreSQL 16.14 execution completed with exit code zero. It reported:

* explicit digest
  `6dfd55f0105d624f300ab061c24df8151cbebcd8109f3ebe32e5bc7f11c2826d`;
* AUTH digest
  `19425ee6fce3fb33400e76019d56f81b178f0bf8cf1d8d945eb35922b826e599`;
* migrations 001..054 collection
  `5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`;
* all earlier pgcrypto/M29/M34/M45 mutations and all three new mutation/
  restoration checks PASS;
* resource suffix `ebd6e328034a`.

Independent post-run checks found zero matching containers, networks, volumes,
images or suffix temp files. A global check found zero
`w2cpay-m55-legacy-*` host temp files.

The runner uses an `--internal`, unpublished random Docker network and creates
no credential/DSN/env temp file. Its password-free migration DSN and test-only
`POSTGRES_HOST_AUTH_METHOD=trust` are confined to this catalog runner. The
banner explicitly states this is not TLS/SCRAM evidence and is never production
configuration. This boundary is accurate.

## Remaining gaps

The three new tests close the dedicated mutation gaps for the M45 no-truncate
binding and the two added relations' RLS metadata. They do not constitute the
full matrix. Remaining blockers include:

1. per-member mutation coverage for every one of 31 functions and 23 relations,
   including column, constraint, index, policy, owner and ACL classes;
2. per-edge/default-ACL/settings mutation coverage for AUTH closure;
3. external approved constants and a completed validator—its independent design
   review still has unresolved count-evidence and non-rollbackable revocation
   requirements;
4. migration `000055`, production overlay/wiring and rollout evidence;
5. explicit initial-state capture for mutation helpers rather than hard-coded
   restore assumptions.

No P0 fail-open was found in the three new mutation cases. Their evidence is
accepted only as incremental test coverage for the exact reviewed bytes. It
does not freeze Schema54 or authorize production activation.
