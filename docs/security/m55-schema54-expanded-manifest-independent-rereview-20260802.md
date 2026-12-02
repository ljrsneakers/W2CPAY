# M55 Schema54 expanded legacy manifest independent re-review

Date: 2026-08-02  
Scope: read-only review of SQL086, its disposable runner, migrations 000029 and
000034, and the accompanying audit note. No candidate was modified.  
Verdict: **REJECT freeze / M55 remains BLOCKED**.

## Candidate bytes reviewed

| Artifact | SHA-256 |
|---|---|
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `A261EBCA0262BF6DF6A6F0377DDB079A37DE731F4169AEC960C97F9F18A386DC` |
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `7F7DC59F09D8A0366A71F05450F25F6C0A144DCC3481274C9EA2325C73374D10` |
| `docs/security/m55-schema54-upgrade-compatibility-audit-20260802.md` | `28520331140D714E47AE038726C4984CE00B9F7698019C0C3B094D97A27795E1` |

These are review identifiers, not approved or frozen production constants.

After the executions and substantive review completed, concurrent work changed
SQL086 from `A261...` to
`71392EE1042F8597751E6BC98F1657DF056B26F62803A64532A334A214548D67`
and the audit note from `2852...` to
`F465F09BC6FE874DA59F09E278C6E5ABE03500821AFDE403F657418848D6F29A`.
The runner remained `7F7D...`. Those later bytes are outside this execution
evidence and require a fresh review/run; the table above deliberately identifies
the bytes actually reviewed.

## Independent execution evidence

The current runner was executed against fresh disposable PostgreSQL 16.14
clusters twice after the candidate reached the hashes above. Both executions
completed successfully and agreed on all four candidate documents and the
migration collection:

* `M29_V1.catalog = 9d57dbd1dd2f57486d554cf5e0f0f5d940f3e6afd24f8ed5ca12144911889c59`
* `M29_V1.acl = a05a50f8dea4564d2ff479ceffc97ed11bc2a59c6575d10b9f661f8b8a99a9a4`
* `M52_STUB.catalog = 9f0e9937dd779b2f9036d69565d913609e24290ec566d7c4071d169e93e8f503`
* `M52_STUB.acl = 2f56709d231ffb7e0da458d9cafd14bae4f1121e7692f5b430a9d72568725e69`
* `M29_M34_EXPLICIT_V1 = 855b8ffc5185672b4b5d5e5b8d3bda2303e2439f46b90872453f4db81eca995d`
* `AUTH_CLOSURE_V1 = 19425ee6fce3fb33400e76019d56f81b178f0bf8cf1d8d945eb35922b826e599`
* migrations `001..054` collection =
  `5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`
  over exactly 54 files.

The runner also executed two negative mutations and restored each one:

1. disabling `trg_invoice_sync_fulfillment_manual_review` changed the explicit
   manifest digest;
2. changing `payments.build_paid_reconciliation_history_v1(uuid)` cost changed
   the explicit manifest digest.

Its same-cluster repeat and post-restore equality checks passed. This proves
sensitivity to those two fields, not completeness of the dependency closure.

## Blocking findings

### P0-1: the 29-function / 20-relation inventory is not the executable closure

SQL086 accurately contains 29 function names and 20 relation names, not the
older 22-function inventory. The extra seven cross-migration helpers improve
coverage. Nevertheless, the set is hand-curated and stops one level short of
runtime trigger and extension dependencies.

`payments.process_paid_reconciliation_v1(integer)` updates
`payments.invoices`. Schema54 has multiple user triggers on that table. The
relation document embeds each trigger definition and trigger function body,
but it does not recursively include the trigger function's complete catalog,
ACL, or the ABI of relations/functions used by that body.

Concrete omitted runtime contracts include:

* `fulfillment.sync_invoice_manual_review_v1()` writes `audit.audit_logs`
  (`migrations/000034_fulfillment_ack_boundary.up.sql:131-144`), but
  `audit.audit_logs` is absent from the 20 relations.
* `fulfillment.create_paid_hold_v1()` is also an invoice trigger and can execute
  on the same update path. It uses `fulfillment.holds`, `audit.audit_logs`, and
  `public.gen_random_bytes(integer)`
  (`migrations/000034_fulfillment_ack_boundary.up.sql:81-104`). The function is
  only present indirectly as text inside the invoices trigger document; its
  full function contract and the audit/extension dependencies are not listed.
* M29 functions call `public.digest` at migration lines 762, 1174, 1881, 2926
  and 3693. SQL086 records the call text in callers but not the selected
  `public.digest` overload signature, owner, ACL, definition/extension
  ownership, or the `pgcrypto` extension version.

Changing an omitted table ABI or replacing an extension-provided overload can
therefore leave the explicit digest unchanged while changing or breaking the
actual M29/M34 execution path. Trigger-body text is useful evidence, but it is
not a closed dependency manifest.

Minimum remediation: define the exact runtime-closure policy, add the omitted
trigger functions/relations and extension contracts, and add mutations proving
that each dependency class changes a checked digest or fails closed. If some
dependencies are intentionally outside the legacy ABI, document and justify
that boundary explicitly.

### P0-2: no negative mutation covers an omitted dependency

Both implemented mutations target objects already inside the explicit
manifest. There is no mutation of `audit.audit_logs`, `public.digest`,
`public.gen_random_bytes`, the pgcrypto extension contract, or the complete
catalog/ACL of `fulfillment.create_paid_hold_v1()`. Thus the test suite cannot
disprove P0-1.

### P1-1: AUTH closure is structurally broad but not yet independently frozen

The recursive membership walk is bidirectional and its internal membership
edges are complete for the connected role component. It also covers protected
role attributes, role/database settings, current database ACL, four schema
ACLs, and default ACLs owned by closure roles. The exact PostgreSQL 16.14 guard
and canonical local GUC checks are appropriate.

However, authorization data is only one part of the missing executable closure:
the omitted functions and relations above also carry owner/ACL/security-definer
contracts. AUTH closure cannot compensate for those objects being absent from
the explicit object document. Its digest should remain candidate-only until
the object boundary is resolved and external constants are independently
stored and reviewed.

### P1-2: collection hash is reproducible but intentionally narrow

The migration-set hash is reproducible for the exact ASCII filenames and bytes:
the runner requires one six-digit `.up.sql` file for every version 001..054,
hashes each file, canonicalizes the lines with LF, and hashes the resulting
UTF-8 manifest. Two fresh runs produced the same value.

It does not bind the migration executable/image/toolchain. This is acceptable
only if the value continues to be labelled a migration-file collection hash;
it must not be represented as a full replay-environment attestation.

## Final decision

The runner is materially stronger, reproducible on pinned PostgreSQL 16.14,
and detects the two implemented mutations. It does **not** yet prove that the
29-function/20-relation manifest covers the real M29/M34 PL/pgSQL execution
closure. Do not freeze the emitted values and do not use SQL086 success to
authorize Schema55.
