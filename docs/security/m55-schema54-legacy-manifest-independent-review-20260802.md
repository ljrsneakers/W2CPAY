# M55 Schema54 legacy manifest — independent read-only review

Date: 2026-08-02  
Scope: SQL086, its PowerShell runner and the Schema54 upgrade audit  
Verdict: **REJECT test-baseline freeze; no production ACCEPT**

No candidate, migration or runtime file was modified and the runner was not
executed by this review.

## Reviewed hashes

| Artifact | SHA-256 |
|---|---|
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `574BF55915A8038E369507B16261F254D4D22D2CF64C5A9971D68D19F947C92A` |
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `5F0510B9824B3C519999DD423A499360B092B3E67ACC05E9F732302BC20C8EC6` |
| `tests/deploy/run_m55_three_pool_startup_gate.ps1` | `85D45DF0E2F0FF50459E1920C18AB2EC16DB9F6ABDD1FF1511CD2A6D7E314FE9` |
| `docs/security/m55-schema54-upgrade-compatibility-audit-20260802.md` | `65B2FD3AFA0B346729ED51C622F81791FF5F1725261AC65B1684A593DEE629D8` |

Any change requires a new review.

## Findings

### P0-1 — M29 V1 security dependency closure is absent

SQL086 hashes full catalog metadata and `pg_get_functiondef` only for
`payments.process_paid_reconciliation_v1(integer)` and the M52 entry stub
(`SQL086:52-87`). This proves the two entry definitions, not the security meaning
of M29 V1. M29 calls the reviewed reconciliation evidence/history/outbox/helper
surface and relies on M34 invoice-trigger containment. A helper body, owner, ACL,
overload or trigger binding can change while both SQL086 entry digests remain
unchanged.

The audit document itself says M29 requires reviewed history/outbox builders and
the M34 trigger, but the executable manifest does not hash that closure. Calling
the result an exact M29 legacy manifest is therefore too strong.

Required correction:

- enumerate the exact M29 V1 dependency closure by regprocedure/regclass/trigger,
  including helper definition/catalog/ACL, bound constraints/triggers and the
  M34 trigger definition/owner/enabled state;
- reject same-name overloads and executable alternate helpers;
- freeze a separately reviewed manifest version and mutation-test every member;
- keep the M52 fail-closed stub as its own smaller manifest because its entry body
  is intended to be unconditional.

### P0-2 — protected role/ACL document is not a complete authorization closure

The ACL document includes function/schema ACLs, thirteen named role attribute
rows and membership edges touching those names (`SQL086:52-82`). It omits:

- database-specific/global `pg_db_role_setting` rows affecting protected roles;
- database ACL/owner/CONNECT/CREATE/TEMP facts;
- default ACLs relevant to the two function owners/schemas; and
- attributes/settings of an otherwise unlisted role connected to a protected
  role by a captured membership edge.

An edge to an external role is recorded by name, but later dangerous attribute or
role-setting drift of that endpoint need not change the digest. The audit lists
additional discovery, activation, recovery and restore duty roles but SQL086 does
not close the effective membership graph through them.

Required correction: recursively close every membership endpoint reachable to or
from protected roles; hash attributes and global/database role settings for the
whole closure, plus database/schema/default ACL facts needed for reachability.
Tests must inject indirect/cyclic roles, SET/ADMIN/INHERIT option drift,
database-role settings and PUBLIC/default grants.

### P0-3 — disposable PostgreSQL data-volume ownership — **CLEARED in delta review**

The revised legacy runner creates a GUID-suffixed named PGDATA volume before the
database (`runner:11,22-24`), removes both containers with `rm -f -v`, explicitly
removes the named volume and asserts it is absent (`runner:58-74`). The startup
gate runner independently uses its own named PGDATA volume and the same explicit
remove/assert pattern (`startup runner:5,10,13,22-25`).

The root operator supplied successful rerun evidence showing the Docker volume
name set had before/after delta zero for both runners. The operator also scanned
and deleted 23 historical anonymous volumes containing the exact W2CPay M55 test
database marker, then rescanned with zero matches. This closes the candidate
runner P0; the historical cleanup was an explicit one-time remediation, not a
normal runner behavior.

### P0-4 — migration-container ownership — **CLEARED in delta review**

The revised runner gives the migration container a GUID-suffixed name
(`runner:10,36`), explicitly removes it first with `rm -f -v` and asserts both
migration and PostgreSQL containers are absent (`runner:58-74`). It can therefore
be owned by `finally` even if `--rm` did not complete. Forced-interruption testing
remains desirable, but the prior anonymous-container structural defect is closed.

### P1-1 — canonical digest depends on unfrozen session rendering

Core `pg_catalog.sha256(bytea)` is cryptographically stable and avoids pgcrypto
grants. JSONB arrays have explicit aggregate ordering. However SQL086 does not
freeze TimeZone, DateStyle or other rendering-relevant session GUCs before
serializing `rolvaliduntil`, catalog numeric values and `pg_get_functiondef`
(`SQL086:4-5,72-86`). Today many validity values may be NULL, masking drift.

Required correction: set/verify an exact canonical session profile in the
read-only transaction and run the manifest under hostile TimeZone/DateStyle/
locale/client settings to prove identical bytes. Pin PG major and separately
decide whether PG16 minor upgrades may change `pg_get_functiondef`; a test
baseline hash is not automatically portable across minors.

### P1-2 — exact boundary is good but disposable identity is not self-contained

SQL086 correctly requires PG16, exact clean migration version 54, primary,
REPEATABLE READ and READ ONLY (`SQL086:4-16`). `SELECT ... INTO STRICT` also
rejects malformed migration cardinality. This is a strong read-only boundary.

It intentionally does not bind a specific database name, system identifier or
fixture GUC. Because it performs no durable writes this is not a destructive SQL
flaw, but standalone accidental execution on any clean Schema54 primary can emit
its security fingerprints. The runner should provide and SQL should verify a
disposable-mode GUC/database naming contract if output confidentiality matters.

### P1-3 — exact entry catalog checks are useful but not exhaustive alone

The explicit checks correctly bind both regprocedures, exclude overloads, verify
owner/language/kind/set-returning/security/strictness/volatility/parallelism,
argument count/default/variadic state, proconfig and exact result text
(`SQL086:18-50`). The canonical documents additionally include argument OIDs,
output names/modes, cost/rows and full function definition (`SQL086:59-67`).

Positive/negative known-role ACL checks are also useful. Arbitrary extra grantees
are visible in the digest, but only after a reviewed external expected value is
provided. No emitted digest should be treated as trusted merely because the
runner generated it once.

### P1-4 — runner secret/output controls are partial

Positive controls include an explicit destructive opt-in, randomized names,
file-mounted migration DSN, bounded last-12-line failure output, password/path
canary checks, secret-file overwrite/removal and container/network/image residue
checks (`runner:1-68`). It does not print the DSN.

Remaining weaknesses:

- PostgreSQL password is passed as a Docker `-e` command argument (`runner:20`)
  and remains inspectable in container metadata until removal;
- the secret file's ACL is not explicitly restricted before mounting;
- only exact password/path canaries are scanned, not the DSN or encoded variants;
- readiness requires one success rather than consecutive stable successes; and
- resource cleanup failures may supersede the primary failure without a bounded
  redacted cleanup summary.

These are secondary to the volume/container P0s but must be closed in the runner
acceptance pass.

### P1-5 — migration integrity is assumed, not attested

The runner builds the repository image and applies whatever `migrations/` content
is present, then verifies only `54:false` (`runner:30-37`). It does not modify
migration files itself, and its host interaction is read-only Docker build/copy,
so no direct migration write was found. But a changed historical migration can
produce a new candidate digest while still ending at version 54.

Required correction: freeze/hash the exact `000001..000054` migration set and
migration tool image/source before execution, include that manifest in the
redacted result, and fail on extra/missing/changed historical files.

## Document consistency

The audit document's principal conclusion remains correct: **BLOCKED**, SQL085 is
not an overlay, candidate legacy digests are not production constants, SQL087 and
real three-LOGIN evidence do not exist, and migration 000055 must not be created.

Two statements need operational qualification:

1. “Destroy the cluster/container and volume” is now implemented by the revised
   named-volume runner and supported by the supplied zero-delta reruns.
2. “Complete expanded ACL hashes” remains aspirational; SQL086 does not yet include
   the complete dependency/authorization closure described above.

These inconsistencies reinforce the blocked status rather than contradicting the
document's final no-activation conclusion.

## Test-baseline freeze decision

The emitted M29 V1/M52 candidate digests **must not yet be frozen even as testing
baseline constants**. A test baseline is meaningful only after:

1. the M29 dependency and protected authorization closures are complete;
2. canonical session rendering is frozen and repeatability-tested;
3. historical migration inputs are hashed; and
4. two clean independent PG16.14 runs produce identical documents/digests, with
   mutation tests proving each protected fact changes or rejects the baseline.

After those conditions, the values may be labeled versioned **Schema54 test
baseline digests**. Promotion to production constants requires a separate review,
release provenance and Schema54→Schema55 overlay evidence. This review grants
neither production acceptance nor Schema55 authorization.
