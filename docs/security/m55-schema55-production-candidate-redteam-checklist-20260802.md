# M55 Schema55 production-candidate red-team checklist

## Scope and release posture

Schema55 may be reviewed as an **installable but dormant production candidate**.
Installation is not activation. The migration must not start a scheduler, grant
LOGIN secrets, switch M28/M29 call chains, remove V1 containment, emit payment
events or make the journal authoritative. Runtime enablement remains a separate
explicit cutover after every gate below.

No implementation file was modified to create this checklist.

## 1. M38 V3 discovery versus M28/M29 V2 compatibility — H1

- [ ] Produce an exact field/state compatibility matrix from M38 V3 discovery
  promotion through M28 matching, M29 reconciliation, M34 hold synchronization,
  M45 containment, Invoice history and corrective outbox.
- [ ] V2 consumes only authoritative promoted V3 chain transactions and their
  canonical evidence/finality fields. It never accepts legacy/raw discovery,
  one-provider observations, browser/API success, or V1/V2 digest substitutes.
- [ ] Reconciliation rereads and locks the complete current V3 graph after the
  global lock boundary: asset, transaction, finality/canonical evidence,
  allocations, cumulative funding, invoice generation, cases/findings, hold,
  history and outbox.
- [ ] M28/M29 V2 understands cumulative/partial/multiple-transfer funding and
  the exact V3 amount/finality semantics. It cannot regress to single-transfer
  equality or an obsolete allocation total.
- [ ] Every M38 V3 status/cause has an explicit M29 disposition. Unknown/new
  evidence versions, finality states, activation revocation or topology drift
  fail closed to reviewed manual containment; they are never mapped to an old
  benign cause.
- [ ] Existing M28/M29 V1 functions are not silently called as fallback from a
  V2 journal request. V1 cannot consume a V2 request UUID/proof or journal state.
- [ ] Golden/negative fixtures cover discovery provider disagreement, reorg,
  revoked promotion, canonical digest drift, cumulative under/overpayment,
  duplicate event, generation rollover and finalized transaction mutation.

**BLOCK:** any unresolved incompatibility between M38 V3 authoritative evidence
and the proposed M28/M29 V2 candidate, even if journal/ABI tests pass.

## 2. Journal is recovery control, never payment truth — H1

- [ ] No Invoice, Allocation, payment status, fulfillment, Webhook, Telegram,
  settlement, refund or accounting function reads journal state as truth.
- [ ] Journal COMPLETED is only an exact immutable projection/FK binding to the
  invocation ledger. The ledger and payment/effects tables remain authoritative.
- [ ] Journal PENDING/LEASED/RESOLVING/TERMINAL has no payment meaning and emits
  no payment-domain outbox event.
- [ ] Completion takes no caller proof; owner rereads ledger and validates exact
  request, limit, six counters, versions, effects/proof digests and commit time.
- [ ] Journal COMPLETE without ledger or with mismatched proof aborts and makes
  readiness unhealthy. Ledger COMMITTED with incomplete journal heals journal
  without rerunning payment work.
- [ ] Search source, SQL dependencies, views, reports and event consumers for
  every journal relation/state reference; allow only scheduler/recovery/admin
  diagnostics explicitly labeled non-payment truth.

## 3. Exact database ABI and catalog identity

- [ ] Freeze exact names, schemas, input OIDs, result OIDs/column order, status
  strings, nullability/cardinality, SQLSTATEs, no defaults, no overloads and no
  variadics for request key, process, resolver, journal APIs and epoch APIs.
- [ ] Fresh and Schema54-upgrade catalog tests compare `regprocedure`,
  `proargtypes`, `proallargtypes`, `proargmodes`, `proargnames` and
  `pg_get_function_result` exactly.
- [ ] Assert PostgreSQL 16, extension versions/schemas and exact function
  volatility, parallel safety, leakproof setting and SECURITY DEFINER flag.
- [ ] Every function has its reviewed dedicated NOLOGIN owner and exact fixed
  `proconfig`, including safe search path and bounded settings where frozen.
- [ ] All relation/function/operator/sequence/extension references are schema-
  qualified. Caller temp/writable schemas cannot shadow any object.
- [ ] Explicitly revoke PostgreSQL's default PUBLIC EXECUTE for every created or
  replaced function in the same migration transaction. Assert exact owner plus
  capability ACL and safe owner default privileges.
- [ ] No extra helper, debug, raw-token, unlocked resolver or alternate overload
  is executable by runtime, PUBLIC, legacy, readonly or backup roles.

## 4. Advisory lock, global lock order and unknown commit — H1

- [ ] One immutable reviewed request-key helper implements the frozen domain,
  UUID network bytes and signed first SHA-256 64 bits with its golden vector.
- [ ] Payment owner command's first operation is the request advisory xact lock.
  Every ledger insert path, including triggers/admin repair, takes the same key.
- [ ] Journal requeue/absence terminalization validates stale fence without
  probing ledger, then synchronizes on the same key before absence read/mutation.
- [ ] Production writer never acquires journal locks after taking advisory key,
  or the complete revised global lock graph proves no cycle. Deferred FK/trigger
  edges are included.
- [ ] Real two-session tests observe same-key ungranted advisory wait,
  `pg_blocking_pids`, post-wait snapshot and commit/rollback atomic outcomes.
- [ ] Resolver uses the frozen two-statement READ COMMITTED primary fence; plain
  absence, replica read, timeout/cancellation and transport errors are UNKNOWN.
- [ ] Normal and ambiguous commits both require exact ledger proof. Explicit
  Commit success plus ABSENT is contract corruption; only fenced ABSENT after
  ambiguity can replay the same UUID/limit.
- [ ] Caller RequestID/limit is durable before invocation and survives worker,
  process, primary and deployment restart.

## 5. Role provisioning versus migration separation

- [ ] Migration contains no LOGIN creation, password, DSN, secret, SET ROLE to a
  runtime LOGIN, worker start or promotion credential.
- [ ] A separate infrastructure provisioning step creates/validates NOLOGIN
  owners/capabilities. Migration refuses missing or attribute-drifted roles; it
  does not widen an existing role to make installation pass.
- [ ] LOGIN roles and secrets are provisioned separately by deployment tooling,
  after migration review, using distinct dispatcher/reconciler/promotion pools.
- [ ] PostgreSQL 16 membership ADMIN/INHERIT/SET options are exact. No recursive
  membership reaches owner, superuser, BYPASSRLS, backup or another capability.
- [ ] Migration owns/grants only the exact reviewed functions. LOGINs receive no
  direct table/column/sequence/schema CREATE privileges.
- [ ] Provisioning, migration and runtime enablement each have separate hashes,
  approvals, rollback procedures and evidence. Failure in one does not trigger
  an automatic privilege fallback.

## 6. SECURITY DEFINER, RLS and injection boundary

- [ ] Dedicated owners are NOLOGIN/NOSUPERUSER/NOCREATEDB/NOCREATEROLE/
  NOREPLICATION/NOBYPASSRLS and own only their intended boundary.
- [ ] SECURITY DEFINER functions set exact trusted search path with `pg_catalog`
  first and contain no dynamic SQL from caller values. Required dynamic
  identifiers are allowlisted and safely quoted.
- [ ] RLS policy behavior is explicit for owner/definer execution. FORCE RLS or
  bypass behavior matches the contract; RLS is not used instead of ACL denial.
- [ ] Caller-controlled metadata, reason, UUID, interval and token inputs have
  explicit NULL/range/length/encoding validation and fixed non-secret errors.
- [ ] Raw lease tokens are generated cryptographically, returned only by claim,
  persisted only as SHA-256 digest and absent from errors, audit and DB/server/
  application/statement logs under induced failures.
- [ ] SSRF/payment/API roles cannot execute internal journal/reconciler/epoch
  functions through transitive membership or generic database helpers.

## 7. Schema54 absence and atomic upgrade

- [ ] Run SQL076–SQL079 against exact Schema54 before upgrade and prove every V2
  process/proof/journal/epoch object and dispatcher capability is absent.
- [ ] Schema55 up migration is one reviewed atomic transaction where supported.
  Inject failures after each object/owner/grant stage and prove no partial
  functions, tables, triggers, ACLs or schema-version advance remains.
- [ ] Concurrent old binaries during migration cannot see a partially granted
  API. Runtime remains disabled and readiness false throughout install.
- [ ] Upgrade tests start from a real Schema54 snapshot with representative M38
  V3/payment data, not only an empty fresh database.
- [ ] Fresh install and upgrade produce identical catalog/constraint/ACL state.
- [ ] Migration records Schema55 only after all deferred/catalog assertions
  succeed. SQL079 is replaced/updated deliberately, never merely skipped.
- [ ] Old V1 behavior and data remain intact after dormant Schema55 install;
  zero runtime references/calls to V2 are asserted.

## 8. Data retention and down refusal

- [ ] Journal, transition audit, invocation ledger, effects, findings, history
  and payment evidence have compatible retention; no routine deletes one side
  of a proof binding.
- [ ] UPDATE/DELETE/TRUNCATE immutability guards and ACLs cover row and statement
  paths, partition maintenance, cascade and owner helper functions.
- [ ] Down migration refuses with a reviewed error if any journal, audit,
  invocation, V2 effect or dependent production data exists.
- [ ] Refusal is tested for each relation independently and in combinations;
  failure leaves schema/data/ACL/version unchanged.
- [ ] Empty-candidate down removes only Schema55 objects/grants and restores the
  exact Schema54 catalog/absence baseline. It does not drop provisioned roles or
  rotate secrets as a side effect.
- [ ] Operational rollback revokes enqueue/claim, drains leases, preserves
  resolver/evidence and never maps V2 work to V1.

## 9. Restore, PITR and epoch monotonicity — H1

- [ ] Backups capture journal, audit, invocation ledger, effects, payment data,
  epoch and migration metadata in one consistent PostgreSQL recovery point.
- [ ] Restore validation rejects orphan completion, proof mismatch, missing
  audit, invalid state/null pattern, duplicate UUID, generation regression and
  ledger/journal disagreement before worker enablement.
- [ ] PITR can rewind the database epoch. Therefore database epoch alone is not
  sufficient: deployment/failover control owns a monotonic external generation
  or requires an explicit audited post-restore advance beyond every previously
  issued epoch.
- [ ] Old primary credentials/connections are revoked/fenced before promotion.
  Restored leases are invalidated atomically; reclaim rotates generation/token.
- [ ] Readiness compares expected deployment epoch, actual DB epoch, primary
  identity, recovery/read-write state and restore validation result.
- [ ] Test replica lag, old-primary split brain, restore before/after ledger
  commit, restore COMPLETE-without-ledger and restore ledger-with-RESOLVING.
- [ ] A restored COMPLETE row never manufactures missing ledger/payment truth;
  mismatch quarantines and blocks readiness.

## 10. Dormant installation and activation separation

- [ ] Schema55 install does not modify scheduler configuration, Compose service,
  feature flag, command entrypoint, queue routing or health threshold to invoke
  V2.
- [ ] No production LOGIN receives usable combined capability/secret merely by
  migration. Promotion secret is absent from ordinary workers.
- [ ] Runtime binaries may contain unwired packages, but static call/reference
  tests prove no command constructs V2 pools or calls V2 APIs by default.
- [ ] Post-install monitoring may inspect catalog health only; it cannot claim,
  process, resolve, requeue or complete work.
- [ ] Activation requires a later reviewed release: non-superuser pools,
  production concurrency tests, shadow comparison, bounded canary, incident
  alarms, kill switch and reversible cutover.

## Required evidence bundle

- [ ] Exact up/down/provisioning/runtime hashes and migration dependency graph.
- [ ] Fresh/upgrade/failure-injection/down-refusal SQL results on PostgreSQL 16.
- [ ] Catalog/OID/proconfig/owner/ACL/default-PUBLIC reports.
- [ ] M38 V3-to-M29 V2 semantic compatibility matrix and authoritative fixtures.
- [ ] Two-session lock/snapshot/crash evidence and complete lock graph.
- [ ] Non-superuser role/pool matrix and raw-token log scan.
- [ ] Backup/restore/PITR/epoch drill evidence.
- [ ] Static and runtime proof of zero activation after install.

## Decision rule

Schema55 may receive **ACCEPT — dormant production-candidate migration only**
only when every applicable item above passes against the exact candidate.
Any M38/M28/M29 semantic gap, journal-as-payment-truth dependency, unknown-
commit ambiguity, privilege widening, partial upgrade, unsafe down path or
restore epoch regression is an H1 and keeps the candidate BLOCKED.

Even a migration-level ACCEPT does not authorize production enablement.
