# M55 lock-order source evidence

This note records existing migration behavior only. It is not a proposed lock
contract and does not claim that the current orders are mutually safe.

## M25 finality pipeline

`chain.evaluate_chain_finality_v1` acquires and writes in this order:

1. transaction `FOR UPDATE` (`000025_tron_finality_pipeline.up.sql:2654`);
2. asset read without an explicit row lock, then active policy `FOR SHARE`
   (`:2660-2675`);
3. decision `FOR UPDATE`, or decision insert (`:2743-2770`);
4. current provider groups, providers and endpoints, each ordered by UUID and
   locked `FOR SHARE` (`:2817-2853`);
5. decision-evidence insert (`:3030-3044`);
6. decision update, then transaction update (`:3047-3065`).

The ingest path separately locks probe `FOR UPDATE`, then asset/policy/group/
provider/endpoint `FOR SHARE`, and finally inserts an attestation
(`:1889-1949`, `:2235`). Completion locks probe before policy
(`:2428`, `:2468`) and then updates probe (`:2559`).

## M28 finalized matcher

`payments.process_finalized_tron_exact_matches_v1` selects candidate transactions
`FOR UPDATE ... SKIP LOCKED` (`000028_finalized_payment_matcher.up.sql:1211`).
For each candidate it then obtains:

1. settlement and discovery advisory locks (`:1221-1239`);
2. asset and finality policy `FOR SHARE` (`:1250`, `:1256`);
3. finality decision `FOR SHARE` (`:1263`);
4. provider groups, providers and endpoints ordered by UUID, `FOR SHARE`
   (`:1276`, `:1288`, `:1300`);
5. discovery batch `FOR SHARE` (`:1321`);
6. candidate wallet `FOR UPDATE`, intent `FOR UPDATE`, invoice `FOR UPDATE`,
   reservation `FOR UPDATE` (`:1391-1406`);
7. selected compliance check `FOR SHARE` (`:1457`);
8. allocation insert, transaction update, invoice update and wallet update
   (`:1632`, `:1666`, `:1671-1741`).

The candidate scan reads invoices/intents/reservations before taking their row
locks and re-runs uniqueness only after the wallet-to-reservation locks. Its own
comment fixes that sub-order as Wallet -> Intent -> Invoice -> Reservation
(`:1461-1470`).

## M38 safe discovery promotion

`chain.commit_tron_discovery_promotion_v1` locks:

1. promotion `FOR UPDATE` (`000038_tron_discovery_safe_promotion.up.sql:116`);
2. aggregation `FOR SHARE` (`:117`);
3. source observations are read without explicit row locks (`:118-119`);
4. asset `FOR UPDATE` (`:125`);
5. prior promotion/aggregation history `FOR SHARE` (`:139`);
6. for an existing event, transaction `FOR UPDATE`; otherwise it inserts the
   transaction (`:152-159`);
7. probe states and provenance inserts (`:162-163`);
8. promotion update to `PROMOTED` (`:166`).

Thus M38 is Promotion -> Aggregation -> Asset -> Transaction, while M25/M28
start from Transaction and later lock Asset/configuration. This is the clearest
potential cycle for any M55 path that copies M38's asset-before-transaction
order: M38 may hold Asset and wait on Transaction while M25/M28 hold Transaction
and wait on Asset.

## M44 activation provenance triggers

`chain.bind_live_activation_provenance_v1` reads aggregation, observation A and
observation B, then calls the activation assertion; none uses an explicit row
lock (`000044_activation_attestation_provenance.up.sql:19-22`). It runs before
provenance insert (`:23`). `chain.bind_live_promotion_activation_v1` performs
the same unlocked reads while the caller updates promotion status (`:24-28`).
The activation assertion reads Activation/request/revocation state without row
locks (`:13-17`).

These triggers inherit whatever locks the caller already holds but do not fence
concurrent Activation or manifest revocation themselves. M55 must not treat this
unlocked trigger-read order as an authorization lock contract.

## M45 retroactive activation containment

Assessment creation inserts the assessment, impacted transactions and impacted
invoices, then updates assessment counts (`000045_activation_retroactive_impact_containment.up.sql:74-78`). Approval first locks the assessment `FOR UPDATE`
(`:83`), then, for approval, writes in this order:

1. webhook delivery attempts (`:86`);
2. webhook deliveries (`:87`);
3. paid outbox rows (`:88`);
4. fulfillment holds (`:89`);
5. assessment final state and audit row (`:90-91`).

This path does not lock Activation, transaction, allocation or invoice rows
before taking delivery/outbox/hold locks. A future M55 reconciliation path that
holds Invoice/Allocation and then reaches Outbox/Hold can cycle with any webhook
or containment path that holds those rows and later reaches invoice-related
triggers. That interaction requires a separate cross-module lock contract.

## Cross-order risks to resolve in M55

| Potential loop | Source evidence |
|---|---|
| Transaction -> Asset versus Asset -> Transaction | M25 `:2654-2675` and M28 `:1211,1250` versus M38 `:125,152` |
| Promotion/aggregation first versus transaction/provenance later | M38 `:116-163`; a validator starting Transaction then reaching Promotion must ensure promotion never waits back on its transaction/asset locks |
| Wallet -> Intent -> Invoice -> Reservation versus an intent-first validator | M28 `:1391-1406`; M55 must not begin at Intent as the withdrawn SQL073 did |
| Compliance phantom after wallet lock | M28 locks Wallet before selecting Compliance (`:1391`, `:1410-1457`), but the evidence table itself permits new rows; the writer/parent locking rule must be proven |
| Activation/manifest revocation versus unlocked M44 trigger reads | M44 `:13-28`; explicit Activation/manifest locks are required for a money authorization snapshot |
| Invoice/allocation reconciliation versus delivery/outbox/hold containment | M45 `:83-91`; requires a documented order shared with webhook and fulfillment code |

Any M55 database contract should begin from the existing Transaction-first
finality/matcher order, resolve Asset locking consistently with M38, sort every
multi-row provider/endpoint/manifest set, and specify where the post-wait clock
is captured. This conclusion is an inference from the cited source orders, not
an existing guarantee.
