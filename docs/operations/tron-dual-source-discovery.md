# TRON dual-source discovery operations

Version: v27 design and rollout contract  
Scope: USDT on TRON Mainnet (TRC20)

> V38 已用独立 Collector A/B 和 secretless Aggregator 取代此处 combined Watcher
> 作为后续 staging 路径，见 [Independent TRON Discovery](tron-independent-discovery.md)。
> 本文保留用于 v27 兼容测试和历史恢复。V38 aggregation 尚未写入
> `blockchain_transactions` 或付款匹配，因此不能用于生产收款。

## 1. Security meaning

The v27 discovery path asks two owner-approved Provider Groups to scan the same
complete solidified block window. It persists an append-only witness for each
source and derives a source-neutral union of relevant USDT transfers.

This closes an observability gap in which one Provider can return an internally
consistent but incomplete transaction and receipt set. It does **not** create a
chain-finality quorum:

- both observations are currently collected by one restricted Watcher process;
- the Watcher cannot write Invoice, Allocation, Outbox, Webhook, or finality
  attestation state;
- `SHARED`, `SOURCE_A_ONLY`, and `SOURCE_B_ONLY` are discovery classifications,
  not proof that funds are final;
- a payment cannot become confirmed or paid without the separate v25 finality
  decision whose evidence comes from independently bound Finality Attestor
  LOGIN principals.

Do not describe two discovery observations as “two confirmations”, “two
attestations”, or “payment quorum”.

## 2. Runtime boundary

### V37 production gate

The topology below is retained only as a compatibility/test implementation.
One process opens one database LOGIN/DSN, receives both Provider Group endpoint
and credential references from one lease, and submits both observations in one
commit. It therefore does not provide independent discovery execution domains.

V37 fails closed:

- production refuses to start this combined runner unconditionally;
- non-production requires explicit
  `W2CPAY_WATCHER_ALLOW_LEGACY_COMBINED_EXECUTION=true`;
- Compose places `watcher` behind the `unsafe-legacy-discovery` profile, so it
  is absent from the default production service set.

Production discovery may be re-enabled only after each Provider Group has a
separate process, LOGIN, DSN, secret mount and egress network; database
functions must derive the group from `session_user`, accept only that group's
observation, and deny reads/writes for the other group. A separate aggregator
without either Provider Secret may combine the two immutable observations.

The v27 process topology remains:

```text
                     owner-reviewed cohort
                  +-------------------------+
                  | Provider Group A and B  |
                  | versions + review hash  |
                  +------------+------------+
                               |
                     paired PostgreSQL lease
                               |
                  +------------v------------+
                  | restricted Watcher      |
                  | PostgreSQL + egress only|
                  +------+------------+-----+
                         |            |
                HTTPS/RPC|            |HTTPS/RPC
                         v            v
                 Group A endpoint  Group B endpoint
                         \            /
                          \          /
                   complete block witnesses
                              |
                  +-----------v-------------+
                  | append-only observations|
                  | source-neutral union    |
                  | finality probe init     |
                  +-------------------------+
```

Redis is not a cursor, evidence store, or availability dependency for this
path. One failed source fails or delays the paired window. The peer cannot fill
the missing slot, and another endpoint is eligible only when it belongs to the
same fixed Provider Group.

## 3. Cohort approval

An active discovery cohort pins:

- the official TRON Mainnet USDT chain asset;
- scanner contract `TRON_USDT_DUAL_RECEIPTS_V2`;
- exactly two distinct Provider Group IDs and their exact configuration
  versions;
- an owner-reviewed independence evidence SHA-256 digest;
- `checked_at` and `valid_until`;
- a monotonically versioned status.

The cohort is a declaration backed by an operational review. Database
uniqueness for `operator_key`, `trust_domain`, endpoint authority, secret
reference, and credential fingerprint prevents obvious duplicate identities,
but cannot prove real-world independence.

Before activation, review and retain evidence for:

- controlling legal or operational entity;
- API account, credential and billing/control-plane ownership;
- normalized hostname and registrable domain;
- the full DNS CNAME chain and rolling A/AAAA overlap;
- terminal backend, TLS certificate/SPKI and certificate SAN overlap;
- IP ASN and hosting organization;
- cloud account, VPC, host, NAT and egress route;
- incident, support and credential-rotation ownership.

The same operator, API account, credential, terminal CNAME, backend, or
control-plane account is a hard collision. ASN equality is a correlation signal
and is neither sufficient proof of common control nor sufficient proof of
independence.

DNS, address, certificate or ownership drift invalidates the operational
review. Quarantine the cohort, create a new evidence artifact and advance the
cohort configuration version before resuming.

## 4. Paired window rules

PostgreSQL, not environment configuration, chooses the cursor, cohort and one
endpoint inside each fixed group. A lease snapshots:

- cursor and lease generation;
- cohort ID, cohort version, review digest and review expiry;
- both group, provider and endpoint identities and versions;
- the exact wallet target count and target fingerprint;
- the maximum requested block range.

The target-list capability is lease-scoped. It accepts the claimed cursor,
lease owner and generation, locks/revalidates that exact unexpired lease, and
checks the leased cohort and target snapshot before returning wallet targets.
A stale process, a process holding only the Watcher LOGIN, or a V1 caller
cannot enumerate the registry outside its active paired lease.

The committed common range ends no later than:

```text
min(
  leased maximum,
  Provider A solidified height,
  Provider B solidified height
)
```

If A is solidified through block 100 and B through block 98, blocks 99–100 are
`WAITING_PEER`. They are not a negative observation from B. If B has not
reached the first block of the lease, the cursor must not advance.

The claim also carries the database-authoritative last committed height and
hash. A source whose solidified head falls below that history baseline is not
“caught up” and must not refresh Watcher success/readiness. Treat it as a
non-advancing rollback/reorganization failure, retain the previous healthy
timestamp for staleness calculation, and investigate the affected group.
That pair is also a committed-history continuity fence at database commit:
when the submitted range includes the baseline height, both manifests must
bind that height to the stored hash; when the range starts at the following
height (including `rewind=0` or a cursor migrated from V1 with no earlier V2
observation), both first-block parent hashes must bind to it. A missing or
different link is a conflict and cannot advance or replace the baseline.

The height-bound Watcher scan uses all three TRON SolidityNode confirmed-state
interfaces:

- [`walletsolidity/getblockbynum`](https://developers.tron.network/reference/getblockbynum)
  supplies the hash-bound block/header and complete transaction-ID list. TRON's
  official contract says a block returned by this interface is confirmed; in
  Watcher terms, `found` therefore means the requested height is solidified,
  while not found means “not yet confirmed/available”, never an empty block;
- [`walletsolidity/gettransactioncountbyblocknum`](https://developers.tron.network/reference/gettransactioncountbyblocknum)
  supplies the confirmed block transaction count used for completeness
  comparison;
- [`walletsolidity/gettransactioninfobyblocknum`](https://developers.tron.network/reference/gettransactioninfobyblocknum-1)
  supplies every confirmed transaction receipt/log in that height, and each
  receipt must report successful execution before any Transfer log is decoded.

`internal/blockchain/tron/rpc_discovery.go` already performs this three-way
height-bound read, compares the count with both transaction-ID and receipt-ID
sets, and re-reads the block after the receipt query to catch an in-request
view change. A latest-head `/wallet/*` response is only an availability hint;
it is never substituted for these `/walletsolidity/*` confirmed-state facts.

Each source must independently supply a complete, contiguous, hash-bound
manifest. A successful block witness includes the header identity, parent
hash, timestamp, transaction/receipt counts, raw response digest and semantic
event-set fingerprint. Empty relevant-event sets are still evidence and must
be persisted.

## 5. Comparison outcomes

| Condition | Discovery result | Cursor |
|---|---|---|
| Same block headers and same semantic event sets | `AGREED`; events are `SHARED` | Advance common prefix |
| Same block headers, different event sets or complete-set counts | `DISPUTED`; persist union and mark source-only events | Advance common prefix and alert |
| Different solidified block header, parent, or immutable event fact | Append conflict/reorg witness; do not create transactions from that comparison | Do not advance |
| Head below the committed baseline, or baseline/first-parent hash mismatch | `HEAD_REGRESSION` or `BASELINE_HASH_MISMATCH`; count a history failure without rotating either endpoint | Do not advance |
| One source behind the first block | `WAITING_PEER`/head-not-ready | Do not advance |
| Timeout, 429 or transient 5xx | Backoff; later endpoint selection remains inside the same group | Do not advance |
| Wrong network, invalid complete response, expired review or stale configuration | Fail closed; quarantine or require owner repair | Do not advance |
| Stale lease, target snapshot, cohort or endpoint version | Abandon the attempt with no partial evidence | Do not advance |

The union preserves a transfer that one source omitted. It also preserves a
transfer that one source may have invented. Therefore a source-only candidate
is deliberately unresolved and only initializes the independent finality
verification path.

Raw response digests are provenance. Semantic equality is based on normalized
headers and transfer facts. Equivalent facts with different JSON formatting or
raw response bytes must not become a semantic conflict.

The configured rewind is an audit window, not permission to append the same
healthy comparison forever. Repeating an identical normal comparison under a
new valid lease must take the database no-evidence replay path: verify the
current lease/cohort/target snapshot, then run every provider-height
header/event-set/transaction-count history fence and immutable
`blockchain_transactions` fact fence before the normal replay decision. Only a
conflict-free result may release the lease, return `REPLAYED`, and leave the
cursor and append-only evidence cardinality unchanged. A different normal
fingerprint or any historical fact drift is not a replay. Once any conflict is
recorded for the exact cursor/cohort/config/evidence and Provider Group
generation, that audited generation is latched fail-stop after a process
restart. Neither replaying an older committed view nor scanning a new range may
refresh discovery health or advance the cursor. Recovery requires operator
review and a newly versioned cohort/configuration snapshot.

## 6. Rewind and reorganization handling

Evidence tables are append-only. UPDATE, DELETE and TRUNCATE are prohibited.

A later scan that observes either of the following is a security event:

- the new range cannot prove continuity with the cursor's last committed
  height/hash through the overlapping block or the immediately following
  block's parent hash;
- the same Provider Group reports a different block hash at a previously
  observed height;
- the same Provider Group reports the same block hash with a different semantic
  event-set fingerprint;
- an event key moves to another block or changes an immutable transfer field.

The Watcher records a new conflict or reorganization witness and stops cursor
advancement. It never deletes the old observation or silently rewrites a
`blockchain_transactions` row.

The v25 `SATISFIED` finality decision is deliberately immutable. If an event
disappears after such a decision, open a canonicality incident and place any
related payment into the approved manual-review workflow. Do not fabricate a
decision rollback, automatically refund funds, or resend a paid Webhook as if
the original evidence had never existed.

## 7. Matcher boundary

The v27 migration still stops before payment matching. A later Matcher may
create a non-final detected candidate from the union, but the following remain
mandatory before an irreversible paid result:

1. official USDT-TRC20 contract and TRON Mainnet identity;
2. exact target address and integer atomic amount;
3. a candidate fingerprint identical to the finality decision fingerprint;
4. no unresolved discovery conflict, reorganization or source drift affecting
   the candidate;
5. a v25 database-evaluated `SATISFIED` finality decision backed by the required
   distinct, group-bound Finality Attestors;
6. successful payment allocation and Invoice state-machine checks.

Discovery sources and Finality Attestors must never be combined into one vote
count.

Group-bound discovery collector LOGINs and independently isolated collector
processes are a later production gate. They become mandatory before discovery
corroboration is advertised as an independent execution domain, is used to
reduce finality requirements, or can directly cause a paid, fulfilment or other
irreversible state.

## 8. Monitoring and alerts

Monitor at least:

- common committed height and lag;
- A and B latest and solidified heights separately;
- peer-height difference and `WAITING_PEER` duration;
- agreed, disputed and conflict batch counts;
- A-only and B-only event counts;
- per-group endpoint failures, rotations, latency and rate limiting;
- cohort review expiry and group/provider/endpoint configuration drift;
- target snapshot conflicts;
- committed-history head regression and baseline/parent-hash mismatch;
- historical source drift and reorganization witnesses;
- finality probes created from source-only candidates.

Page an operator for:

- any solidified header or immutable event-fact conflict;
- repeated source-only payment events from one group;
- cohort independence review expiry;
- a group unavailable beyond the approved SLO;
- any post-finality canonicality incident.

The Watcher intentionally treats a committed header/fact/historical conflict
as fatal after PostgreSQL records the witness. The supervisor may restart it,
but restart loops are not recovery: quarantine the cohort or source, preserve
the conflict batch, verify provider and canonical-chain evidence, advance the
review/config version if the cohort changes, and only then resume claims.

Before mainnet release, replay representative worst-case solidified blocks
through both providers and the Watcher limits. The current strict client caps a
single response at 4 MiB and also bounds transactions and logs. Prove that
block, transaction-count and receipt-list responses fit with safe memory and
latency margins. A limit breach is a fail-closed availability event; do not
silently skip the height, paginate an API that is defined as complete without a
reviewed completeness proof, or raise limits without memory/DoS testing.

## 9. Recovery and promotion

Backups must include cohort configuration, cursor state, dual batches, block
observations, event observations, union decisions and conflict witnesses.

Restore and promotion require exact clean schema v27 and a non-destructive
capability audit. The audit must verify:

- append-only triggers and ownership;
- exact Watcher function EXECUTE grants and no direct table DML;
- cohort, paired-lease and source-slot constraints;
- lease-bound target enumeration and absence of the old unleased V2 entry
  point;
- claim/commit committed-history continuity, including adjacent/no-V2-history
  cursors;
- committed normal replay unique identities, no duplicate persisted scope or
  comparison fingerprint, and non-routing baseline failure semantics;
- separation from Invoice, Allocation, Outbox and finality attestation writes;
- retained v25 finality boundary;
- no dynamic group-bound Attestor or future discovery-collector LOGINs were
  created by restore.

Destructive dual-discovery fixtures are for an explicitly disposable
PostgreSQL database only and must never be mounted into or invoked by restore,
promotion or production startup.
