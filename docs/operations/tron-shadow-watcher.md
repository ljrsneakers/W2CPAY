# TRON Shadow Discovery Watcher

> **V37 production gate:** 本文的单进程 Watcher 是兼容测试实现。它使用一个
> LOGIN/DSN 读取多个 Provider Group，不是独立执行域；production 已无条件禁止
> 启动，默认 Compose 也不包含该服务。当前生产默认无法执行 TRON discovery 或
> 链上收款；下列启动步骤仅适用于明确接受风险的非生产 fixture。

> Historical v26 runbook. The current exact-clean-v27 deployment uses
> [TRON Dual-source Discovery](tron-dual-source-discovery.md). The v26
> restore/test commands below apply only to an intentionally retained v26
> schema boundary.

## 1. Scope

The V1 Watcher discovers successful official USDT-TRC20 `Transfer` events sent
to registered collection addresses. It persists immutable chain facts and
initializes independent finality probes.

It deliberately cannot:

- allocate a transfer to an Invoice;
- change an Invoice or payment status;
- emit `payment.paid` or any Webhook;
- declare a transaction final;
- read a private key, seed phrase, wallet password, or merchant secret.

This is a shadow-ingestion stage, not the payment-completion path.

## 2. Correctness boundary

PostgreSQL is authoritative for the scan cursor. Redis is not used by this
process.

One successful window has all of these properties:

1. PostgreSQL chooses the cursor and an eligible, version-fenced endpoint.
2. The Watcher reads the latest and solidified TRON heads.
3. It scans only a non-empty, contiguous, fully validated block prefix.
4. Every accepted block has a stable header, a transaction count obtained
   through a separate RPC call to the same leased Provider, an exact
   transaction/receipt ID set, and a second identical header read after
   receipt collection. These checks detect inconsistent responses; they are
   not an independent discovery source.
5. Only successful receipts from the official Mainnet USDT contract are
   decoded.
6. Only events whose destination is in the leased wallet-target snapshot are
   submitted.
7. PostgreSQL rechecks the target snapshot, provider versions, official asset,
   payload shape, event uniqueness, and the minimum eligible independent
   Finality Provider Group count before any write. This only initializes
   probes; it does not create finality attestations or a quorum decision.
8. Chain facts, finality-probe initialization, the immutable batch ledger, and
   cursor advancement commit in one transaction.

An incomplete block or window never advances the cursor.

## 3. Prerequisites

Do not start the Watcher until all of the following are true:

- migrations through `000026_tron_shadow_discovery` are applied;
- the fixed TRON Mainnet USDT asset and an active finality policy exist;
- at least two active, operationally independent finality Provider Groups are
  configured and have separate purpose-specific Attestor identities;
- at least one active `DISCOVERY` or `BOTH` provider endpoint is configured;
- the V1 discovery endpoint uses HTTPS on port 443, origin-root path `/`, no
  redirects, and `auth_scheme = 'NONE'`;
- the dedicated `w2cpay_watcher_login` DSN secret is installed;
- the operator has chosen and reviewed the initial block height.

`API_KEY_HEADER`, bearer, HMAC, and TLS-SPKI-pinned discovery endpoints remain
disabled until their secret-resolution and pin-rotation runtimes are
implemented.

## 4. Initial cursor

The Watcher is not allowed to choose its own starting height. A database
operator must create the cursor while no Watcher process is running.

Choose the earliest block that can contain a payment to any registered
collection address. Do not derive this value from one untrusted provider. For
a restored deployment, use the earliest safe value from the backup manifest,
the oldest non-terminal Invoice window, and the configured reorganization
safety margin.

Example operator transaction:

```sql
BEGIN;
SET LOCAL ROLE w2cpay_table_owner;

WITH official_asset AS (
    SELECT id
    FROM chain.chain_assets
    WHERE network = 'TRON'
      AND chain_id = 'mainnet'
      AND asset_code = 'USDT'
      AND token_standard = 'TRC20'
      AND contract_address =
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
      AND decimals = 6
      AND status = 'ACTIVE'
)
INSERT INTO chain.chain_scan_cursors (
    chain_asset_id,
    scanner_name,
    start_block_number,
    next_block_number,
    rewind_blocks,
    max_batch_blocks
)
SELECT
    id,
    'TRON_USDT_RECEIPTS_V1',
    :'start_block'::bigint,
    :'start_block'::bigint,
    12,
    100
FROM official_asset;

COMMIT;
```

The insert must affect exactly one row. If the cursor already exists, stop and
inspect it; do not use an unconditional upsert to move `next_block_number`.
Rewinding or replacing an existing cursor is a recovery operation that
requires a reviewed rescan plan.

The example requires a privileged database operator that is allowed to assume
`w2cpay_table_owner`. The Watcher LOGIN has no table `INSERT/UPDATE/DELETE` and
cannot initialize or reposition this cursor.

## 5. Runtime configuration

The process reads these non-secret settings:

| Variable | Default | Meaning |
| --- | ---: | --- |
| `W2CPAY_WATCHER_POLL_INTERVAL` | `5s` | Delay between completed cycles |
| `W2CPAY_WATCHER_RUN_TIMEOUT` | `15s` | Whole-cycle deadline |
| `W2CPAY_WATCHER_BLOCK_WINDOW` | `16` | Requested new-block window |
| `W2CPAY_WATCHER_MAX_CONCURRENCY` | `4` | Concurrent block reads |
| `W2CPAY_WATCHER_MAX_RESPONSE_BYTES` | `2097152` | Process response ceiling |
| `W2CPAY_WATCHER_MAX_CURSOR_LAG_BLOCKS` | `120` | Readiness lag ceiling |

The endpoint-level response ceiling returned by PostgreSQL may be lower than
the process ceiling. The lower value wins.

Start only the already-built, reviewed image:

```bash
W2CPAY_ENVIRONMENT=development \
W2CPAY_WATCHER_ALLOW_LEGACY_COMBINED_EXECUTION=true \
docker compose --env-file .env --profile unsafe-legacy-discovery \
  up -d --no-build watcher
docker compose --env-file .env --profile unsafe-legacy-discovery ps watcher
```

## 6. Readiness semantics

The container heartbeat is fail-closed:

- no configured/claimable cursor does not make a fresh process healthy;
- the first successful complete window is required before the marker is
  written;
- a verified caught-up observation may keep an already initialized Watcher
  healthy;
- provider, database, contract, conflict, or lag failures stop marker refresh;
- an old marker naturally expires under the Compose health check.

`HEAD_NOT_READY` means the committed cursor is already ahead of the provider's
solidified head. It releases the lease and schedules another poll without
incrementing the provider failure counter.

## 7. Failure and failover behavior

For a provider/network/response failure, PostgreSQL records the failed endpoint
and the next claim prefers another eligible endpoint. If only one endpoint is
eligible, it is retried after the bounded delay.

The following are fail-closed and never advance the cursor:

- wrong Mainnet checkpoint or official contract;
- missing, null, oversized, duplicated, or conflicting transaction data;
- transaction-count, block-transaction, and receipt-set disagreement;
- a block changing between the before/after header reads;
- future, non-monotonic, or malformed block time;
- provider configuration/version drift;
- wallet target-set drift during a lease;
- lease expiry or generation mismatch;
- batch replay with different evidence;
- an existing `(network, txid, event_index)` with different immutable facts;
- insufficient active independent finality groups.

Do not “fix” these conditions by manually advancing the cursor.

A previously discovered event that disappears from a later single-source view
is not yet a complete reorganization detector. The immutable event conflict
guards prevent contradictory facts from being silently overwritten, but
reorg reconciliation and independent discovery coverage remain separate work.

## 8. Monitoring and alerts

Alert on:

- heartbeat missing or older than 60 seconds;
- no first complete window after startup;
- cursor lag above the configured limit;
- repeated endpoint rotation or rate limits;
- `WRONG_NETWORK`, `CHAIN_CONFLICT`, `STALE_CONFIG`, or target-snapshot drift;
- any block that exceeds the bounded transaction/log/commit budget;
- finality probes waiting without two independent healthy groups;
- discovery batches that advance while no events are being found for an
  unexpectedly long period.

The last item is important because independent finality protects discovered
events from false confirmation, but it does not by itself prove that one
discovery source did not omit an event.

## 9. Current production blockers

This slice is not a complete production payment gateway:

- automatic Invoice matching, allocations, payment state transitions, Outbox,
  Webhook, and Telegram delivery are not connected;
- discovery coverage still leases one provider per window. Exact count and
  receipt-set checks catch inconsistent omissions, but a malicious provider
  can return a self-consistent censored view. Independent discovery coverage
  or an audited union of independent sources is still required before the
  payment path is considered production-complete;
- real A/B Finality Attestors must be provisioned with independently operated
  nodes, credentials, logins, and egress; two containers alone do not prove
  independence;
- authenticated TronGrid discovery endpoints and automatic provider
  quarantine are not implemented;
- chain reorganization reconciliation is not implemented; the current rewind
  overlap and immutable conflict checks do not reverse or rematch payments;
- a block exceeding the bounded V1 ingestion budget stops the cursor and
  requires an audited recovery path; it is never skipped.

## 10. Verification

Go unit and contract tests live under `internal/chainscanner` and
`internal/blockchain/tron`. The PostgreSQL destructive regression is
`tests/sql/027_chain_discovery_security.sql`.

Run SQL027 only against a disposable PostgreSQL 16 database migrated through
clean v26:

```bash
PGHOST=127.0.0.1 \
PGPORT=5432 \
PGUSER=postgres \
PGDATABASE=w2cpay_disposable_v26 \
W2CPAY_TEST_POSTGRES_PASSWORD='test-only-password' \
make test-tron-shadow-discovery
```

SQL027 persists fixed Provider, wallet, cursor, transaction, batch, and probe
fixtures and changes session authorization. It is intentionally excluded from
normal migration, restore verification, promotion, and production startup.

Restore/promotion requires exact clean v26 and runs both the reusable read-only
v25 finality audit `SQL025` and the non-destructive v26 discovery audit
`SQL028`. SQL027 remains excluded because it writes fixtures; never substitute
it for SQL028.
