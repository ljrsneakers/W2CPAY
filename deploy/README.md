# Deployment quick start

Target host: Ubuntu 24.04 LTS with Docker Engine and Compose v2.

```sh
cp .env.example .env
make scripts-permissions
make secrets
make dev-cert # optional persistent local self-signed certificate
make up
make admin ARGS='--username admin --email admin@example.com'
make enroll-admin-totp
```

The default public bind is `127.0.0.1`. For a directly exposed production host,
set `W2CPAY_PUBLIC_BIND=0.0.0.0`, install a trusted certificate in
`deploy/nginx/certs`, and permit only TCP 22, 80, and 443 at the host firewall.
PostgreSQL, Redis, API, Worker, Watcher, and Rate Ingestor have no published
ports.

The repository Compose PostgreSQL service pins
`max_prepared_transactions=0` with a command-line `-c` override, which takes
precedence over persisted `postgresql.auto.conf`, and its health check requires
both `pg_isready` and `SHOW max_prepared_transactions = 0`. Migration and
dependent services therefore remain gated if the invariant is not active.
External/managed PostgreSQL deployments must enforce the same postmaster
setting through their own configuration management and restart monitoring.

Set `W2CPAY_ADMIN_ALLOWED_ORIGINS` to the exact HTTPS origin(s) serving the
administrator frontend before a staging or production start. Comma-separated
entries are canonicalized and deduplicated; wildcard, userinfo, path, query,
fragment, and non-HTTPS entries fail startup. Access tokens default to 10
minutes (maximum 15 minutes); refresh and absolute Session TTLs default to 24
hours, the Session TTL is capped at 31 days, and refresh cannot exceed Session.
All MFA operations use a 10-second default deadline. The issuer and audience
are fixed in code. Existing installations must run `make secrets` or
independently provision the exact 32-byte
`W2CPAY_AUTH_RATE_LIMIT_KEY_FILE` before upgrading; it is not interchangeable
with JWT signing or MFA/config encryption keys.
`W2CPAY_MFA_SECRET_KEY_VERSION` currently accepts only `1`; both configuration
loading and API runtime construction fail fast for any other version.
Multi-version reads and controlled re-encryption remain unimplemented.
API Key envelopes use an independent external keyring at
`W2CPAY_API_KEY_KEK_KEYRING_FILE`. Each line is exactly
`<positive-version>=<64-lowercase-hex>`, and
`W2CPAY_API_KEY_KEK_ACTIVE_VERSION` selects the version for new envelopes.
Direct environment key material is rejected. Add a new version to every API
instance before changing the active version; do not remove an old version
while the database startup preflight still reports it as referenced.

The API also validates three PaymentIntent settings:

- `W2CPAY_CHECKOUT_BASE_URL` is required in staging/production. It must be an
  absolute HTTPS URL with a lower-case public hostname and may contain only a
  safe path prefix; query, fragment, userinfo, encoded/dot segments, loopback,
  private, link-local, multicast, and unspecified IP hosts are rejected.
- `W2CPAY_PAYMENT_INTENT_REQUEST_TIMEOUT` defaults to `10s` and must be between
  `100ms` and `30s`.
- `W2CPAY_PAYMENT_INTENT_CLAIM_LEASE` defaults to `30s`, must be between `5s`
  and `120s`, and must exceed the request timeout by at least `2s`.

Checkout carriers are encrypted with a purpose-derived key from the existing
config-encryption root; do not introduce a plaintext token key in `.env`.

The current browser boundary is same-origin only. Serve the administrator
frontend and Admin API from one HTTPS origin, for example `/admin/` and
`/api/admin/v1/` on the same host. The CSRF bootstrap requires
`Sec-Fetch-Site: same-origin`; state-changing requests additionally require an
exact allowed Origin and double-submit CSRF. Credentialed cross-origin CORS is
not implemented, so adding a separate frontend origin to the allowlist does not
make a cross-origin browser deployment work.

The API, Worker, Watcher, and Rate Ingestor fail closed before configuration loading unless
Linux process hardening can set and verify `RLIMIT_CORE=0` and
`PR_SET_DUMPABLE=0`. The shared Compose security profile also sets core
soft/hard limits to zero. These controls supplement the non-root, read-only,
cap-drop, and no-new-privileges container boundary.

This repository has completed the A1 validation foundation and started the A2
Tenant read and controlled core-mutation slice. Eight administrator authentication/current-user/Step-up
endpoints are wired into the API process:

- `GET /api/admin/v1/auth/csrf`
- `POST /api/admin/v1/auth/login`
- `POST /api/admin/v1/auth/mfa/verify`
- `POST /api/admin/v1/auth/refresh`
- `POST /api/admin/v1/auth/logout`
- `GET /api/admin/v1/me`
- `POST /api/admin/v1/auth/step-up-challenges`
- `POST /api/admin/v1/auth/step-up-challenges/verify`

The refresh and logout handlers use the hash-only database boundaries, and
login/MFA use the dedicated Redis-backed fail-closed limiter. The combined real
PostgreSQL/Redis HTTP E2E has passed. `/me` uses the business API pool for the
API-only narrow live-Session validator and a current RBAC/role snapshot on
every request; it requires no additional permission. The Auth pool remains
limited to login, MFA completion, refresh, logout, and Step-up credential
operations. Account, Session, role,
binding, merchant-status, and grant revocation take effect on the next
protected request. The Step-up endpoints require the same live access/RBAC
boundary plus exact Origin and CSRF. A challenge lasts at most five minutes and
allows at most five verification attempts; a successful TOTP verification
creates a grant lasting at most two minutes. Challenge, browser-binding, and
proof plaintext are returned or transported once and only their SHA-256 hashes
are persisted. The authorization is bound to user, Session, client IP, action,
the server-resolved internal resource UUID, and the final request-body hash.
Pass the challenge token in the verify JSON body, never in the URL.

Six additional Bearer-protected GET routes expose allow-listed Merchant, Store,
and API Key metadata. They require exact `merchant.read`, `store.read`, or
`api_key.read`, apply the live Platform/Merchant scope in the resource SQL, and
hide unauthorized targets as `404`. They never return internal UUIDs, API
Secret material, or untyped `checkout_settings`. Two-Merchant PostgreSQL/HTTP
IDOR tests pass.

The initial Super Admin has a bootstrap-only offline TOTP enrollment command,
but general/subsequent-admin MFA enrollment, recovery codes, and offline reset
remain unavailable. Eight controlled write routes now create an initially
`DISABLED` Merchant or Store, replace its complete mutable core configuration
while it remains disabled, perform the explicit `DISABLED -> ACTIVE` edge, or
create/revoke one Store API Key.
Each transaction consumes the exact Step-up proof, rechecks live RBAC, claims a
hashed `Idempotency-Key`, and writes Audit evidence:

- `POST /api/admin/v1/merchants`
- `PUT /api/admin/v1/merchants/{merchant_no}`
- `POST /api/admin/v1/merchants/{merchant_no}/actions/activate`
- `POST /api/admin/v1/merchants/{merchant_no}/stores`
- `PUT /api/admin/v1/merchants/{merchant_no}/stores/{store_no}`
- `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate`
- `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys`
- `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke`

Pricing currency may be an enabled `FIAT` or `CRYPTO` code and remains
independent from settlement network/asset. Every update and activation uses an
`expected_version` compare-and-swap. A Store can activate only below an active
parent Merchant. `ACTIVE` is administrative state, not payment readiness:
the current PaymentIntent Tx-A/Tx-B gate independently revalidates credential
and Tenant versions/status, then requires a supported pricing path, eligible
wallet, TRON/USDT settlement method and current capacity. API Key creation requires both parent rows
to be `ACTIVE`; revocation deliberately does not, so administrative suspension
cannot block incident response. The first successful create response is the
only response containing `api_secret`; idempotent replay is metadata-only.
Callback/origin/IP/branding/Webhook security configuration, suspension,
deletion and settlement operations remain unavailable. Merchant HMAC/Nonce and
the unknown/ineligible-key dummy path protect both
`POST /api/v1/auth/probe` and `POST /api/v1/payment-intents`. The probe is only
a security/deployment check; the PaymentIntent route creates the first
`PENDING` Invoice and is not a payment-status or payment-confirmation API.
Grace/version-table rotation is not
implemented; v21 rotation means create a new row, cut over, then CAS-revoke the
old row. Complete business CRUD, CORS/CSP browser
testing, real Finality Attestor Provider Groups/LOGINs/DSNs/host egress policy,
group-bound discovery collector isolation, payment reorg reconciliation,
non-exact/partial/overpaid/split matching, and Webhook network delivery also
remain unavailable. V28 does provide a finalized single-event exact Matcher
for the current Invoice/Reservation/Wallet/Compliance boundary; v27 provides a
dual-source shadow Watcher that persists A/B append-only witnesses, a
source-neutral union and finality probes without touching Invoice state. The
target list is exact-lease scoped; commit binds each new range to the cursor's
last-committed height/hash and deduplicates identical normal rewind
comparisons without appending evidence. The
two discovery reads share one Watcher execution identity and are not finality
votes. Compose has a default-disabled Finality Attestor A/B
profile with two containers,
separately named DSN secrets and separate outward-facing bridges. The two
containers still share the internal database bridge and host/NAT, and the
profile does not prove independent operators, DNS/CNAME, upstreams, cloud
accounts, egress or secret-management domains. The current deployment must not
be treated as a production-ready payment gateway.

## Merchant API authentication probe

`POST /api/v1/auth/probe` requires the exact raw body `{}` and exactly one each
of `X-API-Key`, `X-Timestamp`, `X-Nonce`, `X-Signature`, and
`Idempotency-Key`. The canonical HMAC includes the uppercase method, the raw
origin-form request target, Unix-seconds timestamp, canonical 32-byte
Base64URL-without-padding Nonce, and lowercase SHA-256 of the raw body. Do not
normalize percent encoding or query order before verification. Keep Nginx
`merge_slashes off`, do not rewrite `/api/v1` signed routes, and keep the
configured proxy CIDR identical to the API trusted-proxy boundary.

The probe requires `payment_intent.create`, consumes a PostgreSQL Nonce, and
returns only `{"success":true,"data":{"authenticated":true}}`. PostgreSQL is
authoritative for replay: Redis is only a cache populated from a committed
fresh/replayed database result, and Redis miss/failure must fall through to
PostgreSQL. A successful probe does not create an order, Invoice, checkout,
wallet reservation, or payment result.

## PaymentIntent creation boundary

`POST /api/v1/payment-intents` requires the same five strict single-value
headers and `payment_intent.create`. Authentication commits the Nonce first.
Tx-A and Tx-B then independently revalidate the authenticated API
Key/Merchant/Store UUID, version and status; a revoke or disable between
authentication and either business transaction fails closed. Quote, capacity,
validation, timeout, or database failures do not roll back the consumed Nonce.
Retry with the same `Idempotency-Key` and business request but a fresh
Timestamp, Nonce, and signature.

The request separates `pricing.currency/amount` from
`payment_method.network/asset`. Any enabled `FIAT` or `CRYPTO` pricing currency
can be used when a valid quote path exists; v1 settlement remains TRON mainnet
USDT-TRC20 only. A fresh migration intentionally does not seed production rate
observations, rate policies, Store wallet assignments, or operational wallet
evidence. There is not yet a supported Currency/Rate/Wallet management API, so
the USD/BTC OpenAPI examples are not immediately runnable after `make up`.
Before enabling non-identity pricing, operators must deploy a reviewed trusted
rate-ingestion/approval boundary and provision eligible wallets through a
controlled database/bootstrap process. Otherwise creation correctly fails with
an unsupported-pricing or temporary quote/capacity error.

## Trusted rate ingestion boundary

Migration `000024_trusted_rate_provider_ingestion` adds registered
Provider/Trust Domain, Endpoint, Pair Config, generation-fenced leases, runtime
health/backoff state, and immutable REGISTERED_PROVIDER observation provenance.
The dedicated `w2cpay_rate_ingestor_login` has no table DML and can execute only
the three claim/complete/ingest functions. Provider identity and trust domain
come from controlled database configuration, not a Provider response or
Merchant request. Multiple Backend/Endpoint transports belonging to one
economic Source count once; only distinct registered trust domains may satisfy
a multi-source Pair policy.

Endpoint configuration stores an opaque `credential_secret_ref` plus a
fingerprint, never the credential material. A future Rate Ingestor resolver
must resolve that reference at the composition boundary, keep bytes
short-lived, and exclude the reference/material from evidence and logs.
`w2cpay_readonly` cannot see the reference, fingerprint, raw evidence, or
observation hashes. Full backups do include configuration/evidence tables and
therefore require encryption and restricted restore access.

The current runtime supports only `COINBASE_EXCHANGE` with
`trust_domain=coinbase.com`, `KRAKEN_SPOT` with `trust_domain=kraken.com`, and
`MANUAL_FIXED` with a platform-approved fixed-policy identity. All three require
`auth_scheme=NONE`, a null Secret reference, and an empty credential
fingerprint; credential-bearing rows fail closed. `tls_spki_sha256` is reserved
schema, not an enforced runtime pin: the v1 column must remain `NULL`, and a
non-`NULL` pin fails closed.

Current versus planned:

- current: `internal/rates` provider-neutral Decimal/Registry, independent
  Source collection, same-Source Backend failover primitive,
  timeout/circuit/half-open,
  freshness/evidence hashing and duplicate/conflict primitives; v24 database
  contract, config validation, dedicated DSN, Dockerfile/Compose service;
  `internal/rateproviders` contains offline-tested `COINBASE_EXCHANGE`,
  `KRAKEN_SPOT` and `MANUAL_FIXED` adapters with fixed official hosts/paths,
  bounded strict JSON/string-Decimal parsing and stable provider-specific
  evidence. Coinbase/Kraken use Provider trade ID as `ExternalEventID`;
  Kraken uses the official public `Trades` endpoint's latest price/timestamp
  as market content and `observed_at`, while its cursor is validation-only;
  `cmd/rate-ingestor` wires the least-privilege repository, generation-fenced
  scheduler, adapter collection, ingest/complete, combined DB/scheduler
  readiness marker, and bounded graceful shutdown without Redis;
- planned/not operational: Secret resolver/authenticated Providers, persisted
  ordered same-Source Endpoint mapping, production Source registration and
  approval, detailed metrics endpoint, real external-provider integration
  tests, and long-running shadow evidence.

The Dockerfile and Compose build `/app/rate-ingestor`; this is a runnable
controlled process, not evidence that a production market-data source is
registered or approved. With no production Provider/Endpoint/Pair Config seed,
non-identity pricing remains unavailable. The process ceilings are:

| Variable | Default | Allowed |
|---|---:|---|
| `W2CPAY_RATE_INGESTOR_POLL_INTERVAL` | `5s` | `1s..1m` |
| `W2CPAY_RATE_INGESTOR_RUN_TIMEOUT` | `4s` | `100ms..30s`, not greater than poll interval, less than shutdown timeout |
| `W2CPAY_RATE_INGESTOR_BATCH_SIZE` | `32` | `1..100`, matching the claim/repository contract |
| `W2CPAY_RATE_INGESTOR_MAX_RESPONSE_BYTES` | `65536` | `1024..1048576` |

New Endpoint rows default to `connect_timeout_ms=2000`,
`request_timeout_ms=3000`, `max_response_bytes=65536`, and
`max_redirects=0`. The wider database constraint ranges are ceilings, not a
recommendation to exceed the process run timeout/response ceiling.
The scheduler's default in-process concurrency is eight. A configured batch is
claimed in waves no larger than the immediately available concurrency, so rows
do not spend most of their lease waiting behind an already-claimed local queue.

The API never calls an external Rate Provider in a PaymentIntent transaction.
It consumes only fresh, ACTIVE PostgreSQL observations/candidates that satisfy
Pair bounds, independent-source count, deviation and commit margin. No data,
stale data, conflict, resolver outage or insufficient independent sources must
fail closed. FIAT and CRYPTO are both pricing currencies; v1 settlement remains
TRON Mainnet official USDT-TRC20 only.

The detailed pre-production runbook and release gate is
[`docs/operations/rate-ingestor.md`](../docs/operations/rate-ingestor.md).

## Initial administrator TOTP enrollment

Run `make enroll-admin-totp` only after `make admin`, from a trusted local
interactive terminal. The wrapper refuses to run unless stdin, stdout, and
stderr are TTYs; the CLI also opens `/dev/tty` directly. It requires typing
`ENROLL`, generates the provisioning secret and QR code locally without a
third-party QR service, and accepts at most five six-digit verification attempts
within a five-minute overall deadline.

Treat both the QR code and manual key as secrets. Do not run the command through
CI, a pipe, terminal recording, or a logged remote session. Successful
activation increments the initial administrator's `credential_version`, fails
its pending login challenges, and revokes its prior active Sessions and tokens.
The permanent marker prevents enrollment from being reopened after later method
revocation. There are currently no recovery codes or offline reset command, so
securely retain the authenticator before leaving the terminal. The command does
not provide a recovery path, general administrator enrollment, step-up, or
authorization for arbitrary administrator business routes. Runtime Step-up
challenge/verify only issues the bound proof; each of the eight controlled
Merchant/Store/API Key writes must present and consume it atomically.

The service dependency chain is deliberate:

1. PostgreSQL becomes healthy.
2. The one-shot migrator applies schema changes with its privileged login.
3. The one-shot provisioner sets independent API, Auth, bootstrap CLI, Worker,
   Watcher, Rate Ingestor, Matcher, read-only, and backup role passwords.
4. Runtime processes start with only their own database login.
5. Nginx starts after API and both static web services are healthy.

The migrator must complete through
`000028_finalized_payment_matcher` before the
provisioner or API starts. `000005` contains a transitional API execute grant
solely for upgrade compatibility; `000006` moves that capability to
`w2cpay_bootstrap` and revokes it from `w2cpay_api`; `000007` adds the immutable
one-shot initialization singleton and, with the provisioner, normalizes managed
role/LOGIN attributes, memberships, and direct ACLs; `000008` removes broad API
writes to authentication-session tables and exposes only narrow session create,
refresh rotation/reuse handling, and revoke functions. `000009` adds
credential-versioned administrator password-stage functions. `000010` makes
the MFA-challenge-bound wrapper the only API session-creation entry point,
adds the TOTP replay fence and encrypted-secret constraints, and removes API
execution of the old independent session/success functions. `000011` replaces
the externally visible challenge UUID with independent 256-bit pre-auth and
client-binding carriers whose SHA-256 digests alone are stored, moves the exact
administrator-authentication function allowlist to `w2cpay_auth`, and makes
TOTP/challenge consumption plus Session creation one atomic database call.
`000012` removes the caller-scoped refresh primitive from every runtime role.
The Auth caller now submits only the presented/new token hashes and request
evidence; PostgreSQL resolves and locks the Session/Family scope, treats USED,
replaced, or REVOKED carriers as family compromise, and returns the actual
refresh expiry. Stored/returned pre-auth expiry and the Session-clamped
refresh/Cookie expiry are canonical UTC whole seconds. Both upgrade and
downgrade invalidate pending administrator-login continuations and active
Sessions/tokens, so stop API/Auth traffic and expect every administrator to log
in again.
`000013` then removes Auth execution of caller-scoped logout. The Auth caller
submits only the presented refresh-token hash and request evidence; PostgreSQL
resolves scope under the Session-then-token lock order. A known ACTIVE, USED,
REVOKED, or EXPIRED carrier can revoke only its own Session, while repeated
logout is idempotent and does not create refresh-replay compromise or duplicate
terminal events. Its upgrade and downgrade also invalidate pending
administrator-login continuations and active Sessions/tokens.
`000014` adds a permanent initial-admin MFA enrollment singleton and grants only
the bootstrap capability the narrow offline TOTP load/activate functions. A
successful activation invalidates the initial administrator's old login state
and permanently closes this path. If an upgrade finds an already active TOTP,
it imports that fact and performs the same invalidation. Once the marker exists,
the `000014` down migration refuses to erase it.
`000015` binds every administrator Session to its creation-time
`credential_version`, rejects refresh issuance after a credential change, and
revokes existing active Sessions during upgrade. It grants only
`w2cpay_api` the narrow `validate_admin_access_session` function; the Auth
capability does not receive that access path. The API capability also loses
all direct table/column reads of Session, refresh-token, and authentication
security-event data; the stamped Session credential version is immutable.
`000016` adds hash-only administrator Step-up challenges and grants. Challenges
last at most five minutes with at most five attempts; grants last at most two
minutes. User, Session, client IP, action, server-resolved internal resource
UUID, and request-body hash are all bound. TOTP timestep consumption, challenge
consumption, and grant creation are atomic. Only the database owner can execute
`consume_admin_step_up_grant`; the `000018` create, `000019` configuration/
activation, and `000020` API Key lifecycle functions call it, recheck the current scoped permission, and perform the
mutation in the same transaction. Every future narrow business
`SECURITY DEFINER` function must do the same. Challenge-time RBAC is not a
substitute for authorization at consumption time.
`SQL014` covers ACLs, expiry, attempt exhaustion, replay, context mismatch,
rollback, and exact-once consumption. The migration revokes API `EXECUTE` on
the legacy `payments.resolve_manual_review_no_valid_payment` function. No
replacement manual-review or payment-status route exists yet, so this boundary
does not make manual review or payments operational.
`000017` removes direct API Tenant DML, API Key Secret reads, and Audit INSERT;
only allow-listed API Key metadata remains readable. It also preflights and
constrains canonical Secret material, fingerprint, arrays, and lifecycle.
`SQL015` verifies relation/column ACLs and real runtime denials. Its down
migration is security-monotonic and does not restore the broad grants.
`000018` adds only the owner-owned `merchant.create_admin_merchant(...)` and
`merchant.create_admin_store(...)` command functions, a table-backed Step-up
action registry, and SHA-256-only Admin idempotency receipts. It does not
restore direct Tenant/Audit DML or API Key Secret reads. First execution,
grant consumption, live Session/credential/RBAC recheck, `DISABLED` resource
creation, receipt completion and Audit are atomic; same-fingerprint replay
returns the same public result and a different fingerprint conflicts.
`SQL016` verifies function ACLs, Step-up/RBAC, the idempotency unique constraint
and replay/conflict paths, FIAT/CRYPTO pricing, Audit and continued
direct-access denials.
`000019` adds `version` CAS to Merchant and Store, changes new-row defaults to
`DISABLED`, registers four exact update/activate Step-up actions, and exposes
only four narrow owner-owned command wrappers. Completed command responses are
captured in immutable snapshots so a create or mutation replay never drifts
after later resource changes. Configuration PUT is an exact replacement and
is allowed only while disabled; activation is an explicit state edge, with
Merchant activation restricted to Platform scope and Store activation also
locking and verifying its active parent. Its security-monotonic down migration
removes the v19 command capability but retains receipts, snapshots, Audit and
the v18 create-v2 immutable replay boundary. `SQL017` verifies catalog shape,
ACLs, rollback, live-RBAC replay rejection, version/state conflicts, snapshot
immutability and the supported v19-to-v18-to-v19 loop. The real PostgreSQL/
Redis HTTP E2E also passes with two independently authenticated and stepped-up
actors racing the same Merchant version: exactly one request succeeds and one
returns `VERSION_CONFLICT`; all four mutation routes, immutable replay and
live-RBAC revocation are covered.
`000020` adds API Key create-once and CAS revoke without restoring direct
Tenant/Audit DML or API Secret projection. The API process generates UUIDv7
key/issuance IDs, a 20-byte Base32 public key ID, and a 32-byte Secret, then
encrypts the complete carrier with AES-256-GCM under a purpose-derived active
KEK version. Step-up consumption, live RBAC, parent/key locks, idempotency,
Audit, immutable response snapshot, and mutation commit atomically. Only a
non-replayed `CREATED` result carrying the exact current issuance can disclose
the in-memory Secret. The security-monotonic down disables these commands and
startup preflight but retains rows, encrypted material, constraints, receipts,
snapshots, Audit, and issuance evidence.
`000021` adds eligible-only HMAC credential lookup, PostgreSQL-authoritative
Nonce consumption, and a bounded Worker-only purge function without granting runtime direct
Secret or `auth.api_nonces` table access. Lookup uses database time and the
trusted proxy-derived client IP to enforce Merchant/Store/Key state, expiry and
the Store/API Key IP-policy intersection. After a valid HMAC, consumption locks
Merchant, Store and Key in that order with `FOR SHARE`, revalidates the complete
binding, then inserts the canonical Nonce hash under a unique constraint.
Redis can cache only a PostgreSQL-proven replay fact and is never an admission
authority. `SQL019` verifies ACLs, projection, revalidation, replay/permission
semantics, purge bounds, direct-access denial, and the v21-to-v20-to-v21 loop.
`000022` adds Store-facing PaymentIntent creation with Tx-A/Tx-B idempotency
fencing, trusted quote persistence, eligible wallet locking, exact-amount
reservation, and atomic Invoice/history/Outbox completion. `000023` adds the
currency-kind-neutral trusted-rate observation boundary and a PostgreSQL-owned
quote candidate that Tx-B must validate and consume; API traffic cannot read
raw evidence or replace the candidate with caller-provided rate/source/amount.
Its narrow dependency helper takes deterministic `FOR SHARE` locks on the Pair,
Chain Asset, Currency, and referenced Observation rows. Tx-B refreshes
`clock_timestamp()` after those lock waits, immediately before core mutation,
and after the internal completion returns; expiration at the final fence raises
`40001` so Quote/Invoice/history/Outbox creation rolls back atomically.
`000023` also grants only Worker the bounded
`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)` function.
It deletes expired, unconsumed `ACTIVE` candidates with
`FOR UPDATE SKIP LOCKED`; consumed candidates and Quote provenance remain.
`SQL020@v22`, `SQL021@v23`, `SQL022@v24`, and `SQL024@v25` must run at their
exact schema versions; the v24 and v25 PostgreSQL 16 contract suites include
their isolated safe down/up loops.
`000024` registers the trusted rate-ingestion boundary without seeding a real
market Provider. It adds Provider/Endpoint/Pair Config/runtime-state tables and
REGISTERED_PROVIDER provenance, revokes legacy ACTIVE observations, and grants
only `w2cpay_rate_ingestor` three generation-fenced functions:
`claim_due_rate_provider_pairs_v1`,
`complete_rate_provider_poll_v1`, and
`ingest_exchange_rate_observation_v1`. Claim uses `FOR UPDATE SKIP LOCKED`;
ingest validates the exact lease/config versions, database-clock freshness,
future skew, validity, quote margin, Decimal precision, official V1
TRON/USDT settlement identity and bounded non-sensitive evidence. Exact replay
returns `REPLAYED` only while the previous observation remains ACTIVE; a
REVOKED exact replay returns `INELIGIBLE` and cannot revive evidence. The same
v2 Provider-event identity with different content is a `CONFLICT`. That key
binds Pair Scope key/config, Pair, Source and Provider event ID; rate,
`observed_at`, `valid_until` and evidence belong to the content fingerprint.
Coinbase/Kraken use trade ID, Kraken cursor is validation-only and excluded
from evidence, and Manual Fixed uses config version plus collector timestamp.
Distinct event IDs at the same timestamp can coexist. Migration v24 replaces
the former Source/`observed_at` unique constraint with Pair Config + event-key
digest uniqueness.
Provider/Endpoint/Pair Config updates must increment `config_version` by one;
those changes and Rate Pair status/version/safety changes clear leases, mark
runtime `STALE_CONFIG` and revoke dependent ACTIVE evidence.
Circuit-open completion also revokes current ACTIVE evidence.

`000025` adds the fail-closed TRON finality evidence boundary: fixed Mainnet
checkpoint and official USDT identity, provider-group-bound collectors,
immutable Attestations/Decisions, a minimum two-group quorum, configuration
version fencing, and transaction/allocation finality guards.
`internal/finalityattestor` now provides the narrow PostgreSQL repository,
strict secure-RPC collector, and lease/concurrency runner library with tests.
One runner represents exactly one `session_user`/Provider Group and never
evaluates quorum or changes transaction/payment state.
`cmd/finality-attestor` composes it with strict configuration, a minimal
PostgreSQL pool, readiness heartbeat, process hardening, and bounded shutdown;
the Dockerfile builds `/app/finality-attestor`. Defaults are poll `10s`, run
timeout `8s`, batch `32`, and concurrency `4`. In staging/production the DSN
username must match `^w2cpay_finality_[a-z0-9_]{1,48}_login$`. The process has
no Redis or configuration-encryption-key dependency. Database claim-poll
freshness and Provider-observation freshness are independent: startup or an
empty claim result cannot publish readiness, and a Provider failure remains
unhealthy across circuit-open empty polls until a later failure-free
`INGESTED`/`REPLAYED` observation. Database URL query fields may not override
connection identity/target values such as `user`, `host`, `port`, `dbname`,
`password`, `role`, or `service`; the loader cross-checks URL authority against
pgx's effective target. There is no separate idle Provider health request:
without a due probe, a new or long-idle instance remains or becomes not ready.
This is a conservative availability limitation, not proof that the Provider is
unhealthy.

`000026` and `internal/chainscanner` add the runnable TRON shadow-discovery
Watcher. PostgreSQL owns the cursor and selects a version-fenced
`DISCOVERY/BOTH` Endpoint; the process validates Mainnet heads, stable block
headers, exact block-transaction/receipt ID sets, successful official
USDT-TRC20 Transfer logs, canonical addresses, event indices, block time, and
atomic amounts. A complete contiguous manifest, target Transfer facts,
finality-probe initialization, immutable discovery batch, and cursor advancement
commit in one transaction. Target-set/config/lease drift, incomplete blocks,
or conflicting evidence advances nothing.

The Watcher uses only PostgreSQL, a local heartbeat marker, and egress. It has
no Redis/config-encryption-key dependency and cannot match an Invoice, create an
Allocation, change payment state, or emit Webhooks. It remains unhealthy until
at least one complete window commits; a later caught-up head may extend already
established health but cannot create initial health. Configuration and cursor
initialization are documented in the
[TRON Shadow Discovery runbook](../docs/operations/tron-shadow-watcher.md).

`000027` upgrades that shadow boundary to a fixed owner-reviewed A/B discovery
cohort. One paired lease binds both Provider Group/provider/endpoint versions,
the independence-review digest/expiry and one wallet-target snapshot. The same
restricted Watcher collects a complete observation from each source through the
common solidified prefix. PostgreSQL appends both block/event witnesses,
creates a source-neutral union and advances one authoritative common cursor.
Equal headers with different transaction/event-set counts become `DISPUTED`;
solidified header, immutable event-fact or same-group historical witness drift
records append-only conflict evidence and advances nothing. See the
[TRON dual-source discovery runbook](../docs/operations/tron-dual-source-discovery.md).

This closes single-source omission observability, not chain finality. Both
discovery reads still share one Watcher LOGIN/process and are never counted as
v25 Finality Attestor votes. Group-bound discovery collector processes,
payment reorganization/post-paid-extra-transfer reconciliation and every
non-exact payment path remain production blockers. V28 adds a DB-only Matcher
for the narrow finalized single-event exact subset; this does not prove that
independent Attestors or a production Matcher instance are running.

Purpose-specific LOGIN creation/rotation is available only through
`db/provision-finality-attestors.sql` and
`deploy/postgres/provision-finality-attestors.sh`; follow the
[Finality Attestor identity provisioning runbook](../docs/operations/finality-attestor-provisioning.md).
The default-disabled A/B container profile and its host-network prerequisites
are documented in the
[Finality Attestor Compose runbook](../docs/operations/finality-attestor-compose.md).
The operator must first register and independently approve at least two ACTIVE
Provider Groups, then supply an explicit manifest and separate secrets. The
general runtime provisioner, migration, restore/promotion, update, and Compose
startup do not invoke this path. The manifest is the authoritative complete
`ACTIVE` identity set: omitted principals become terminal `REVOKED`, their
sessions are terminated, and their roles become `NOLOGIN` without passwords or
membership. A later manifest cannot resurrect them, and existing
`DISABLED/REVOKED` principals cannot be silently activated. Before accepting
secret bytes, provisioning verifies only the direct-superuser boundary and
`max_prepared_transactions=0`; the manifest/passwords then remain solely in
temporary, non-WAL tables. Phase F terminally revokes omitted principals and
commits a `CONNECT`/membership fence across every `datallowconn=true` database
plus removal of the capability's runtime schema/function grants before
conservatively terminating the capability, managed identities, and their
complete recursive incoming-membership session closure regardless of edge
`INHERIT`/`SET ROLE` options.
Phase Q then takes role-catalog locks and commits the capability plus every
managed identity as `NOLOGIN` without a password. Only after F/Q safe
convergence does Phase A verify the exact
capability/ownership/ACL/cross-database contract. It restores capability
`CONNECT` only to the current W2C database; every other connectable database,
including `template1` and the normal `postgres` database, must deny effective
`CONNECT` through `PUBLIC` and the Finality Attestor capability. Only
`datallowconn=false` is exempt. Ordinary self-alter is contained by F/Q and
does not itself block Phase A; unexpected capability ACL, managed-LOGIN object
ownership, or connection-boundary drift blocks reactivation rather than the
emergency connection fence. If Phase F
records pre-existing connection-boundary drift, that invocation deliberately
stops before activation; review the committed fence and rerun. Candidate exact
membership, passwords, and LOGIN state become persistent only when the final
verifier succeeds in the same Phase-A transaction. The pre-F trusted-control
gate starts from the capability and managed identities, recursively finds every
session authority that can reach those seeds through actual `INHERIT` or
`SET ROLE`, and then walks every role reachable outward from that closure.
Elevated attributes or database ownership anywhere in that authority graph, or
capability object ownership, are not auto-repaired: externally isolate/stop the
Attestors, use a second privileged administrator to terminate sessions and
repair membership paths, attributes, and ownership, then rerun the reviewed
provisioner. Ordinary proxy `LOGIN`/`CONNECT` alone does not trigger this
refusal; Phase F still captures and terminates that session authorization. Pin
`max_prepared_transactions=0` in PostgreSQL's postmaster configuration and
monitor it after every restart. Migration/provision reject non-zero values,
while the running repository checks the 2PC setting,
`session_user=current_user`, and capability membership before every claim;
drift is a fatal contract error that stops the Runner. The provisioner does not
depend on a PostgreSQL advisory lock. Production orchestration must serialize
invocations; concurrent rotations of the same manifest have last-writer-wins
password semantics.
It does not create Provider Groups, fill A/B Compose secrets, start containers,
or install host egress policy. The default-disabled profile only supplies
container slots and distinct outward-facing bridge paths; both containers share
the database bridge and host/NAT. Consequently the current deployment still has
no proven pair of running independent Attestors. It has a v27 dual-source
shadow scanner, but both source reads share one Watcher execution domain;
group-bound discovery collectors, payment reorg/post-paid reconciliation,
partial/overpaid/split/late payment handling, and Webhook delivery remain
unimplemented. V28 exact finalized payments can transition an eligible Invoice
to `PAID` atomically.
`SQL024@v25` validates the historical migration boundary; current v28
restore/promotion runs the non-mutating `SQL025` finality audit and `SQL032`
Matcher/retained-discovery capability audit.
The dedicated identity provisioner accepts exact clean v25 through v28 and
must be destructively regressed for the target version before audited use.
The Worker now runs combined expired-runtime-evidence maintenance immediately
and then on a bounded schedule. Each batch opens one explicit transaction,
derives a local PostgreSQL `statement_timeout` from the run deadline, acquires
the rolling-compatible non-blocking transaction advisory lock, and invokes the
API Nonce purge followed by the Quote candidate purge. Both functions select
expired rows with `FOR UPDATE SKIP LOCKED` and return separately validated
counts. A full batch from either evidence class causes another bounded batch;
failure or an invalid count from the second function rolls back deletion from
the first. Cancellation uses an independent bounded cleanup context. A replica
that misses the lock records a peer observation and retries after short jitter;
it does not refresh success, so prolonged contention makes scheduler health
stale. Transient errors use full-jitter exponential backoff, while impossible
result contracts, SQLSTATE class `42` (including `42501`), invalid schema, and
invalid purge parameters fail fast with safe `failure_kind`,
`postgres_sqlstate`, and `retryable=false` log fields. The real
`w2cpay_worker_login` can execute only the two purge functions and has no direct
Nonce- or quote-candidate-table DML/read permission.

The four legacy-named Worker controls are exposed by Compose and
`.env.example`; they now bound both evidence classes in the same maintenance
cycle:
`W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL=1m`,
`W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT=5s`,
`W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE=1000`, and
`W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES=10`. The validated ranges and
incident procedure are in
[`docs/operations/api-nonce-purge.md`](../docs/operations/api-nonce-purge.md).
Worker constructs Redis without startup I/O and has no Compose
`service_healthy` dependency on Redis: a startup or runtime Redis outage does
not stop PostgreSQL purge, but the overall heartbeat marker stops refreshing
until Redis Ping recovers. The marker starts only after the first purge attempt
and is refreshed only while PostgreSQL, Redis, and scheduler freshness all pass.
Worker exposes no HTTP port; `GET /health/worker` is still an unimplemented
target, not an available route.
Run migrations and runtime principal provisioning through the internal
bootstrap PostgreSQL superuser; normal runtime principals and owner-role
membership are not accepted as migration authority.

The API service opens separate business, Auth, and read-only pools. In staging
and production, `W2CPAY_DATABASE_URL` must use `w2cpay_api_login`,
`W2CPAY_AUTH_DATABASE_URL` must use `w2cpay_auth_login`, and both URLs must
target the same PostgreSQL host, port, and database. The Auth principal has no
direct table DML and cannot be substituted for the API principal. Protected
access validation and current RBAC/role snapshots use the API pool; only
login, MFA completion, refresh, and logout use the Auth pool. The API also
requires `W2CPAY_DATABASE_READONLY_URL`, which must use `w2cpay_readonly_login`
against that same host, port, and database and serves only read-only admin
observation endpoints; that login is provisioned by
`deploy/postgres/provision-runtime-logins.sh`.

The Rate Ingestor uses a dedicated `W2CPAY_DATABASE_URL` whose user
is exactly `w2cpay_rate_ingestor_login` in staging/production. It does not use
Redis, Auth/JWT keys, API Key KEKs or wallet credentials.

The Watcher uses a dedicated `W2CPAY_DATABASE_URL` whose user is exactly
`w2cpay_watcher_login` in staging/production. It uses no Redis/Auth/JWT/API-Key
or configuration-encryption secret. Its current discovery Endpoint must be
HTTPS, no-redirect, public, `auth_scheme=NONE`, with no credential reference;
authenticated TronGrid discovery requires a future reviewed Secret resolver.

The Matcher uses a dedicated `W2CPAY_DATABASE_URL` whose user is exactly
`w2cpay_matcher_login` in staging/production. It receives no Redis, provider,
JWT, API-Key, encryption-key or wallet-private-key secret and joins only the
internal `database` network. PostgreSQL supplies every payment identity and
decision input through its narrow wrappers.

PostgreSQL and Redis use internal-only Docker networks. API and Worker join
`cache`; Watcher joins only `database` and `egress`, so Redis is absent from
its correctness and readiness path. Rate Ingestor joins only `database` and
`egress`; Matcher joins only `database`. Rate Ingestor is the sole
process intended to fetch external market data, and API must not use its egress
access to call Rate Providers. Nginx is the only ingress.
Nginx and API additionally share the dedicated internal `api-proxy` `/29`
network; no other service is attached. API trusts forwarded client-IP headers
only from that exact CIDR. The default is `172.29.255.248/29`. If it overlaps a
host or VPN route, change `W2CPAY_API_PROXY_SUBNET` once so Docker IPAM and
`W2CPAY_TRUSTED_PROXIES` remain identical. Do not widen it to `/0` or reuse an
application/data subnet as the proxy trust boundary.

## TLS

Mount `tls.crt`/`tls.key` or `fullchain.pem`/`privkey.pem` under the configured
certificate directory. They must be readable by UID 101. The self-signed
fallback generated by nginx is strictly for local development. The image
pre-creates `/run/w2cpay-tls` for UID/GID 101 and Compose mounts a mode-`0700`
tmpfs there, so certificate normalization does not require a root process or a
writable image filesystem.

## Runtime database credential rotation

Nine LOGIN principals are provisioned in total. The API, Auth, Worker,
Watcher, Rate Ingestor, Matcher, read-only, and backup principals form the
eight-principal operational rotation bundle; the bootstrap CLI principal remains separate. Rotate the eight
bundled password/DSN pairs as one maintenance cutover:

```sh
export W2CPAY_DB_ROTATE_CONFIRM=ROTATE_RUNTIME_DATABASE_CREDENTIALS
make rotate-db-credentials
unset W2CPAY_DB_ROTATE_CONFIRM
```

The script takes an exclusive lock, creates sixteen mode-`0600` staging files,
stops API/Worker/Watcher/Rate Ingestor/Matcher, changes all eight PostgreSQL passwords in one transaction,
publishes each staged password and matching DSN with a same-filesystem rename,
then force-recreates the five runtime services and waits for health. Any normal
failure automatically reprovisions the old password generation, restores all old
files, and recreates the old services. Backups and any external read-only clients
must reload their credentials after a successful rotation; they are intentionally
not kept compatible with the old password. The Rate Ingestor health check becomes
ready only after its first successful scheduler cycle and a successful database
check; an empty due set can prove scheduler health but does not prove fresh market
evidence exists. Likewise, a cycle in which every Provider attempt fails still
counts as scheduler-successful when every failure is durably completed and no
repository error occurs; monitor Provider failures and observation freshness
separately from the process heartbeat.

The CLI-only bootstrap login is deliberately excluded from the runtime bundle.
It can execute only the permanent one-shot initial-administrator function and
the initial-admin TOTP load/activate functions; it has no direct user, MFA, or
RBAC table access, and the API login cannot call those functions. Store the
bootstrap credential offline after initialization and enrollment, and rotate it
only through a separately audited procedure.

A `SIGKILL` or host power loss cannot run shell traps. If
`deploy/state/runtime-db-credential-rotation.lock` remains, do not start the API,
Worker, Watcher, or Rate Ingestor until recovery is complete. First confirm the PID in the lock
is not running and identify the single `.rotate.<generation>.old` generation. If
no complete `.old` set exists, the database was never switched: retain the live
files, remove only this generation's incomplete `.next` files, then remove the
lock. If a complete `.old` set exists, fail closed to that generation:

```sh
rotation_id=YYYYMMDDTHHMMSSZ-PID
docker compose --env-file .env stop api worker watcher rate-ingestor
env \
  W2CPAY_DATABASE_API_PASSWORD_FILE="./deploy/secrets/database_api_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_AUTH_PASSWORD_FILE="./deploy/secrets/database_auth_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_WORKER_PASSWORD_FILE="./deploy/secrets/database_worker_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_WATCHER_PASSWORD_FILE="./deploy/secrets/database_watcher_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE="./deploy/secrets/database_rate_ingestor_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_READONLY_PASSWORD_FILE="./deploy/secrets/database_readonly_password.rotate.${rotation_id}.old" \
  W2CPAY_DATABASE_BACKUP_PASSWORD_FILE="./deploy/secrets/database_backup_password.rotate.${rotation_id}.old" \
  docker compose --env-file .env run --rm --no-deps provision-runtime-logins
for role in api auth worker watcher rate_ingestor readonly backup; do
  install -m 0600 "deploy/secrets/database_${role}_password.rotate.${rotation_id}.old" \
    "deploy/secrets/database_${role}_password"
  install -m 0600 "deploy/secrets/database_${role}_url.rotate.${rotation_id}.old" \
    "deploy/secrets/database_${role}_url"
done
docker compose --env-file .env up -d --no-deps --force-recreate api worker watcher rate-ingestor
docker compose --env-file .env ps api worker watcher rate-ingestor
rm -f deploy/state/runtime-db-credential-rotation.lock/pid
rmdir deploy/state/runtime-db-credential-rotation.lock
```

Keep the `.old`/`.next` files until all four services are healthy and an
operator has verified the selected generation. For customized secret paths,
substitute the paths from `.env`; never mix files from different generation IDs.

## Backup, restore, promotion, update, and rollback

- `make backup` holds an exclusive backup lock, completes ciphertext, signature,
  and checksum in `.partial` files, publishes the two sidecars, and publishes
  the ciphertext last as the commit marker. It then produces a custom-format
  PostgreSQL archive trio. A stale `.w2cpay-backup.lock` after `SIGKILL` or power
  loss must be removed only after confirming its PID is gone; without the final
  `.dump.enc`, any same-timestamp sidecars/partials are incomplete and must not be
  uploaded. The archive includes a
  portable SHA-256 manifest, and an RSA/SHA-256 signature over the ciphertext.
  Restore requires both integrity files and verifies authenticity before
  decryption. Backup credentials are separated from runtime roles.
- `make restore-check FILE=...` first copies the archive, checksum, signature,
  passphrase, and signing public key into a private input snapshot, then verifies
  signature, checksum, passphrase, archive structure, owner metadata, and ACL
  entries without modifying a database. Symlinks and non-regular inputs are
  rejected.
- A restore defaults to an explicitly created empty database:

  ```sh
  docker compose exec postgres createdb -U w2cpay_owner w2cpay_restore_20260728
  export W2CPAY_RESTORE_CONFIRM=RESTORE:w2cpay_restore_20260728
  make restore FILE=/secure/w2cpay.dump.enc TARGET=w2cpay_restore_20260728
  ```

  Restoring the configured primary database additionally requires
  `W2CPAY_RESTORE_ALLOW_PRIMARY=RESTORE_PRIMARY_DATABASE` and refuses to run
  while API, Worker, Watcher, or Rate Ingestor is running. A non-empty target additionally
  requires `W2CPAY_RESTORE_ALLOW_NONEMPTY=RESTORE_NONEMPTY_DATABASE`; this uses
  `pg_restore --clean --if-exists` inside a single transaction. Archives retain
  PostgreSQL object owners and ACLs; restore refuses to start unless the
  `w2cpay_table_owner`, `w2cpay_state_owner`, and all nine capability roles
  (`w2cpay_api`, `w2cpay_auth`, `w2cpay_bootstrap`, `w2cpay_watcher`,
  `w2cpay_worker`, `w2cpay_rate_ingestor`,
  `w2cpay_finality_attestor`, `w2cpay_readonly`, `w2cpay_backup`) already
  exist, and
  verifies critical `SECURITY DEFINER` ownership afterward.
  Verification, decryption, archive listing, and `pg_restore` all consume the
  same private read-only snapshot rather than reopening the caller-controlled
  source paths. This closes the verify/use TOCTOU window if an archive or
  sidecar is replaced after validation. Cleanup checks the snapshot directory's
  device/inode identity and removes only its fixed filenames.
  On a fresh cluster, create the eleven required `NOLOGIN` roles before
  `pg_restore`:

  ```sh
  docker compose exec -T postgres sh -c \
    'psql -v ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname=postgres' \
    < db/bootstrap-cluster-roles.sql
  ```

  The repository shortcut for the same operation is `make cluster-roles`.
  `bootstrap-cluster-roles.sql` creates no LOGIN, password, object ACL, or
  ownership. It treats the two owners, ten capabilities, and nine matching
  existing general LOGIN names as one fixed 21-role managed set. Every
  membership whose granted-role or member endpoint touches that set is removed
  unless it is one of the nine exact safe matching mappings, the non-inheriting
  Watcher-to-Matcher identity bridge, or a v25
  finality-attestor grant to a matching purpose-specific
  `w2cpay_finality_*_login`; every preserved edge requires `ADMIN FALSE`,
  `INHERIT TRUE`, and `SET FALSE`. The bootstrap does not create a finality
  LOGIN. Unsafe database-specific role settings are cleared.

  Restore preflight rejects unsafe existing runtime LOGIN attributes and
  finality-attestor attributes/settings/membership. It also rejects any
  finality-attestor ownership or direct ACL in the exact target database other
  than `CONNECT`, which the following isolation step removes. ACLs in another
  already-migrated database are not disturbed; a dedicated W2C PostgreSQL
  cluster remains recommended. The preflight then
  revokes target-database CONNECT from PUBLIC and every explicit non-superuser
  grantee and terminates active target sessions before `pg_restore`. It then
  enumerates effective CONNECT for every non-superuser role with PostgreSQL's
  privilege evaluator. Any residual path—including inherited membership or
  database-owner privilege—fails closed rather than being treated as isolated.
  After provisioning temporarily restores the nine exact capability CONNECT
  grants, `restore-verify` requires the complete effective CONNECT graph to be
  exactly those nine capabilities plus their nine matching LOGINs, with no
  other non-superuser role. An `EXIT`/`INT`/`TERM` guard re-isolates the target
  and terminates sessions if
  any mandatory verification fails or is interrupted. The guard remains active
  through an exact `public.schema_migrations=28:clean` check, schema smoke, and
  real API/Auth/bootstrap/Worker/Watcher/Rate Ingestor/Matcher LOGIN boundary tests.
  `SQL023` additionally audits the Rate Ingestor capability's complete
  authority graph: the only direct ACLs are current-database `CONNECT`,
  `pricing` `USAGE`, and the three narrow-function `EXECUTE` grants; application
  relation/column/sequence/type/large-object/default ACLs and object ownership
  must be absent, and no other non-extension application routine may be
  effectively executable. The Rate Ingestor login performs a
  transaction-rolled-back claim probe and
  must receive `INVALID_ARGUMENT` from intentionally invalid ingest/complete
  probes; the API login must be denied claim execution. The guard also covers
  `SQL025`, whose read-only v25 capability assertions remain valid on v28, and
  `SQL032`, which performs a read-only audit of retained v27 discovery/finality
  plus the v28 Matcher role graph, exact wrapper ACLs, persisted match evidence,
  Allocation/Invoice/Reservation/Wallet/Compliance bindings, immutable
  History/Outbox graph and official USDT settlement identity. Neither audit
  invokes the destructive fixture suites `SQL029` or `SQL031`. `SQL025` audits schema/ownership, the
  fixed Mainnet checkpoint, two-group quorum, direct-DML denials, and the exact
  Watcher/Attestor function split. It does not create a
  Finality Attestor LOGIN or prove that scanning and matching are operational.
  The separate destructive
  `tests/sql/026_finality_attestor_provisioning_security.sh` covers explicit
  identity provisioning/rotation on a
  disposable clean-v25, clean-v26, clean-v27, or clean-v28 PostgreSQL 16 database with
  `max_prepared_transactions=0`. It covers `pg_shdepend`, every
  `datallowconn=true` cross-database effective CONNECT path (including
  `template1`), committed Phase-F connection/membership fencing and self-alter
  lock containment, Phase-Q capability/identity quiescence,
  capability/proxy-session and managed-LOGIN ownership failure paths,
  independence from the old advisory key, and authoritative A/B-to-A/C
  retirement. Its two exact graph-aware trusted-control fixtures cover
  outgoing B-to-NOLOGIN-CREATEROLE and incoming
  NOLOGIN-CREATEROLE-to-B authority; both reject before Phase F and preserve
  A/B `ACTIVE`/`LOGIN` state plus the injected membership. They are not dynamic
  superuser, database-owner, or capability-object-owner fixtures. The fresh
  PostgreSQL 16.14 `_005` run on 2026-07-31 passed `bash -n`, SQL024, SQL025
  pre, SQL026, and SQL025 post at schema `25/dirty=false`, then verified no
  Finality test sessions/control roles and removed its container, network, and
  anonymous volume. A complete clean-v28 SQL026 run also passed, followed by
  passing SQL025 and SQL032 audits; its test container was removed. Neither
  `SQL025` nor restore invokes it.
  `tests/sql/029_tron_dual_source_discovery_security.sql` is also excluded: it
  persists fixed cohort/Provider/wallet/cursor/transaction/batch/witness/probe
  fixtures and is only for an explicitly disposable clean-v27 PostgreSQL 16
  database via `make test-tron-dual-source-discovery`.
  The restore verifier requires exact clean v28 and runs the non-mutating
  SQL032 Matcher/discovery/finality ownership, ACL and evidence audit; never
  replace it with destructive SQL029 or SQL031.
  The guard also covers final re-isolation. Only after all mandatory checks
  complete is it removed. Every target,
  including the configured primary database, therefore remains deliberately
  isolated after a successful restore; restore never leaves a target
  traffic-ready.
- After migration compatibility, full-address chain rescan, RPO-gap
  reconciliation, orphan handling, and the required human approval are
  complete, explicitly promote the isolated target:

  ```sh
  export W2CPAY_PROMOTE_CONFIRM=PROMOTE:w2cpay_restore_20260728
  export W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED
  make promote-restore TARGET=w2cpay_restore_20260728
  unset W2CPAY_PROMOTE_CONFIRM W2CPAY_RPO_RECONCILED
  ```

  `deploy/scripts/promote-restore.sh` validates the exact target name and both
  confirmation values, starts from a known isolated state, provisions runtime
  LOGINs to open only the nine exact capability CONNECT grants, and reruns the
  complete `restore-verify` suite, including clean-v28, `SQL023` whole-capability
  ACL/ownership/effective-routine auditing, Rate Ingestor/API function-boundary
  probes, the read-only `SQL025` TRON finality capability/schema/quorum audit,
  and the read-only `SQL032` Matcher/retained-discovery capability audit. An
  `EXIT`/`INT`/`TERM` guard re-isolates the
  target and terminates its sessions on any failure or interruption. Only a
  successful promotion keeps the same exact effective CONNECT graph—nine
  capabilities and nine matching LOGINs—open.
  `W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED` is an operator attestation, not an
  automated replacement for chain reconciliation evidence. Promotion does not
  start API, Worker, Watcher, Rate Ingestor, Matcher, or Finality Attestor; application
  startup and traffic switching are separate reviewed actions. Promoting the configured primary additionally
  refuses to run while any of those services is active.
- `make update` records the current application image and builds or pulls the
  next release before entering an administrator-authentication maintenance
  window. It stops every Compose API instance, commits `NOLOGIN` for
  `w2cpay_api_login` and `w2cpay_auth_login`, terminates and verifies removal of
  their existing database backends, then migrates, provisions the exact runtime
  role graph, restarts, and waits for API, Rate Ingestor, and Matcher container
  health. This ordering prevents an old
  login transaction from committing a new Session after a boundary migration's
  invalidation snapshot. If quiescing or migration fails, the API remains
  stopped and the principals may intentionally remain `NOLOGIN`; inspect the
  failure before explicitly provisioning them again. A deployment with API
  replicas outside this Compose project must stop all of them and use the same
  database gate as a reviewed maintenance window. A private, identity-checked
  update lock serializes host-local runs; remove a stale lock only after proving
  that no updater is active.
- `make rollback` requires `W2CPAY_ROLLBACK_CONFIRM=ROLLBACK_APPLICATION_ONLY`.
  It rolls back binaries only and never attempts an unsafe automatic schema
  downgrade, and succeeds only when the rolled-back API, Rate Ingestor, and
  Matcher become healthy. Process health still does not prove fresh rate or
  chain evidence.
  Production traffic must never remain online below migration
  `000028`. The v28 down migration is only for a never-used exact Matcher
  boundary: stop Matcher first; any V28 Allocation, V28 `ALLOCATED`
  transaction, or V28 History/Outbox evidence makes it fail closed with
  SQLSTATE `55000`. The Go migration runner preflights that evidence before
  `golang-migrate` writes a dirty marker, while the SQL guard remains as the
  race/direct-execution backstop. It never deletes payment evidence to make a
  downgrade pass.
  The v27 down migration is only for a never-configured/never-used
  dual-source boundary: stop Watcher first; any cohort/cursor, paired lease,
  dual batch, block/event witness, source-neutral decision, conflict evidence,
  v27 transaction provenance or probe makes it fail closed. It never deletes
  evidence to make a downgrade pass.
  The v26 down migration is only for a never-configured/never-used
  discovery boundary: stop Watcher first; any cursor, discovery batch, or
  transaction carrying v26 discovery provenance makes it fail closed. It never
  deletes chain evidence to make a downgrade pass.
  The v25 down migration is only an unused-boundary compatibility
  operation: it takes exclusive locks and refuses to remove any persisted
  finality configuration, principal, probe, attestation, decision, decision
  evidence, or confirmed transaction/allocation fact. Purpose-specific
  Finality Attestors must be stopped before even attempting it. The historical
  v24 down migration requires every Rate Ingestor stopped but
  deliberately preserves the cluster capability and its one exact safe
  LOGIN→capability mapping. It removes only database-local v24 objects/ACL and
  refuses to delete any Provider, Endpoint, Pair Config, runtime state or
  REGISTERED_PROVIDER observation. It only restores a LEGACY observation that
  this exact upgrade revoked and that has not changed since; only after those
  guards pass can the pre-v24 `observed_at`-based unique constraint be restored.
  The v23/v22 down migrations are only for an isolated empty
  compatibility database and fail closed when financial evidence exists; they
  are not a production rollback path. Before any reviewed `000021` down, stop
  every Worker replica as well as Merchant API/Admin traffic; otherwise a live
  scheduler can race removal
  of its function. Dropping `000021` first removes Merchant credential lookup, Nonce
  consume and Worker purge while preserving Nonce rows, canonical constraints,
  runtime direct-DML denials and API Secret read denial. Dropping `000020` next disables API Key create/revoke, removes
  their public wrappers and startup KEK-version preflight, invalidates matching
  active grants/pending challenges, and retains API Key rows plus encrypted
  material, constraints, Audit/idempotency/snapshot and issuance evidence.
  It never restores direct API Key DML or Secret reads. Dropping `000019` next
  disables the four v19 mutation actions,
  removes their public wrappers and internal helper, invalidates matching
  active grants/pending challenges, and retains Tenant rows plus
  Audit/idempotency/snapshot evidence and the v18 immutable create replay
  boundary; Admin/API traffic must be stopped.
  The v24→v23→v24, v23→v22→v23 and v22→v21→v22 checks are isolated empty-database
  compatibility tests, not authorization to delete live payment/rate evidence.
  The v21 down migration deliberately retains Nonce evidence and denials. The
  historical v20→v19→v20 loop remains a lower-boundary
  compatibility check; the v20 down migration deliberately retains all v20
  evidence and encrypted rows. The v19 down migration deliberately retains v18 command
  receipts, immutable response snapshots and create-v2 wrappers. The v18 down
  migration retains
  `infra.admin_command_idempotency` receipts and Audit evidence whose foreign
  keys reference Step-up grants. Therefore operators must not continue down
  through `000016`; its Step-up-grant table removal is intentionally blocked by
  that retained evidence. Never bypass this boundary with `CASCADE` or ad-hoc
  constraint deletion.
  A deeper downgrade first requires an independently reviewed evidence archive
  and a dedicated retirement migration that preserves or explicitly transforms
  the receipt/Audit chain, followed by clean-database and restore rehearsal for
  the exact target release. Historical down-migration descriptions are not
  authorization to execute that sequence.
  If an explicitly reviewed schema downgrade is unavoidable, stop API/admin
  login traffic and deprovision runtime LOGINs first. The current provisioner
  supports the general runtime graph through v28, including the dedicated Auth,
  Rate Ingestor, and Matcher roles, but deliberately does not create purpose-specific
  Finality Attestor LOGINs. Those identities require the separate operator-run
  provisioner and existing independent ACTIVE Provider Groups; even then, no
  Attestor container is created or started. The separate identity provisioner
  accepts only exact clean-v25/clean-v26/clean-v27/clean-v28 and still requires explicit audited
  execution plus the destructive SQL026 regression for that target version.
  Normal deployment and restore promotion require the current release's clean
  v28 schema and the non-destructive `SQL032` capability audit. The separate
  Finality Attestor identity provisioner has passed its full clean-v28 SQL026
  destructive regression plus post-provision SQL025/SQL032 audits; it remains
  an explicit operator action and is never part of restore or Compose startup.
  Historical lower-version loops are security regression
  checks only; v11–v19 require the reviewed evidence-retirement process above and remain
  isolated downgrade-compatibility targets, not directly supported transitions.
  It must not be used below `000011`; only the provisioner shipped with the
  exact older release is compatible. The normal `make rollback` path never
  performs this schema downgrade.

Copy each encrypted backup, `.sha256`, and `.sig` file to immutable,
independently controlled object storage. Preserve the corresponding signing
public key through a separate trusted channel; keep the signing private key and
encryption passphrase in the secret manager. Object-storage credentials are
intentionally not accepted through plain Compose environment variables.
