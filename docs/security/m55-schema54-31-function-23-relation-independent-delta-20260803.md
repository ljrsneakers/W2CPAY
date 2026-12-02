# M55 Schema54 31-function / 23-relation independent delta review

Date: 2026-08-03  
Status: **candidate evidence PASS; do not freeze**  
Scope: read-only review and one real disposable runner execution. No candidate
SQL, runner, migration, inventory or audit document was modified.

## Exact reviewed bytes

| Artifact | SHA-256 |
|---|---|
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `2FF69CEC4C3E832EE6FB92FA02C3A22797529C53605C2F0D8088898A6EFCD9F6` |
| `tests/deploy/run_m55_schema54_legacy_manifest.ps1` | `69261B3868D8F3A73419A2C9F7A891447320B21F8729C3EE80A817EFF0606C6C` |
| upgrade compatibility audit | `81C8DDE7874E435A815C5C3AFE3DA4512B62738DB6E62918AC1695EC3BC6A2F2` |
| M29 trigger dependency inventory | `E9D5492C02CF50F2CC0218AA9D2EE39A48CF5D6B91EA79D7B82D3F3FC41B2985` |

These are reviewed candidate identifiers, not approved constants.

## Static closure delta

SQL086 now lists 31 application/helper function names and 23 relations. The
delta is the M45 trigger function
`chain.guard_contained_paid_outbox_v1()` plus:

* `chain.chain_activation_impacted_invoices_v1`;
* `chain.chain_activation_impact_assessments_v1`.

`infra.outbox_events` was already present. Its relation document records both
M45 user-trigger bindings, including enabled state, trigger definition,
trigger-function owner and full function definition:

* row trigger `contained_paid_outbox_fence`;
* statement trigger `contained_paid_outbox_no_truncate`.

The function is also a direct function manifest member, so its identity,
owner/language/security attributes, cost/rows/config, result, full definition
and expanded ACL are independently bound. The two relations used by its body
are full relation manifest members. This is the correct direct M45 leaf closure
for the reviewed function body.

SQL086 retains the fail-closed pgcrypto guard: exactly one extension; exact
extension membership for `digest(bytea,text)`, `digest(text,text)` and
`gen_random_bytes(integer)`; rejection of any additional extension-owned
overload under those names.

Minor documentation defect: SQL086 line 133 still says the explicit closure was
reviewed from migrations 000029 and 000034, omitting migration 000045. The
inventory and audit correctly describe M45. This stale SQL comment does not
change the digest but should be corrected before treating the artifact as final.

## Mutation and restoration evidence

The runner performs and verifies these relevant mutations:

1. detaches `public.digest(bytea,text)` from pgcrypto, requires SQL086 nonzero,
   restores membership and requires all four digest rows to equal baseline;
2. disables `contained_paid_outbox_fence`, requires the explicit digest to
   change, then restores it;
3. changes `chain.guard_contained_paid_outbox_v1()` cost, requires the explicit
   digest to change, then restores it;
4. retains the M34 trigger and M29 helper metadata mutations and final baseline
   equality checks.

The `finally` path tracks an outstanding M45 cost mutation, row-trigger disable
and pgcrypto membership detach and attempts restoration before destroying the
database. Destruction is the ultimate isolation boundary; the restoration flags
also make intermediate failure diagnostics safer.

Coverage is representative, not complete. In particular, the
`contained_paid_outbox_no_truncate` binding and the two new relation ABIs do not
each have their own mutation. This remains part of the required full per-member
matrix and prevents freezing.

## Real execution

One fresh PostgreSQL 16.14 run completed with exit code zero. It applied exactly
migrations 001..054 to clean Schema54, ran SQL076/077/079/086, repeated SQL086,
ran all negative mutations and restored the baseline.

Observed values:

* `M29_M34_EXPLICIT_V1 = 6dfd55f0105d624f300ab061c24df8151cbebcd8109f3ebe32e5bc7f11c2826d`;
* `AUTH_CLOSURE_V1 = 19425ee6fce3fb33400e76019d56f81b178f0bf8cf1d8d945eb35922b826e599`;
* migration collection 001..054 =
  `5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`;
* resource suffix: `a7a7b6071094`.

Independent post-run inspection found no container, network, volume, image or
host temp artifact containing that suffix. Repository inspection found zero
files matching `migrations/000055*`.

## Trust runner boundary

The runner no longer writes a DSN, password or environment file on the host. It
uses no password and starts the disposable PostgreSQL fixture with
`POSTGRES_HOST_AUTH_METHOD=trust`. The migration DSN is password-free. The
Docker command publishes no port, creates a fresh random network/database/data
volume, and destroys named resources in `finally`. For this legacy catalog
manifest runner, which is not an authentication or TLS test, this is preferable
to crash-persistent host credentials.

The network is a normal random bridge, not a Docker `--internal` network. Thus
the banner's word “isolated” means unpublished and uniquely named, not network
namespace isolation from every locally privileged Docker client. Any principal
able to control the Docker daemon is already highly privileged, but the claim
should remain narrow. Using `docker network create --internal` and asserting no
published ports would make the property executable rather than implicit.

This trust-mode result provides no SCRAM or TLS evidence and must never be used
as such. Those properties belong to the separate three-pool startup TLS runner.

## Remaining blockers

1. No exhaustive matrix mutates every one of 31 functions, 23 relations, every
   trigger binding, pgcrypto field and authorization-closure member.
2. The M45 `no_truncate` trigger and both newly added relations lack dedicated
   mutation cases.
3. Candidate hashes are emitted and compared for restoration, but no external,
   independently approved constants authorize a future overlay.
4. SQL086's closure-source comment is stale and excludes M45 textually.
5. No migration `000055` or production overlay exists; none is authorized by
   this evidence.
6. The broader M55 startup, runner secret lifecycle and production wiring gates
   remain separate blockers.

## Decision

The M45 31/23 delta, pgcrypto guard, implemented mutations and normal-success
cleanup pass for the exact bytes above. The expected explicit digest
`6dfd55...c2826d` was reproduced and Schema55 was absent. This clears the known
M45 direct-closure delta for continued evidence work only. It does not freeze
the Schema54 baseline or authorize `000055`.
