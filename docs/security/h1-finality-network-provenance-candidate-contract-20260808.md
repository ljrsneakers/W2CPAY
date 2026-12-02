# H1 finality network provenance verifier candidate contract

Status: **frozen isolated Stage 2b1 candidate contract only**.

Date: 2026-08-08

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54. This contract authorizes no migration, database
receipt import, finality vote, payment transition, outbound effect, provider
activation, or deployment change.

Normative predecessors:

- `h1-finality-activation-fence-acceptance-contract-20260804.md`;
- `h1-finality-external-verifier-candidate-contract-20260804.md`;
- `h1-finality-live-dns-tls-candidate-contract-20260808.md`.

External protocol references:

- RIPE NCC Prefix Overview 1.3:
  `https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview`;
- RIPE NCC RPKI Validation 0.3:
  `https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation`;
- IANA RDAP bootstrap registries:
  `https://data.iana.org/rdap/ipv4.json` and
  `https://data.iana.org/rdap/ipv6.json`;
- RFC 9224 RDAP bootstrap and RFC 9082/9083 RDAP query/response rules.

## 1. Narrow Stage 2b1 scope

The candidate may perform only this sequence:

1. parse and fully revalidate one exact canonical Stage 2a receipt;
2. for every exact `/32` or `/128` address in that receipt, query the compiled
   RIPEstat Prefix Overview endpoint;
3. require the address to be announced by exactly one origin ASN and reject
   multi-origin, unannounced, filtered, truncated, ambiguous, stale, or
   less-specific-only results whose covering prefix does not contain the exact
   live address;
4. query the compiled RIPEstat RPKI Validation endpoint for that exact
   origin/prefix pair and require the result to be exactly `valid`;
5. select a registration service from the applicable compiled IANA IPv4/IPv6
   RDAP bootstrap snapshot and query the exact address through that RIR RDAP
   service;
6. require one bounded IP Network object whose start/end range contains the
   exact address and derive a canonical network-owner identifier;
7. require every address of one source to produce the same origin ASN and the
   same network-owner identifier;
8. require those live values to equal the signed Stage 1 `origin_asn` and
   `network_owner_id` embedded in the Stage 2a-bound bundle;
9. reject any A/B origin-ASN, routed-prefix, RDAP range, or canonical
   network-owner collision;
10. emit a self-hashed, short-lived network-provenance receipt bound to the
    exact Stage 1 bundle and Stage 2a receipt digests.

This work package does **not** validate legal entity, cloud tenant, billing,
credential administrator, backend implementation/deployment, collector host,
release image, database session user, egress identity, or recent chain
attestation. It cannot close H1.

## 2. Compiled observation policy

Policy V1 has one BGP/RPKI observation operator: RIPE NCC RIPEstat at the exact
origin `https://stat.ripe.net`, using only:

- `/data/prefix-overview/data.json`;
- `/data/rpki-validation/data.json`.

The candidate supplies no API key and permits no caller-selected hostname,
base URL, proxy, redirect, query endpoint, ASN, or prefix. The address input is
derived only from the validated Stage 2a receipt. TLS 1.2+, platform roots,
bounded connect/read timeouts, maximum response size, `application/json`, and
no redirects are mandatory.

RIPEstat is one observation operator. A successful result is **not** proof of
two independent routing observers or ownership of the ASN. This limitation is
recorded in the receipt and remains a production blocker.

## 3. Prefix Overview rules

The request uses the exact live address as `resource` and a compiled minimum
visibility policy. The response must be canonicalized into:

- query address;
- returned routed prefix;
- exactly one unsigned 32-bit public origin ASN;
- ASN holder text digest;
- RIPEstat query time and evidence-body digest.

RIPEstat observation timestamps accept only RFC3339-with-zone or the service's
observed fixed microsecond form `YYYY-MM-DDTHH:MM:SS.ffffff`; the latter is
interpreted as UTC. No local timezone inference is permitted.

The candidate rejects HTTP errors, non-JSON, duplicate JSON members, unknown
members in security-relevant objects, multiple ASNs, ASN 0, private/reserved
ASNs, `announced != true`, filtered results, truncated related data, an invalid
or non-containing prefix, a future query time, or evidence older than the
contract freshness window.

All addresses within one source must resolve to the same origin ASN. A/B ASN
equality fails even if hostnames, API products, prefixes, credentials, or
Provider Group IDs differ.

## 4. RPKI rules

The request binds the exact returned routed prefix and the exact origin ASN.
Only lowercase status `valid` is accepted. `unknown`, `invalid_asn`,
`invalid_length`, missing state, mismatched echoed resource/prefix, malformed
data, stale data, or service failure fail closed.

RPKI validation establishes only that the observed route-origin/prefix pair is
covered by a valid ROA according to RIPE NCC's validator. It does not establish
the legal, cloud, billing, credential, backend, or collector controller.

## 5. RDAP bootstrap and owner identity

Policy V1 embeds reviewed SHA-256 pins for exact IANA `ipv4.json` and
`ipv6.json` bootstrap snapshots. A policy update is required when either
snapshot changes. Runtime download of a different bootstrap document is not
accepted merely because IANA serves it.

The frozen 2026-08-08 byte pins are:

- IPv4, 5629 bytes:
  `f6ad30d1ebbd16fed6121e1eb54ae7db86edbf5e425345a040aa7893b0447d78`;
- IPv6, 1476 bytes:
  `3292eb71787b903f7a6798ff31f7f2239fb61ce346be142a3719ffa26deaf080`.

Bootstrap selection uses longest matching registered prefix. Only an HTTPS
service URL from the pinned snapshot is used. The client appends the exact
address using RFC 9082 `/ip/{address}` semantics and never follows response
links, entity links, remarks links, notices links, redirects, or alternate
services.

An entry may contain the registry's HTTPS URL plus its legacy HTTP equivalent;
the HTTP URL is never used. Zero or more than one HTTPS candidate is ambiguous
and fails closed.

Before connecting, every resolved RDAP service address is checked by the same
public-address policy used by Stage 1; after dialing, the remote IP is checked
again. Local, private, reserved, metadata, link-local, mapped, or rebinding
results fail closed.

The accepted IP Network object must contain:

- `objectClassName == "ip network"`;
- one nonempty bounded `handle`;
- valid `startAddress` and `endAddress` of the same family;
- a range containing the exact queried address;
- a bounded lowercase-normalizable `name`, `type`, and country when present;
- the response body's SHA-256 and selected RIR service-host identity.

Policy V1 derives:

`network_owner_id = "rir:" + lower(rir_service_host) + ":" + lower(handle)`

The value must match the signed Stage 1 claim exactly. All addresses within one
source must produce the same derived owner. A/B owner equality or overlapping
RDAP ranges fails.

Registration data identifies the registry object, not necessarily the current
beneficial owner or operational controller. That distinction remains explicit.

## 6. Receipt ABI and freshness

The exact schema is
`w2cpay.finality-network-provenance-receipt.v1`. It binds:

- Policy V1, Stage 1 bundle digest, Stage 2a receipt digest and nonce;
- compiled observation operator and pinned bootstrap digests;
- for A/B: endpoint identity, hostname, exact live IPs, origin ASN,
  canonical owner ID, routed prefixes, RPKI states, RDAP ranges, query times,
  evidence-body digests, and a source digest;
- verifier-build digest, observation time, validity interval, explicit
  single-routing-observer limitation marker, and a domain-separated receipt
  digest.

The lifetime is at most five minutes and must retain strictly more than 30
seconds. The receipt has no `status`, `production_admitted`,
`independence_proven`, `payment_authorized`, or settlement Boolean. Its
self-hash provides integrity only, not process-origin authentication.

## 7. Stable failure classes

| Exit | Class |
|---|---|
| 30 | `STAGE2A_RECEIPT_INVALID` |
| 31 | `BGP_ORIGIN_INVALID` |
| 32 | `RPKI_INVALID` |
| 33 | `RDAP_REGISTRATION_INVALID` |
| 34 | `NETWORK_PROVENANCE_MISMATCH` |
| 35 | `NETWORK_CONTROL_COLLISION` |
| 36 | `NETWORK_TIME_INVALID` |
| 37 | `NETWORK_INTERNAL_UNAVAILABLE` |

Failure keeps stdout empty and emits one bounded non-secret JSON line to
stderr. Underlying URLs, addresses, ASN/owner claims, response bodies,
certificates, paths, environment, proxy values, and parser/network errors are
not emitted.

## 8. Required tests

Tests cover exact Stage 2a binding; positive IPv4 and IPv6; unannounced,
multi-origin, filtered, stale, mismatched and malformed Prefix Overview;
unknown/invalid/mismatched RPKI; bootstrap pin and longest-prefix selection;
unsafe RDAP URL/DNS/rebinding/redirect; malformed or non-containing RDAP
ranges; signed/live ASN and owner drift; within-source inconsistency; A/B ASN,
prefix, RDAP range and owner collision; cancellation, panic, timeout,
canonical ordering, receipt digest tamper, bounded CLI output and short write.

All automated tests use injected clients with external network disabled. The
managed Docker runner uses exact ownership labels, finally cleanup, and zero
residue. It also asserts Schema54, no migration 56+, no production import, no
Compose service, and no payment/database/outbox dependency.

## 9. Remaining blockers

Even a passing Stage 2b1 leaves absent:

- a second independent BGP/RPKI observation operator;
- proof of legal/entity, cloud/account, billing and credential controllers;
- live backend implementation, deployment and cluster identity;
- collector host/controller/release/image and egress proof;
- protected runner/root/clock/bootstrap/build pins;
- receipt origin authentication and durable nonce/replay journal;
- live DSN session, manifest, credential and recent-attestation matching;
- atomic Stage 3 database import, revocation fence and outbound admission.

Therefore H1 remains open and automatic settlement remains closed.
