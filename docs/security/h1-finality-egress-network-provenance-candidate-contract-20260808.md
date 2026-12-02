# H1 Stage 2d2 egress network-provenance candidate contract

Date: 2026-08-08. Status: frozen candidate, not production admission.

## 1. Scope and non-authority

Stage 2d2 consumes one canonical Stage 2c runtime receipt and its canonical
Stage 2d1 live-egress receipt. It independently verifies the current routing,
RPKI origin authorization and RDAP network ownership of both observed egress
host prefixes.

It does not authorize payment, blockchain finality, webhook, settlement,
database import, outbound effects, migration, Compose activation, credential
enrollment or automatic recovery. `ReleaseSchemaMax` remains 54 and H1 remains
open.

## 2. Required inputs

The verifier consumes exactly:

- canonical Stage 2c runtime receipt;
- canonical Stage 2d1 live-egress receipt;
- a canonical, validity-bounded observer-independence manifest and its pinned
  SHA-256 digest;
- a pinned RIPEstat HTTPS origin and response;
- a pinned RouteViews observation origin and response;
- a pinned Routinator HTTPS origin, build/TAL/SPKI identity and synchronized
  status;
- pinned IANA RDAP IPv4 and IPv6 bootstrap digests;
- current RDAP responses reached only through the pinned bootstrap mapping;
- a pinned verifier-build SHA-256.

Stage 2d1 must bind the exact Stage 2c receipt and both exact Stage 2c source
digests. Both receipts must be canonical, self-hash valid and retain more than
30 seconds at verification.

## 3. Per-source verification

For each A/B egress host prefix, Stage 2d2 requires:

- the Stage 2c and Stage 2d1 peer prefix to match exactly;
- RIPEstat to return one unambiguous current covering route and origin ASN;
- RouteViews to return at least three reporting peers across at least two
  collectors, with one unambiguous origin ASN;
- RIPEstat and RouteViews to agree on the origin ASN and covering route;
- Routinator to report `valid` for that exact route/origin pair;
- RDAP to be selected through the pinned IANA bootstrap and to return a range
  containing the observed host address;
- the normalized RDAP owner identity to equal Stage 2c
  `egress_network_owner_id`;
- the independently observed origin ASN to equal Stage 2c
  `egress_origin_asn`;
- A and B to use different host addresses, routed prefixes, origin ASNs and
  normalized network-owner identities.

An empty, ambiguous, default route, AS0, private/reserved prefix, RPKI
`invalid`/`not-found`, stale observation, partial peer result, HTML scrape,
redirect outside the pinned origin, bootstrap drift or disagreement fails
closed.

## 4. Time, pagination and transport

Every provider response has a bounded connection/read timeout, bounded body,
bounded pagination and explicit content-type check. Redirects are disabled.
HTTPS hostnames are pinned and resolved addresses are checked against the
public-address policy after every resolution.

RIPEstat, RouteViews, Routinator synchronization, Routinator validation and
RDAP observations must be no older than five minutes and no more than two
minutes in the future. The derived receipt lifetime is at most two minutes and
cannot exceed any predecessor or observation validity window.

## 5. Independence boundary

RIPEstat and RouteViews are separate routing observation systems. Routinator
uses an independently pinned RPKI validation instance. RDAP establishes
registry allocation, not route control, and cannot replace either routing
observer.

Two endpoints, regions or API keys under one routing observation backend do
not count as two observers. Provider implementation/build/control identity is
recorded where available. Any shared control identity that contradicts the
pinned independence manifest fails closed.

## 6. Canonical receipt

Schema: `w2cpay.finality-egress-network-provenance-receipt.v1`.

The receipt binds:

- Stage 2c and Stage 2d1 receipt/source digests;
- the exact observer-independence manifest SHA-256 digest;
- both exact egress host prefixes;
- per-source routed prefix, agreed origin ASN and normalized network owner;
- RIPEstat, RouteViews peer-set, Routinator sync/validation and RDAP evidence
  digests;
- IANA bootstrap, Routinator build/TAL/SPKI and verifier-build digests;
- observation window and domain-separated source/receipt self digests.

It contains no `status`, `verified`, `production_admitted`,
`payment_authorized`, `settlement_authorized`, `finality_vote` or generic
independence Boolean.

## 7. Stable failure classes

| Exit | Class |
|---:|---|
| 80 | `EGRESS_NETWORK_PREDECESSOR_INVALID` |
| 81 | `EGRESS_NETWORK_RIPESTAT_INVALID` |
| 82 | `EGRESS_NETWORK_ROUTEVIEWS_INVALID` |
| 83 | `EGRESS_NETWORK_ROUTE_AMBIGUOUS` |
| 84 | `EGRESS_NETWORK_RPKI_INVALID` |
| 85 | `EGRESS_NETWORK_RDAP_INVALID` |
| 86 | `EGRESS_NETWORK_DISAGREEMENT` |
| 87 | `EGRESS_NETWORK_CONTROL_COLLISION` |
| 88 | `EGRESS_NETWORK_TIME_INVALID` |
| 89 | `EGRESS_NETWORK_TRUST_PIN_INVALID` |
| 90 | `EGRESS_NETWORK_INTERNAL_UNAVAILABLE` |

Errors expose only class and stable reason code. They never echo URLs,
responses, addresses beyond already-public receipt fields, credentials,
headers, paths or transport metadata.

## 8. Required candidate tests

Tests cover valid IPv4 and IPv6; canonical round trip; all stable exits;
RIPEstat/RouteViews route or ASN disagreement; insufficient peers or
collectors; AS0/default/ambiguous routes; RPKI invalid/not-found; stale/future
sync and observations; RDAP bootstrap drift, range mismatch and owner mismatch;
reserved, IPv4-mapped and non-canonical addresses; A/B route/ASN/owner
collision; predecessor/source swap; pagination/body/redirect limits;
manifest canonicalization, validity, identity-dimension collision and pin
tampering; cancellation; panic; CLI short write; race; static production
isolation; and zero Docker residue.

## 9. Remaining blockers

Stage 2d2 does not provide protected production trust-root distribution,
durable replay storage, authenticated receipt import, atomic database fencing,
continuous re-attestation, emergency revocation or payment admission. The H1
finding remains open until the entire reviewed chain is independently deployed,
operationally separated and wired through a fail-closed production admission
boundary.
