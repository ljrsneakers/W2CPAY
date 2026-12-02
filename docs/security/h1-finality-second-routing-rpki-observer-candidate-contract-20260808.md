# H1 second routing and RPKI observer candidate contract

Status: **frozen isolated Stage 2b1b candidate contract only**.

Date: 2026-08-08

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54. This contract authorizes no migration, receipt
import, finality vote, payment transition, outbound effect, production
credential, Compose service, or provider activation.

Normative inputs are the canonical Stage 1 bundle and canonical Stage 2b1
RIPEstat receipt. Stage 2b1b adds a second observation; it does not replace or
weaken any existing verifier.

## 1. Independent observer boundary

Policy V1 uses two separately operated paths:

- BGP RIB observation: University of Oregon RouteViews API, fixed origin
  `https://api.routeviews.org`, endpoint `/prefix/{host-prefix}`;
- RPKI origin validation: a separately administered NLnet Labs Routinator
  instance, endpoint `/api/v1/validity/{asn}/{prefix}`.

The RouteViews API documents that `/prefix` returns matching RIB prefixes,
origin ASN, reporting peers, collectors, AS paths, timestamps and RPKI state.
This candidate ignores RouteViews' RPKI state and obtains RPKI validity from
the independent Routinator path. Routinator documents its HTTP validity API.

Primary references:

- https://api.routeviews.org/docs/
- https://routinator.docs.nlnetlabs.nl/en/v0.15.2/api-endpoints.html
- https://bgpstream.caida.org/docs/overview/data-access

CAIDA documents RouteViews and RIPE RIS as distinct public data providers.
This supports observer separation, but does not prove that every collector,
transit path, DNS resolver, CA, or RPKI repository is independent.

## 2. Exact observation policy

For every Stage 2b1 host prefix, the verifier requires:

1. an exact RouteViews request for the canonical host prefix;
2. the longest covering announced prefix that contains the host address;
3. exactly one accepted origin ASN for that longest prefix;
4. at least three fresh reporting peers from at least two RouteViews
   collectors;
5. no conflicting origin ASN at the same longest prefix length;
6. every retained peer timestamp within 15 minutes before verifier time and
   no more than two minutes in the future;
7. the RouteViews prefix and origin ASN exactly equal the Stage 2b1 claim;
8. an independent Routinator result of `valid` for that exact ASN/prefix;
9. Routinator synchronization and health evidence fresh within five minutes;
10. agreement between RIPEstat Stage 2b1 and Stage 2b1b on prefix and origin.

`not-found`, `unknown`, `invalid`, stale, ambiguous, empty, partial,
unexpected redirect, pagination, response truncation or disagreement fails
closed. AS sets, AS confederations, malformed paths and private/reserved ASNs
are rejected.

## 3. Network and parser boundary

The RouteViews client uses a fixed HTTPS origin, no proxy, no redirect,
public-IP DNS validation, verified remote peer IP, TLS 1.2+, SNI, bounded body,
bounded headers, connection/read timeout and strict duplicate/unknown JSON
member rejection. It never follows response-provided URLs.

The Routinator endpoint is deployment-pinned, not evidence-controlled. Policy
V1 permits only HTTPS with a pinned SPKI, or loopback HTTPS/mTLS from the
isolated verifier namespace. Public, private, link-local, metadata, Unix
socket and arbitrary merchant URLs are not accepted merely because they are
supplied by flags. Redirects are disabled and response bodies are bounded.

No API response body, AS path, peer address, URL, certificate, prefix or
internal parser error is emitted on failure.

## 4. Canonical receipt

Schema: `w2cpay.finality-second-routing-rpki-receipt.v1`.

The receipt binds:

- Policy V1, Stage 1 bundle digest and Stage 2b1 receipt digest;
- Stage 1 nonce and exact A/B endpoint IDs;
- RouteViews fixed origin and response-evidence SHA-256;
- selected prefix, origin ASN, reporting-peer count and collector count;
- sorted collector IDs and a digest of canonical retained peer observations;
- Routinator instance ID, build/version pin, TAL-set digest, synchronization
  digest, response-evidence digest and `valid` result;
- per-source digest, observation window, verifier-build digest;
- `routing_observers_agree=true` and a domain-separated receipt digest.

It contains no `status`, `production_admitted`, `payment_authorized`,
`settlement_authorized` or generic independence Boolean. Receipt lifetime is
at most five minutes and retains more than 30 seconds.

## 5. Stable failure classes

| Exit | Class |
|---|---|
| 50 | `STAGE2B1_INPUT_INVALID` |
| 51 | `ROUTEVIEWS_OBSERVATION_INVALID` |
| 52 | `ROUTEVIEWS_ORIGIN_AMBIGUOUS` |
| 53 | `ROUTINATOR_VALIDATION_INVALID` |
| 54 | `ROUTING_OBSERVER_DISAGREEMENT` |
| 55 | `SECOND_OBSERVER_TIME_INVALID` |
| 56 | `SECOND_OBSERVER_TRUST_PIN_INVALID` |
| 57 | `SECOND_OBSERVER_INTERNAL_UNAVAILABLE` |

Failure keeps stdout empty and emits one bounded non-secret JSON line to
stderr.

## 6. Required tests

Tests cover longest-prefix selection; exact origin agreement; same-length
origin ambiguity; insufficient peers/collectors; duplicate peer; stale and
future timestamp; private ASN; AS set/confederation; `valid`, `invalid`,
`not-found` and unknown RPKI result; stale Routinator sync; TAL/build/SPKI pin
drift; DNS rebinding; redirect; proxy bypass; oversized/duplicate/unknown JSON;
IPv4/IPv6; Stage 1/2b1 drift; receipt tamper; cancellation; panic; CLI short
write; race and zero Docker residue.

Static checks enforce Schema54, no migration 56+, no database/payment/outbox
dependency and no production Compose wiring.

## 7. Remaining limitations

RouteViews and RIPEstat may still share upstream peers, Internet transit, RPKI
repositories or compromised routing state. A self-hosted Routinator validates
cryptographic ROAs but its host, clock, TALs, repository synchronization and
software supply chain remain trust roots. Route-origin agreement does not
prove legal ownership, cloud-account control, backend execution or transaction
finality.

Stage 2b1b therefore reduces one common-mode observer risk only. It does not
close H1 or authorize automatic settlement.
