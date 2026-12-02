# H1 remote anchor witness client candidate contract

Date: 2026-08-08. Status: frozen isolated client, not production admission.

## Endpoint and network boundary

The client accepts one fixed HTTPS origin with no userinfo, query, fragment or
base path. The configured lowercase DNS hostname must be canonical and match
the TLS ServerName. Redirects, environment proxies, response compression,
connection reuse and implicit HTTP/2 are disabled.

The V1 candidate intentionally resolves only IPv4. Every returned address must
be public; if any answer is private, loopback, link-local, shared-address,
benchmark, documentation, multicast or reserved space, the entire resolution
fails. The client dials the deterministically sorted validated IP while TLS
continues to authenticate the fixed hostname. IPv6 is fail-closed until an
allocation-registry policy is separately frozen.

## TLS identity

TLS 1.3 is mandatory. Standard chain and hostname validation uses an explicitly
provided CA pool. A client certificate/private key is mandatory for mutual TLS.
The leaf server certificate must additionally match an exact lowercase
SHA-256 pin of its SubjectPublicKeyInfo. Empty peer chains or pin mismatch fail
closed.

## HTTP protocol

Fixed methods and paths:

- `GET /v1/checkpoint/latest`
- `POST /v1/prepare`
- `POST /v1/finalize`

Requests and responses are exact canonical JSON, reject unknown/trailing or
non-canonical bytes, and are limited to 256 KiB. Embedded evidence must itself
be a canonical JSON object and match its declared SHA-256. Responses require
HTTP 200, JSON media type, status `OK` and the exact request ID.

Canonical schemas:

- `w2cpay.finality-anchor-client-request.v1`
- `w2cpay.finality-anchor-client-response.v1`

Mutating requests bind an idempotency key, expected checkpoint SHA-256 and exact
evidence digest. The client performs one network attempt only. It does not
blindly retry an ambiguous prepare/finalize result; the orchestrator must query
latest checkpoint/pending evidence and reconcile before reusing the same
idempotency key.

## Limits and remaining work

Timeout is mandatory and restricted to 1-30 seconds; TLS and response-header
phases have additional five-second bounds. Response bodies are bounded.

Unit/race tests exercise canonical protocol handling, public/private DNS
decisions, deterministic dialing, TLS SPKI verification and redirect rejection.
An in-process TCP listener additionally performs real TLS 1.3 mutual
authentication while a controlled Dialer maps a validated simulated public IP
to the listener. It proves valid client/server chains succeed and rejects wrong
server SPKI, an independently rooted client certificate, DNS rebinding to a
private address and HTTP redirects.

The remote CAS state machine, ambiguous-result recovery runner, certificate
rotation ceremony and independent witness deployment remain open. The client
is absent from production paths and H1 remains open.
