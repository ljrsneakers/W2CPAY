# H1 finality live DNS/TLS verifier candidate contract

Status: **frozen isolated Stage 2a candidate contract only**.

Date: 2026-08-08

Normative inputs:

- `h1-finality-activation-fence-acceptance-contract-20260804.md`;
- `h1-finality-external-verifier-candidate-contract-20260804.md`;
- Stage 1 Policy V1 canonical bundle, detached signatures and trust store.

`H1_STATUS` remains `OPEN`. Production remains Schema54 and
`ReleaseSchemaMax` remains 54. This contract authorizes no migration, database
receipt import, finality vote, payment transition, outbox event or deployment.

## 1. Narrow Stage 2a scope

The executable candidate may do only this sequence:

1. rerun Stage 1 verification in the same one-shot process;
2. resolve each exact signed provider hostname through two compiled,
   independently operated DNS-over-TLS resolver profiles;
3. require complete A/AAAA/CNAME results from both resolver operators to agree;
4. require the live canonical CNAME chain and public `/32` or `/128` address
   set to equal the signed Stage 1 claims exactly;
5. connect directly to every agreed address on TCP 443 while retaining the
   original hostname as TLS SNI and certificate-verification name;
6. require TLS 1.2 or newer, the platform trust store and hostname validation;
7. bind the remote IP, leaf certificate digest, leaf SPKI digest, negotiated
   TLS version and ALPN into a short-lived live receipt;
8. reject any A/B overlap in live CNAME nodes, IPs, leaf certificate digest or
   leaf SPKI digest.

It does not call TRON RPC methods, fetch provider account/legal/cloud evidence,
query ASN/RPKI ownership, inspect a deployed collector, authenticate database
sessions or compose a production admission receipt. Those remain later Stage
2b/Stage 3 work.

## 2. Compiled resolver policy

Policy V1 contains exactly two resolver operators:

| Slot | Operator | DoT server name | Direct addresses |
|---|---|---|---|
| A | Cloudflare | `one.one.one.one` | `1.1.1.1`, `1.0.0.1` |
| B | Google | `dns.google` | `8.8.8.8`, `8.8.4.4` |

The CLI cannot replace resolver hostnames, addresses, ports, operators, trust
roots or source count. Each DoT connection goes directly to a compiled address
on port 853, uses the compiled SNI name, TLS 1.2 minimum, the platform trust
store, no proxy and a bounded context. A registry change requires a new
reviewed policy/contract revision.

Resolver independence here means only two differently compiled operators and
TLS names. It is not proof of different upstream authoritative paths.

## 3. DNS wire and canonical result rules

The candidate sends bounded RFC 1035 A and AAAA queries over DNS-over-TLS TCP
framing. Every query uses a cryptographically random transaction ID and exactly
one IN question. A response fails closed on:

- ID/question mismatch, non-response opcode, truncation, nonzero RCODE or
  malformed counts;
- message larger than 64 KiB, more than 128 total records, name compression
  loop, pointer abuse, label/name overflow or trailing framing bytes;
- unknown address owner, ambiguous CNAME owner, CNAME loop or chain longer
  than eight names;
- inconsistent A versus AAAA chain, partial answer or disagreement between the
  two resolver operators;
- empty address set, more than 32 addresses, IPv4-mapped IPv6, or any address
  rejected by the frozen Stage 1 public-prefix policy.

Names use the same lowercase ASCII LDH profile as Stage 1. The canonical result
is one ordered CNAME chain followed by a sorted unique set of exact host
prefixes. Both independent resolver results must be byte-identical after this
normalization and must exactly equal the signed Stage 1 source claim.

## 4. Rebinding-resistant TLS probing

TLS probing never performs another hostname-based dial. It dials each agreed
IP directly on port 443, sets `ServerName` to the signed provider hostname,
uses the platform roots, disables renegotiation and requires TLS 1.2 or newer.

After handshake it verifies:

- remote address equals the selected agreed IP and port 443;
- at least one verified certificate chain exists;
- the leaf certificate is currently valid and verifies the exact hostname;
- leaf raw certificate and SPKI SHA-256 values are nonzero;
- the negotiated protocol is bounded text and no application bytes are sent.

Every agreed address must pass. A timeout, unsupported address family,
certificate error, unexpected remote address or partial success fails the
source. Across source A/B, matching leaf certificate or SPKI is a live-control
collision and fails Stage 2a.

Common public CA issuers do not by themselves make two providers one source;
issuer identity is recorded but is not a disjointness vote.

## 5. Live receipt ABI

The candidate output schema is
`w2cpay.finality-live-dns-tls-receipt.v1`. It binds:

- Stage 1 `bundle_sha256`, `receipt_sha256`, source-set digest and nonce;
- Policy V1 and the two compiled resolver operator IDs;
- for source A/B: endpoint ID/origin, hostname, canonical CNAME chain, exact
  public prefixes, DNS evidence digest, TLS probe records and source digest;
- `observed_at`, `valid_from`, `valid_until`, verifier-build digest and a
  domain-separated `receipt_sha256`.

The receipt lifetime is at most five minutes and must retain strictly more than
30 seconds. It contains no `status`, `production_admitted`, `payment_authorized`
or live-provider-independence Boolean.

Like Stage 1, the receipt self-hash is integrity only, not origin
authentication. CLI-provided trust/build pins and the host platform roots are
not a protected production trust root.

## 6. Failure and output boundary

Stable exit classes are:

| Exit | Class |
|---|---|
| 20 | `STAGE1_VERIFICATION_INVALID` |
| 21 | `LIVE_DNS_INVALID` |
| 22 | `LIVE_DNS_MISMATCH` |
| 23 | `LIVE_TLS_INVALID` |
| 24 | `LIVE_CONTROL_COLLISION` |
| 25 | `LIVE_TIME_INVALID` |
| 26 | `LIVE_INTERNAL_UNAVAILABLE` |

Failure keeps stdout empty and emits one bounded, non-secret JSON line to
stderr. Success emits one canonical receipt plus LF. Exit code and a complete
line are mandatory; stdout is not atomic persistence.

The library logs nothing and exposes no raw DNS packet, certificate body,
trust-store content, signature, hostname path, resolver error, environment,
credential or underlying parser/TLS error.

## 7. Test requirements

Tests must cover:

1. exact Stage 1 binding and a positive two-resolver/two-source result;
2. DNS ID/question/RCODE/truncation/count/framing/name-compression failures;
3. CNAME loops, partial A/AAAA, mixed public/prohibited answers and resolver
   disagreement;
4. signed/live chain or IP drift and A/B live overlap;
5. direct-IP TLS SNI/hostname validation, wrong certificate, expired
   certificate, remote-address mismatch, timeout and partial-IP failure;
6. same leaf/SPKI collision, canonical ordering and receipt digest tamper;
7. strict five-minute lifetime and 30-second boundary;
8. cancellation, panic containment, bounded non-secret CLI errors and partial
   output failure;
9. tests run with external network disabled by using injected resolver/TLS
   dependencies; no test claims that fixtures prove real provider independence;
10. the managed Docker runner uses exact ownership labels, finally cleanup and
    reports zero residue.

## 8. Explicitly absent blockers

After Stage 2a passes, all remain absent:

- ASN/RPKI and network-owner verification;
- legal, cloud, billing, subscription and credential-controller issuer proof;
- TRON RPC/backend identity comparison and current attestation comparison;
- deployed collector host, egress, image and database-session proof;
- protected executable/trust-store/root/clock pins and rollback floor;
- receipt origin authentication and durable nonce/replay journal;
- atomic Stage 3 database import and shared settlement/outbound fence;
- production A/B deployment and periodic re-attestation.

Therefore Stage 2a cannot close H1 and must never be wired into automatic
settlement.
