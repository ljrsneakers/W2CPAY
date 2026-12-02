# M55 three-pool gate — ConnectionSpec H1 ruling

Date: 2026-08-02  
Decision: **external `*pgxpool.Config` is REJECTED; gate-owned typed `ConnectionSpec` is mandatory**

An already parsed pgx config cannot prove that credentials did not come from
`.pgpass`, service files or environment fallback. It can also carry arbitrary
`DialFunc`, `LookupFunc`, `ValidateConnect`, `AfterConnect`, `BeforeAcquire`,
`AfterRelease` or other closures whose behavior cannot be identified by a
non-nil check or function pointer. This is an H1 trust-boundary failure.

## Required input

The gate accepts three typed specs, one per compile-time pool kind. The minimum
closed fields are:

- exact pool kind: dispatcher, reconciler or promoter;
- one canonical host (DNS name or explicit IP), `uint16` port, exact database
  name and exact LOGIN name;
- a gate-supported secret provider returning a fresh owned password byte slice;
- typed TLS policy: trusted CA bundle/reference, exact server name, optional
  client certificate/key provider, minimum TLS version and certificate pinning
  policy where required;
- bounded connect timeout and pool limits: min/max connections, max connection
  lifetime, max idle time and health-check period; and
- expected database OID, system identifier, timeline policy, application cluster
  UUID, epoch and catalog version used by the startup cohort.

No raw DSN, service name, passfile, free-form runtime-parameter map, fallback
host, caller dialer/resolver, caller TLS config, callback or generic extension
field is accepted. `application_name`, search path, timeouts and all callbacks are
derived and installed by the gate from pool kind and frozen policy.

The gate canonicalizes host/port/database/user before comparing the three specs,
rejects endpoint ambiguity, credential-provider aliasing, equal credential
material and all six identity-slot swaps. It constructs fresh pgx/pgxpool config
objects itself and overwrites every network, lookup, TLS and lifecycle hook with
reviewed package-owned functions.

## Secret lifecycle

The preferred password input is a provider/handle, not `string`, because Go
strings cannot be reliably erased. On construction the gate:

1. obtains a fresh provider-owned `[]byte` under a bounded context;
2. copies it into gate-owned memory and immediately clears/releases the provider
   buffer according to the provider contract;
3. compares three credentials using ephemeral keyed digests/constant-time
   comparison without logging or retaining printable fingerprints;
4. converts to the pgx-required representation only at the latest construction
   point; and
5. clears all erasable byte buffers on success and every failure path.

The unavoidable password string retained internally by pgx lives no longer than
the pool, is never exposed through a handle/config accessor, formatted, logged or
included in errors, and becomes unreachable when the gate closes the pool. Panic,
timeout and partial-three-pool failure tests must scan output for secret canaries
and prove all pools close. Caller-owned raw buffers remain the caller's cleanup
responsibility; the API must document ownership and must never mutate them
silently.

## TLS requirement

Production is exact verify-full semantics: TLS is mandatory, certificate chain
is validated against the configured trust roots, and hostname/IP SAN is checked
against the exact canonical server name. `sslmode=disable`, opportunistic
fallback, `require` without identity verification, `InsecureSkipVerify`, empty
server name, system-root ambiguity contrary to policy, plaintext fallback and
caller-provided verification callbacks are rejected. TLS configuration is deep
cloned per pool; mutable CA/certificate inputs cannot be changed after validation.

## Is any Config input version acceptable?

**No public API accepting `pgxpool.Config` or `*pgxpool.Config` is acceptable**,
even if the gate attempts to overwrite known fields. That approach is fragile to
unreviewed fields and future pgx changes and cannot prove the origin of already
resolved credentials.

Internally, the gate may create a pgx config as an implementation detail from the
typed spec, pinned to an exact reviewed pgx version. An opaque binding created by
the same gate factory may carry the resulting pool, but it must never expose or
accept a caller-created Config. Any compatibility constructor from Config remains
test-only and cannot receive production build/wiring approval.

This decision changes only the frozen architecture gate. It does not authorize
implementation, Schema55, provisioning, wiring or production activation.
