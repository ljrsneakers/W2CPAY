# H1 Floor V3 atomic Emergency Recovery contract

Date: 2026-08-08. Status: frozen Linux-only isolated candidate.

## Atomic transition

`RecoverRootV3` consumes a canonical self-hashed Emergency Recovery receipt
and complete expected Floor V3 snapshot. Under the same exclusive lock used by
Bundle, Rotation and Revocation updates, it requires:

- current Active Root equals the receipt compromised Root;
- current Emergency Root equals the receipt Emergency Root;
- current Bundle digest/sequence equal the receipt predecessor Bundle;
- current Rotation digest and exactly-next sequence match;
- current Revocation digest/sequence match;
- the compromised Root remains present in cumulative revoked targets;
- the new Root, new Bundle, new Root signer keys, build and manifest are not
  revoked;
- `effective_at <= locked_clock_now < expires_at`.

One durable replacement updates Active Root, Bundle digest/sequence and
Rotation digest/sequence. The Emergency Root, Revocation chain and complete
cumulative revoked target set remain unchanged.

The recovery-envelope SHA-256 becomes the current Rotation-chain digest. A
subsequent normal Root rotation must name it as predecessor; a subsequent Trust
Bundle must chain from the newly installed recovery Bundle.

## Lock-time validity

The caller-supplied verification time is checked before lock acquisition. The
store also owns a clock initialized to the system clock and rechecks validity
after acquiring the exclusive lock. Waiting across expiry cannot authorize a
late write. This post-lock check also applies to V2/V3 normal Root rotation and
V3 Emergency Revocation persistence.

## Durability and non-authority

The update uses complete-state CAS, protected UID/path/mode checks, a
same-directory temporary file, file `fsync`, atomic rename and directory
`fsync`. Historical revocations are never deleted.

This remains a filesystem candidate, not a hardware monotonic counter or
production recovery tool. TPM/verified-boot sealing, protected key material
installation, offline ceremony, fault-injection evidence, packaging and Stage
3 database/outbound serialization remain blockers. H1 remains open.
