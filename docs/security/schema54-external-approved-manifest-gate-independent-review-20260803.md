# Schema54 external approved-manifest gate independent review

Date: 2026-08-03  
Scope: design and deliberately invalid example only. No validator, approval
artifact or production gate was implemented or approved.  
Verdict: **sound trust-separation direction, but two P0 design gaps block
implementation and approval**.

## Exact bytes reviewed

| Artifact | SHA-256 |
|---|---|
| `docs/security/schema54-external-approved-manifest-gate-design.md` | `9299D4BE09125C674E50E5E772C40FC03EB591549EB011102B7E487B96277B41` |
| `tests/approved/schema54-legacy-manifest-v1.json.example` | `D5A622F51D97ACC6945717585D7D10782A7D4FF649D62D19A0D3C03D071C086B` |

## Controls that are correctly specified

### Anti-self-approval

The database and runner may emit candidates but cannot define expected values.
The design prohibits runner `--update`, `--accept`, interactive bless, artifact
rewrite and candidate-derived defaults. Candidate generation is read-only, has
no signing key or push/PR authority, and cannot share a writable cache with the
approval job.

The same-diff separation rule is appropriate: an approval-file PR cannot modify
SQL086, migrations 001..054, runner, validator, Dockerfile/migration binary or
CI; implementation changes cannot add/change approval artifacts. Expected
values come from the protected base commit, not PR output, environment or
comments. This prevents the most direct “change probe and bless its output in
one PR” path.

### Strict artifact parsing

The proposed parser contract is fail-closed: fixed regular non-symlink path,
64-KiB bound, strict UTF-8, no BOM/CRLF, duplicate/unknown-key rejection,
integer-only numbers, exact schema, exact label cardinality, lowercase 64-hex
digests and no normalization. Missing, extra, renamed or null values fail.

Implementation must not rely on a JSON library's default duplicate-member or
UTF-8 replacement behavior. Duplicate detection has to occur while tokenizing,
before materialization into a dictionary/object.

### Complete candidate binding

The schema binds PostgreSQL `server_version_num=160014`, image reference plus
image digest, SQL086 SHA-256, the 001..054 migration filename/content collection
SHA-256 and count 54, manifest version, object counts and all four named digest
families. Expected and actual digests are decoded to fixed 32-byte values and
compared with a constant-time primitive. Constant time is defense in depth—the
important properties are exact length, exact decoding and no prefix/case-fold
acceptance.

### Approval separation, signature and rollback intent

Two distinct reviewers, generator separation, a separate custodian, protected
PR/CODEOWNER workflow, append-only versioned artifacts and exact-source rollback
are the right controls. Rejecting an embedded CI HMAC is correct. An optional
detached asymmetric signature over JCS with only the public key in-repository is
reasonable for an internal protected-repository phase; it must become mandatory
for externally supplied artifacts as stated.

## Example cannot become effective

The only file has suffix `.json.example`, while the proposed production gate
opens the exact `.json` path. Even if incorrectly copied or globbed, it has
`status=EXAMPLE_NOT_APPROVED`, placeholder non-hex digests/image data, zero
object counts, placeholder reviews and no signature. A compliant parser rejects
it at several independent checks.

The example contains none of the current candidate SQL, migration collection,
M29/M52, explicit-manifest or AUTH digest values. Its syntactically shaped zero
approval ID does not overcome the invalid status and fields. No approval value
is created by these files.

## P0 blockers

### P0-1: object-count candidate source is undefined

The approval schema requires strict counts for application functions,
relations, direct trigger bindings, pgcrypto extensions and required overloads.
The comparison algorithm says to compare candidate integer counts, but the
current SQL086 evidence records expose four labels/digests, not an independently
parseable count record. The design does not define where actual counts come
from, the exact query/ABI that produces them, or how that producer is bound to
SQL086 and protected against self-description.

This is not a documentation nicety: an implementer could count manifest VALUES,
catalog rows, inventory prose or approved expected fields and obtain different
security properties. Counting the approved file against itself would be
vacuous. Before implementation, specify a versioned candidate-count evidence
record/query, exact names/types/cardinality, its inclusion in the SQL086 input
hash, and negative mutations for missing/extra functions, relations, both M45
triggers and pgcrypto members.

### P0-2: revocation is rollbackable with repository history

The design says revocation is a protected append-only list and revoked IDs always
fail, but does not define its fixed path/schema, signature, monotonic version or
trust source. Rollback intentionally selects an old source commit and old
approval artifact. If the verifier also reads the revocation list from that old
checkout, it can resurrect an approval revoked only in a newer commit.

Revocation must be evaluated from a non-rollbackable trust root: for example a
separately signed monotonically versioned revocation artifact fetched/pinned
from the current protected release control plane, or an external transparency
log. The verifier must reject stale revocation generations and define offline
behavior as fail-closed. A rollback source commit may select older code and
approval bytes, but never an older revocation view.

## P1 clarifications required

1. Define whether `reviews[].artifact_sha256` hashes the candidate evidence
   bundle, reviewer statement or approval JSON. Hashing the containing JSON is
   self-referential unless a precise excluded-field canonicalization is defined.
2. Bind each of the two isolated runs to its own run ID, timestamp and transcript
   hash. A single `transcript_sha256` does not unambiguously bind two runs.
3. Require the gate to verify `generation.source_commit` equals the clean
   checkout commit and that the worktree has no modifications/untracked inputs.
   Anti-diff CI policy alone is not an artifact-level binding.
4. Define PostgreSQL platform identity (`linux/amd64`, etc.) and distinguish
   multi-architecture manifest digest from the resolved platform image/config
   digest. A tag plus ambiguous “image digest” is insufficiently precise.
5. For signatures, fix allowed algorithms, key IDs/public-key rotation,
   canonicalization profile and signature metadata validation. Environment
   cannot downgrade signature requirements.
6. Bind listed reviewer identities to actual protected-platform approvals or
   signed reviewer statements. JSON identity strings alone are assertions, not
   proof of two-person review.
7. The validator and revocation verifier themselves need protected version/hash
   identity and two-person security review on changes; merely preventing their
   modification in the approval PR does not make all earlier validator changes
   trustworthy.

## Required acceptance tests

Before approval, the validator needs negative tests for duplicate keys at every
object level, invalid/overlong UTF-8, BOM/CRLF, trailing JSON, unknown fields,
floats/exponents, nulls, duplicate/missing/extra labels, odd/upper/non-hex
digests, symlink/reparse/hardlink/path escape, oversized files and non-regular
inputs. It must prove fixed-time comparison receives two exact 32-byte arrays.

Trust-workflow tests must prove candidate jobs cannot write/open PR/sign, same
diff changes are rejected in both directions, base-commit expected values are
used, dirty checkout/source mismatch fails, image/platform mismatch fails,
reviewer/generator/custodian identity collision fails, signature downgrade
fails, revoked IDs fail, stale revocation state fails, and rollback cannot
resurrect a revoked approval.

## Decision

The example is safely inert and contains no current candidate values. The design
correctly prevents simple runner blessing and specifies strict parsing, complete
digest/input binding and two-person approval intent. Do not implement or approve
it until the actual object-count evidence ABI and non-rollbackable revocation
trust root are defined. This review creates no approved constant and grants no
production or migration authorization.
