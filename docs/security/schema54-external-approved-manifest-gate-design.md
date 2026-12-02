# Schema54 external approved-manifest gate design

Status: design only; no current digest is approved by this document  
Scope: exact PostgreSQL 16.14 Schema54 compatibility evidence

## Security objective

The database under test may emit candidate evidence, but it must never define
its own expected values. The gate compares candidate output with a separately
reviewed, immutable repository artifact. Neither SQL086 nor the disposable
runner may create, rewrite, normalize, bless, or suggest changes to that
artifact. Missing or malformed approval data is a hard failure.

## Immutable artifact

Proposed production path:

```text
tests/approved/schema54-legacy-manifest-v1.json
```

Only a `.json.example` placeholder exists during design. The real filename is
absent until independent approval. JSON is UTF-8 without BOM, LF terminated,
uses the exact schema below, forbids unknown or duplicate keys, and contains
lowercase 64-hex SHA-256 values. Arrays whose order has semantic meaning use
fixed order; all other arrays must already be lexically sorted.

Required top-level fields:

| Field | Rule |
|---|---|
| `format` | exactly `w2cpay.schema54.external-approval` |
| `format_version` | integer `1` |
| `approval_id` | immutable `appr_` plus 32 lowercase hex characters |
| `status` | exactly `APPROVED`; examples use `EXAMPLE_NOT_APPROVED` and must fail |
| `schema_version` / `schema_dirty` | exactly `54` / `false` |
| `postgres` | exact server version number `160014`, image reference and image digest |
| `inputs` | SQL086 file SHA-256 and migrations 001..054 collection SHA-256/count |
| `manifest` | version label, exact object counts and four named digest records |
| `generation` | isolated run IDs, timestamps, transcript SHA-256 and tool/source commit |
| `reviews` | two distinct human identities, roles, timestamps and reviewed artifact SHA |
| `approval_signature` | optional detached-signature metadata described below |

The four digest records are keyed exactly `M29_V1`, `M52_STUB`,
`M29_M34_EXPLICIT_V1`, and `AUTH_CLOSURE_V1`. The first two contain catalog and
ACL hashes; M29/M34 contains catalog hash; authorization contains ACL hash.
Missing, extra, renamed or null digest fields fail.

Object counts are independent structural assertions, not documentation:
application function, relation, direct trigger-binding, pgcrypto extension and
required pgcrypto overload counts must match the approved review. The gate also
requires candidate label cardinality exactly four.

## Independent actual object-count evidence ABI

Approved counts are expectations only. The validator must obtain actual counts
from an independently versioned, read-only catalog query named
`schema54_object_count_evidence_v1`; it must never copy actual counts from the
approved JSON, SQL086 JSON, environment variables or candidate-generation
metadata. The query source is a separately reviewed repository file whose
SHA-256 is pinned by the approval artifact and whose output ABI is:

```text
abi_version|schema_version|server_version_num|sql086_sha256|
migrations_sha256|application_functions|application_relations|
direct_trigger_bindings|pgcrypto_extensions|pgcrypto_required_overloads|
member_identity_sha256|evidence_sha256
```

The query uses explicit versioned regprocedure/regclass/trigger identity lists,
but derives each actual count by joining those identities to `pg_proc`,
`pg_class`, `pg_trigger`, `pg_extension` and `pg_depend`. It emits a sorted
member-identity document and its SHA-256. Missing and extra members are emitted
as separate sorted arrays and cause nonzero failure; a count match with different
identities is failure. The expected Schema54 ABI shape is 31 application
functions, 23 application relations, 17 direct trigger bindings, one pgcrypto
extension and three required pgcrypto overload memberships, but no value is
approved until the external artifact passes review.

`evidence_sha256` binds the ABI version, exact query-source SHA-256, SQL086
SHA-256, migration collection SHA-256, PostgreSQL server/image identity, all
actual counts, member identity SHA-256 and the four SQL086 digest records. Thus
counts cannot be replayed against another SQL086 result. The validator compares
independently queried actual counts and member digest to approved expectations.

Mandatory negative tests independently drop/rename and add an extra member in
each of the five families, mutate a trigger binding without changing count, and
swap one listed identity for another. Every case must fail either the query or
strict validator comparison. The catalog query and validator are reviewed and
versioned independently from SQL086 and cannot be modified in an approval PR.

## Comparison algorithm

1. Open the approved artifact from a fixed repository-relative path. Reject
   symlinks/reparse points and require a regular file inside the checkout.
2. Read at most 64 KiB. Decode strict UTF-8, reject BOM, CRLF, duplicate JSON
   members, non-integer numbers and unknown fields.
3. Validate the exact schema and all fixed boundary values before starting the
   disposable database. `status != APPROVED` is a hard failure.
4. Recompute SQL086 and migration collection hashes from the checkout. Compare
   them with approved inputs before Docker build.
5. Verify exact PostgreSQL image digest, not only tag, and exact
   `server_version_num=160014` inside the database.
6. Run SQL086 and parse exactly four uniquely named records. Reject extra output
   records, duplicate labels, whitespace-normalized hashes or non-hex values.
7. Decode expected and actual hex into fixed 32-byte arrays and compare using a
   constant-time primitive such as .NET
   `CryptographicOperations.FixedTimeEquals`. Ordinary string equality is not
   the approval comparison.
8. Compare integer object counts strictly. No fallback, wildcard, omitted field,
   “latest”, environment override or candidate-derived default is permitted.
   Actual values and identity digest come only from the independent count ABI.
9. Emit only approval ID, input hashes, pass/fail per label and bounded reason.
   Do not emit manifest definitions or credentials.

Constant-time comparison is defense in depth; these hashes are not secrets. Its
main value is ensuring one uniform strict comparison implementation without
prefix, case-folding or early-accept bugs.

## Signing decision

A keyed HMAC embedded in CI is not recommended: any job able to read the key can
self-approve modified bytes. Repository branch protection, CODEOWNERS, signed
commits/tags and an immutable CI artifact are the primary controls.

For higher assurance, use a detached Ed25519 signature over RFC 8785/JCS
canonical JSON excluding `approval_signature` and reviews. Store a pinned root
public key in the validator; keep signing keys in two-person-controlled
hardware-backed signing. Each reviewer signs the same `approval_payload_sha256`
and their external evidence-bundle hash, avoiding any artifact-hash self
reference. Reviewer identity is an organization-issued workload/human
certificate plus protected-directory immutable subject ID, not a display name.
The signature is optional for the first internal test baseline but mandatory if
the approved artifact can be supplied outside a protected repository. Signature
verification failure is fail-closed and cannot be disabled by environment.

## Two-person approval workflow

1. A generator job on a pinned clean commit runs two independent isolated
   PostgreSQL 16.14 clusters and publishes candidate JSON plus redacted
   transcripts. The commit must be signed, the worktree/index/submodules clean,
   and untracked files absent. Each run has its own transcript SHA-256; a hash of
   concatenated transcripts is insufficient. It cannot write the approved path
   or open an approval PR.
2. Reviewer A checks object membership, definitions, ACL closure, mutation
   coverage, input hashes and both-run equality. They record an immutable review
   evidence-bundle hash and the shared approval payload hash.
3. Reviewer B independently repeats the review from source evidence and verifies
   Reviewer A's evidence. Reviewer identities must differ from the generator and
   from each other.
4. A separate release custodian copies reviewed values into a new approval file
   in a dedicated PR. The PR contains no SQL086, migration, runner or generator
   changes.
5. Branch protection requires both security reviewers and CODEOWNER approval.
   CI validates review identities, artifact hash, schema and optional signature.
6. Merge records the approval ID and protected commit/tag. Approved files are
   append-only: changes create a new versioned filename; old files are retained.

## CI anti-self-approval rules

An approval-file PR fails if the same diff changes SQL086, migrations 001..054,
the legacy runner, the approval validator, Dockerfile/migration binary sources,
or CI workflows. Conversely, an implementation PR changing any of those files
must not change or add an approved artifact. CI must obtain expected values only
from the reviewed artifact at the base/protected commit, never from generated
job output, PR artifacts, environment variables or comments.

The validator implementation and independent count query require CODEOWNER and
security review in a PR containing no approval file. Validator golden tests
cover duplicate keys, Unicode/canonicalization, oversized input, malformed hex,
label/count duplication, signature substitution and timing-safe byte compare.

The candidate-generation workflow has read-only repository permissions, no
approval signing key, no ability to push, and no writable cache shared with the
approval job. Approval verification runs from a clean checkout with network
disabled after the pinned PostgreSQL image is available.

## Update and rollback

For multi-architecture images, approval records the OCI index digest and the
platform manifest digest plus exact `os`, `architecture` and optional `variant`.
A platform mismatch fails even when the tag or index matches.

Any SQL086 byte, historical migration byte, PostgreSQL minor/image digest,
manifest version, object count or digest change requires a new approval ID,
fresh two-run evidence, full mutation review and two-person approval. The runner
must never offer `--update`, `--accept`, snapshot rewrite or interactive bless.

Rollback selects a previously retained approved artifact only together with the
exact matching source commit, SQL086 hash, migration collection and PostgreSQL
image digest. Copying an old hash into a new artifact is prohibited. If no
artifact matches the rollback source, the gate remains blocked until a new
independent review is completed.

### Non-rollback revocation trust source

Revocation authority is outside the repository. A KMS-root-signed checkpoint
contains a monotonically increasing 64-bit sequence, previous-checkpoint hash,
Merkle transparency-log root, issued/next-update timestamps, active approval
IDs, revoked approval IDs and active signing-key IDs. Checkpoints and inclusion
proofs are retained in WORM object storage and a separately operated transparency
log. The validator pins the offline root key and the minimum accepted sequence in
a deployment trust state that repository checkout or rollback cannot modify.

At validation it verifies checkpoint signature, hash chain, log consistency and
inclusion proof; rejects sequence rollback, split view, unknown key, expired
`next_update`, future timestamp and absent approval state. Network/offline lookup
failure is fail-closed unless a cached checkpoint is unexpired and its sequence
is at least the local monotonic floor. The validator atomically advances that
floor after accepting a newer checkpoint. An old Git commit therefore cannot
restore a revoked approval.

Root rotation uses an old-root-signed and new-root-countersigned transition with
strictly higher sequence and overlap window. Online approval signing-key rotation
is declared in the checkpoint, requires old/new cross-signatures, has explicit
not-before/not-after, and rejects retired key IDs. Emergency root recovery is a
documented multi-party offline ceremony that advances sequence; deleting local
trust state is a fail-closed operational incident, never an automatic reset.

## Non-activation statement

This design does not approve current candidate values, create an approval
constant, activate SQL087, create migration 000055, or authorize production
connection pools. The example file is deliberately invalid and every compliant
gate must reject it.
