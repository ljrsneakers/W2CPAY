# Schema54 selected-critical-75 evidence runner (2026-08-03)

## Decision

Atomic B9 completed its single frozen direct-child test run. The runner result
is **PASS**, but the generated record is explicitly
**CANDIDATE_NOT_APPROVED / activation=none**. This does not approve Schema54,
does not wire a startup or production gate, and does not establish full schema
closure. The overall release remains **REJECT / UNWIRED**.

The bounded scope is:

```text
inventory_scope=selected_security_critical_75
identity_neighborhood_only=true
full_schema_closure=false
```

## Frozen files

| File | SHA-256 |
| --- | --- |
| `tests/sql/schema54_object_count_evidence_v1.sql` | `3F288C093805F103A9E56F50B7116E275D46CFE73AB2E0622A85458EC77D043F` |
| `cmd/schema54-evidence-candidate/main.go` | `A9B7C0595218B51EE7E189271CF047E27BBF609CE575CF796057414E1DF9C07B` |
| `cmd/schema54-evidence-candidate/main_test.go` | `5184B5E9CACEC219F76D06F85C94537F140401A1111EC400F934C9DE8317118C` |
| `tests/approved/Dockerfile.schema54-evidence-tools` | `08271ABF0DF884CC2424C53A6D2E4A003BF9D1AADEE6123EAC872CED47DF3E76` |
| `tests/approved/run_schema54_object_count_evidence_v1.ps1` | `BCA32F194EB4247394E1725179C97D0CB3A7580081E7CDC2A04BAB9148ABE182` |
| `tests/approved/run_schema54_object_count_evidence_v1_child.ps1` | `97A95224C9220F4D9379E040D5CB56B58F16E51A064E25FEBA0D2861FF31C94F` |

Two independent static reviews found no P0 issue and zero PowerShell parser
errors before the dynamic attempt.

## Required trigger-neighborhood correction

The selected evidence still contains 17 trigger members and 75 total members.
Ten security triggers confirmed by the separate read-only diagnostic are not
members; they form an additional required ambient set. The query enforces:

- selected evidence triggers: `17`;
- required ambient triggers: `10`;
- required trigger identities: `27`, with 27 unique relation/name keys;
- full non-internal trigger enumeration on the four selected relations;
- relation, name, enabled state `O`, and function identity for every required
  entry;
- no missing, disabled, rebound, renamed, or unknown additional trigger.

The ambient entries do not enter the selected member array or member hash.
Counts remain `31/23/17/1/3`, and members remain 75 sorted unique identities.

## Dynamic result

- Run ID: `492b2ce5ea8f4172853b3ca0be19432d`
- Final exit code: `0`
- Wall clock: `146.4s`
- PostgreSQL OCI index digest:
  `sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3`
- PostgreSQL platform manifest:
  `sha256:bb0628a764d870fed40e71423339e24111bed4a40b614ee68dcbd8981ed6474e`
- Builder OCI index digest:
  `sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651`
- Builder platform manifest:
  `sha256:3f6236bd765f898a2a3c2946112b04097814c4529d44534674700cd07b9c6b4c`
- Disposable tools image ID:
  `sha256:92126e98a566f82e8258d2ce594e1b05e65aeb3da5637ada789c36e352d71db8`
- 57-file evidence snapshot:
  `9cf9803510c4c48ba6acfcc9e43a0faa41abbae2dffdcb9c65e4bbeb34cfced6`
- 475-file build snapshot:
  `819179a8778c4876ce032825828aff0bf4eeb5ee22b2ba17ccd7a1132cfc9606`
- Query SHA-256:
  `3f288c093805f103a9e56f50b7116e275d46cfe73ab2e0622a85458ec77d043f`
- SQL086 SHA-256:
  `247f68365a60d9cd6f5aef659d5f25099e3c01125f94588309b5bb1405238229`

Both fresh PostgreSQL 16.14 clusters produced byte-identical repeated queries
and candidates. The candidates from the two clusters were byte-identical.

All twelve reversible mutations returned an exit-zero, strictly parsed
three-key transport with Boolean `accepted=false`; every five-family
`missing`/`extra` document matched its exact expected arrays. Each restoration
then reproduced the six SQL086 digests and candidate bytes exactly:

1. same-count function replacement;
2. extra function overload;
3. relation rename;
4. wrong-schema same-basename relation;
5. selected trigger disable;
6. unknown trigger on a selected relation;
7. pgcrypto extension schema identity;
8. pgcrypto overload membership;
9. ambient trigger drop;
10. ambient trigger rename;
11. ambient trigger disable;
12. ambient trigger function rebind.

The resulting candidate values were:

```text
member_sha256=aa1d9fdbf175218b97e91c79e0654cd38b59e5d53b840f694e4cf21821fe791f
migrations_sha256=5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b
evidence_sha256=3d015c68545aca7ee2098068adf3f4dff96929a727c4b9676ac47a8ffa81bfd6
```

The six SQL086 digest values are retained in the raw runner output and are
bound into the candidate. No external approval, transparency-log proof, pinned
root verification, or persisted monotonic checkpoint exists; the validator
therefore remains deny-only with external trust unavailable.

## Cleanup verification

The child emitted `stage=cleanup_start` and `stage=cleanup_done`. A separate
root-side check found zero exact-label or prefix-matching containers, networks,
volumes, and tools images. Both exact RunId snapshot paths and all matching
snapshot-prefix paths were absent. The six frozen file hashes were unchanged
after the run.

## Residual limitations

- The 27-entry ambient control binds identity, enabled state, and function
  identity, but not timing, events, row/statement level, `WHEN`, or the complete
  trigger definition.
- The four new ambient mutations test mechanisms, not every one of the ten
  ambient entries.
- Mutation rejection checks exact missing/extra families, but does not also
  require selected counts and members to equal their baseline during every
  rejected state.
- A NULL SQL acceptance expression fails closed at strict Boolean parsing but
  produces a less precise diagnostic than an explicit `COALESCE(false)`.
- Some direct-child Docker commands are not independently deadline-bounded.
  The parent heartbeat supervisor was statically reviewed but was not
  dynamically verified: `parent_supervisor_dynamic_verified=false`.
- The Dockerfile still emits the inherited empty-default `GO_BUILD_IMAGE`
  linter warning. The immutable builder digest was supplied. Go format, vet,
  race, and binary-build layers were cache hits in B9; the same frozen Go bytes
  executed those checks successfully in B6.
- Test networking uses a fixed public SCRAM credential, an unpublished
  internal Docker network, and `ssl=off`; it is explicitly not TLS evidence.

Atomic B6 and B7.1 failure records remain part of the audit trail. Their output
must not be cited as PASS. This B9 PASS may be cited only as a selected
identity-neighborhood candidate test, never as production approval.

## Final Go verification

A separate read-only workspace container used the same immutable Go builder
platform digest and completed:

```text
gofmt -l  (empty)
go vet ./internal/m55startupgate ./internal/schema54approval ./cmd/schema54-evidence-candidate
go test -race ./internal/m55startupgate ./internal/schema54approval ./cmd/schema54-evidence-candidate
```

Run `cc78ba82dc464ea796cc84724cb1bf5e` exited zero; all three packages passed and
the independent exact-label/prefix residue check was zero. Dependencies were
downloaded into an ephemeral tmpfs and verified through `go.sum`; the workspace
was mounted read-only.

An immediately preceding container configuration attempt did not execute the
tests because its `/tmp` tmpfs was non-executable. It was classified as a test
harness failure, removed by `--rm`, independently verified as zero-residue, and
then corrected with an explicit executable tmpfs for the successful run above.
