# Schema54 selected-critical-75 Atomic B7.1 failure record (2026-08-03)

## Decision

Atomic B7.1 is **FAILED / DELETED / NOT APPROVED**. It does not establish
Schema54 approval, full-schema closure, or any production activation. The
overall release remains **REJECT / UNWIRED**.

Its declared inventory scope was only `selected_security_critical_75`, with
`full_schema_closure=false`, `CANDIDATE_NOT_APPROVED`, and `activation=none`.

## Frozen candidate

The six SHA-256 values before the single direct-child attempt were:

| Candidate file | SHA-256 |
| --- | --- |
| `tests/sql/schema54_object_count_evidence_v1.sql` | `BF32F703AC22A0DE1733C227733FB9B132D6D44D823C769BF53ABFF9ACF4DD05` |
| `cmd/schema54-evidence-candidate/main.go` | `A9B7C0595218B51EE7E189271CF047E27BBF609CE575CF796057414E1DF9C07B` |
| `cmd/schema54-evidence-candidate/main_test.go` | `5184B5E9CACEC219F76D06F85C94537F140401A1111EC400F934C9DE8317118C` |
| `tests/approved/Dockerfile.schema54-evidence-tools` | `08271ABF0DF884CC2424C53A6D2E4A003BF9D1AADEE6123EAC872CED47DF3E76` |
| `tests/approved/run_schema54_object_count_evidence_v1.ps1` | `BCA32F194EB4247394E1725179C97D0CB3A7580081E7CDC2A04BAB9148ABE182` |
| `tests/approved/run_schema54_object_count_evidence_v1_child.ps1` | `DE50E4B3E15CF51C16E923B0A7AED441911447E3077B56335A991EC7FB5D173F` |

Two static reviews confirmed zero PowerShell parser errors. B7.1 also removed
the B7 defect that could treat a non-zero psql/Docker exit as a valid mutation
rejection: only an exit-zero, exact three-key envelope with Boolean
`accepted=false` could count as a semantic negative result.

## Dynamic result

- Run ID: `a004964b98b44c92ab63aa6dcea7beb4`
- Final exit code: `1`
- Wall clock: `113s`
- Last successful stage: `stage=tools_build_done`
- Failure stage: first fresh cluster, immediately after `stage=cluster1_start`
- Exception: `catalog transport envelope rejected positive boundary`
- Cleanup: both `stage=cleanup_start` and `stage=cleanup_done` were emitted

The catalog command exited zero and the strict transport parser successfully
accepted one `schema54_catalog_transport_v1` envelope with the exact key and
type contract. The SQL predicate returned `accepted=false`, so the positive
boundary correctly failed closed.

The bounded diagnostic tail confirmed PostgreSQL 16.14, Schema54, a clean
schema state, and empty displayed `missing` arrays, but did not retain the
earlier count and `extra` fields. It therefore cannot identify which acceptance
sub-predicate failed. It is not evidence that a particular count, identity, or
extension was wrong.

The Go build and test layers were cache hits in this attempt. Their frozen Go
inputs were unchanged from B6, where `gofmt`, `go vet`, and `go test -race`
executed successfully. This distinction must be retained; B7.1 did not freshly
execute those commands.

The run did not reach the second cluster, any of the eight mutations, or a
candidate comparison. The inherited Dockerfile warning about an empty default
`${GO_BUILD_IMAGE}` remained; the runner supplied an immutable digest, so it
was not the observed failure.

## Cleanup verification

An independent root-side check found zero matching containers by run name or
label, zero matching tool images, zero matching networks, and zero matching
volumes. All six B7.1 candidate files were then deleted with `apply_patch`, and
the candidate CLI directory is empty.

Any successor must be a new atomic diagnostic candidate. Before another full
evidence attempt, it must expose bounded, machine-readable rejection reason
codes for every acceptance sub-predicate. No B6 or B7.1 output may be cited as a
Schema54 evidence PASS. The parent supervisor remains statically reviewed but
not dynamically verified.
