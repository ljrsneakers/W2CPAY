# Exact-paid post-lock evidence supplement PostgreSQL candidate A24

A24 is a test-only prerequisite for the mandatory final full-graph reread. It
runs only after A22 has acquired the complete A4-A15 lock chain in the same
pinned current-primary `SERIALIZABLE` transaction. Four fixed, code-owned raw
queries perform no-relock reads of the previously missing evidence families:

- exact ordered decision-evidence plus finality-attestation quorum facts;
- all post-decision attestations needed for contradiction classification;
- the two provider-manifest revocation sets;
- the production-activation attestation revocation set.

The queries contain no `FOR UPDATE`, `FOR SHARE`, status/eligibility filter,
clock, dynamic SQL or DML. Go validates exact distinct quorum, provider/group/
endpoint configuration binding, fingerprint equality, block solidity and the
raw contradiction/revocation observations. Contradiction or revocation requires
containment; structural or identity drift is refused.

A24 deliberately does not claim the complete final reread. The remaining
positive A2-A15 families and absence sets still need fixed no-relock query ABIs
whose results, rather than the first A22 DTO, become the sole A23 input.
Owner clock, 13 owner identities, materializer, whole-transaction retry,
production ACL/consumer and H1 closure remain unassigned. Schema stays at 54.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_EVIDENCE_SUPPLEMENT_PG16_FIXTURE'
& .\tests\candidates\finality_authority_exact_paid_post_lock_evidence_supplement_pg_a24\run.ps1
```
