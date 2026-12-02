# Exact-paid post-lock source projector PostgreSQL candidate A23

A23 adds a test-only pure projector after the A22 lock chain. Its only input is
the A22 result: the session-bound BusinessRoot, A2/A21 sealed authority anchor,
and retained A4-A15 raw money graph. It revalidates the root/effect/intent and
envelope locator chain, source identities, topology, statuses, amounts,
addresses, evidence, validity bounds, and fresh-target absence. It returns a
canonical Invoice predecessor plus source identities and facts required by a
future owner materializer.

`FRESH_EXACT_SOURCE_ELIGIBLE` means only that these retained, locked source
facts pass the conservative source checks. It is not PAID, a generation plan,
a write capability, or proof that the mandatory final reread has occurred.
Terminal Invoice or effect residue is classified as `CONTAINMENT_REQUIRED`;
splices and invalid source facts are refused.

The projector performs no SQL, clock read, identity generation, DML, commit,
or retry. It explicitly reports all 13 missing owner slots: one owner clock,
eight UUIDs, and four string identities. The mandatory full-graph reread after
the final lock, the one owner clock, owner-generated identities, materializer,
whole-transaction retry, production ACL/consumer, and H1 closure all remain
unassigned. Schema remains capped at 54 with no migration 56/57.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_POST_LOCK_SOURCE_PROJECTOR_PG16_FIXTURE'
& .\tests\candidates\finality_authority_exact_paid_post_lock_source_projector_pg_a23\run.ps1
```
