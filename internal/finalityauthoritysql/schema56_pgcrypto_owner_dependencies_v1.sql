-- Schema56 source unit: exact external routine dependencies for NOLOGIN
-- authority owners. Runtime identities receive no privilege in this unit.

RESET ROLE;
SET LOCAL search_path = pg_catalog;

-- Authority relations and owner routines execute pinned SHA-256 expressions
-- via pgcrypto's public.digest(bytea,text). Some Dispatch, Fence, and
-- Admission constraints enter the Intent hash routine as the invoking owner.
-- The exact-paid money path also enters existing payment routines owned by
-- w2cpay_state_owner and table triggers owned by w2cpay_table_owner after
-- PUBLIC access is removed, so those NOLOGIN owners retain the same exact
-- dependency. Runtime LOGIN identities receive none.
GRANT USAGE ON SCHEMA public
TO w2cpay_state_owner, w2cpay_table_owner,
   w2cpay_fa_intent_owner, w2cpay_fa_dispatch_owner,
   w2cpay_fa_fence_owner, w2cpay_fa_admission_owner,
   w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION public.digest(bytea, text)
TO w2cpay_state_owner, w2cpay_table_owner,
   w2cpay_fa_intent_owner, w2cpay_fa_dispatch_owner,
   w2cpay_fa_fence_owner, w2cpay_fa_admission_owner,
   w2cpay_fa_workflow_owner;
