BEGIN;

SET ROLE w2cpay_table_owner;
GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;
DO $restore$
DECLARE definition text; old_fragment text; new_fragment text;
BEGIN
  SELECT pg_get_functiondef(
    'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure
  ) INTO STRICT definition;
  old_fragment := E'        \'status\', v_invoice.status,\n        \'funding_outcome\', v_invoice.funding_outcome,\n        \'invoice_version\', v_invoice.invoice_version,';
  new_fragment := E'        \'status\', v_invoice.status,\n        \'invoice_version\', v_invoice.invoice_version,';
  IF (length(definition)-length(replace(definition,old_fragment,'')))/length(old_fragment) <> 1 THEN
    RAISE EXCEPTION 'unexpected V35 transition fact function shape';
  END IF;
  EXECUTE replace(definition,old_fragment,new_fragment);
END $restore$;
RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;
RESET ROLE;

COMMIT;
