package finalityanchorwitnessconsumptionassemblyv2

const exactPaidBusinessRootBindingQueryV1 = `SELECT
  database_role::text,
  business_root_id::text,
  runtime_mode,
  active
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
WHERE database_role = session_user
ORDER BY database_role
FOR SHARE`

type exactPaidBusinessRootBindingRawV1 struct {
	databaseRole, businessRootID, runtimeMode string
	active                                    bool
}

func scanExactPaidBusinessRootBindingRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidBusinessRootBindingRawV1, error) {
	var value exactPaidBusinessRootBindingRawV1
	err := row.Scan(&value.databaseRole, &value.businessRootID, &value.runtimeMode, &value.active)
	return value, err
}
