package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sort"
)

const (
	schema56PostgresAdminPlaneTargetCatalogAuditVersion       = "schema56-target-catalog-audit-pg16-v1"
	schema56PostgresAdminPlaneTargetCatalogAuditDomain        = "w2cpay/schema56/admin-plane/target-catalog-audit/pg16/v1"
	schema56PostgresAdminPlaneTargetAuthorizationAuditVersion = "schema56-target-authorization-audit-pg16-v1"
	schema56PostgresAdminPlaneTargetAuthorizationAuditDomain  = "w2cpay/schema56/admin-plane/target-authorization-audit/pg16/v1"
	schema56PostgresAdminPlaneTargetCatalogRawWidth           = 10

	// These values are deliberately frozen from the reviewed PostgreSQL 16
	// migration result. A migration-source change, a catalog drift, or an ACL
	// edge added outside one of the six Schema56 namespaces changes the digest.
	schema56PostgresAdminPlaneTargetCatalogExpectedRows   = 1128
	schema56PostgresAdminPlaneTargetCatalogExpectedSHA256 = "3fd166104b48f256ec5a135e04929fd0c77935baa6f1c7b844603bb56db5d39a"

	// This is the authorization-bearing subset of the same 1,128-row catalog
	// projection. It includes role attributes/memberships, object ownership,
	// every ACL edge and every row-security policy, but excludes structural
	// column/constraint/index/trigger facts that are covered by catalogSHA256.
	schema56PostgresAdminPlaneTargetAuthorizationExpectedRows   = 600
	schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256 = "9efcf752188003d31d6920b19f9cd2bfc9551c3485908a501a4cbff550a1f358"
)

var errSchema56PostgresAdminPlaneTargetCatalogAudit = errors.New(
	"schema56 PostgreSQL admin-plane target catalog audit refused",
)

var schema56PostgresAdminPlaneTargetRoles = []string{
	"w2cpay_fa_admission_login",
	"w2cpay_fa_fence_consumption_login",
	"w2cpay_fa_exact_paid_workflow_login",
	"w2cpay_fa_intent_owner",
	"w2cpay_fa_dispatch_owner",
	"w2cpay_fa_fence_owner",
	"w2cpay_fa_admission_owner",
	"w2cpay_fa_workflow_owner",
	"w2cpay_fa_exact_pg_v2_owner",
}

var schema56PostgresAdminPlaneTargetSchemas = []string{
	"w2cpay_finality_anchor_witness_intent_pg_v2",
	"w2cpay_finality_anchor_witness_dispatch_pg_v2",
	"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2",
	"w2cpay_finality_anchor_witness_admission_pg_v2",
	"w2cpay_finality_anchor_witness_workflow_authority_pg_v2",
	"w2cpay_finality_anchor_exact_ledger_pg_v2",
}

// The query emits a fixed-width, name-based catalog projection. It contains
// no OIDs and expands every ACL/default-ACL edge into its own sorted row.
// Besides all objects in the six target namespaces, it includes grants on
// pre-existing objects whenever a Schema56 identity is grantor or grantee.
const schema56PostgresAdminPlaneTargetCatalogAuditQuery = `
WITH target_roles(role_name) AS (
  VALUES
    ('w2cpay_fa_admission_login'::name),
    ('w2cpay_fa_fence_consumption_login'::name),
    ('w2cpay_fa_exact_paid_workflow_login'::name),
    ('w2cpay_fa_intent_owner'::name),
    ('w2cpay_fa_dispatch_owner'::name),
    ('w2cpay_fa_fence_owner'::name),
    ('w2cpay_fa_admission_owner'::name),
    ('w2cpay_fa_workflow_owner'::name),
    ('w2cpay_fa_exact_pg_v2_owner'::name)
), target_schemas(schema_name) AS (
  VALUES
    ('w2cpay_finality_anchor_witness_intent_pg_v2'::name),
    ('w2cpay_finality_anchor_witness_dispatch_pg_v2'::name),
    ('w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'::name),
    ('w2cpay_finality_anchor_witness_admission_pg_v2'::name),
    ('w2cpay_finality_anchor_witness_workflow_authority_pg_v2'::name),
    ('w2cpay_finality_anchor_exact_ledger_pg_v2'::name)
), catalog_rows(category, schema_name, identity, fact1, fact2, fact3, fact4, fact5, fact6, fact7) AS (
  SELECT 'role', '', r.rolname::text,
    r.rolsuper::text, r.rolinherit::text, r.rolcreaterole::text,
    r.rolcreatedb::text, r.rolcanlogin::text,
    concat_ws(',', r.rolreplication::text, r.rolbypassrls::text, r.rolconnlimit::text),
    COALESCE((SELECT string_agg(s, ',' ORDER BY s) FROM unnest(COALESCE(r.rolconfig, ARRAY[]::text[])) AS s), '')
  FROM pg_catalog.pg_roles AS r JOIN target_roles AS tr ON tr.role_name = r.rolname

  UNION ALL
  SELECT 'membership', '', member.rolname::text, role.rolname::text,
    grantor.rolname::text, m.admin_option::text, m.inherit_option::text,
    m.set_option::text, '', ''
  FROM pg_catalog.pg_auth_members AS m
  JOIN pg_catalog.pg_roles AS role ON role.oid = m.roleid
  JOIN pg_catalog.pg_roles AS member ON member.oid = m.member
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = m.grantor
  WHERE role.rolname IN (SELECT role_name FROM target_roles)
     OR member.rolname IN (SELECT role_name FROM target_roles)
     OR grantor.rolname IN (SELECT role_name FROM target_roles)

  UNION ALL
  SELECT 'schema', n.nspname::text, n.nspname::text, owner.rolname::text,
    '', '', '', '', '', ''
  FROM pg_catalog.pg_namespace AS n
  JOIN pg_catalog.pg_roles AS owner ON owner.oid = n.nspowner
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname

  UNION ALL
  SELECT 'schema_acl', n.nspname::text, n.nspname::text,
    grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'), acl.privilege_type,
    acl.is_grantable::text, '', '', ''
  FROM pg_catalog.pg_namespace AS n
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE n.nspname IN (SELECT schema_name FROM target_schemas)
     OR grantor.rolname IN (SELECT role_name FROM target_roles)
     OR grantee.rolname IN (SELECT role_name FROM target_roles)

  UNION ALL
  SELECT 'default_acl', COALESCE(n.nspname::text, ''), owner.rolname::text,
    d.defaclobjtype::text, grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'),
    acl.privilege_type, acl.is_grantable::text, '', ''
  FROM pg_catalog.pg_default_acl AS d
  LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid = d.defaclnamespace
  JOIN pg_catalog.pg_roles AS owner ON owner.oid = d.defaclrole
  CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE n.nspname IN (SELECT schema_name FROM target_schemas)
     OR owner.rolname IN (SELECT role_name FROM target_roles)
     OR grantor.rolname IN (SELECT role_name FROM target_roles)
     OR grantee.rolname IN (SELECT role_name FROM target_roles)

  UNION ALL
  SELECT 'type', n.nspname::text, t.typname::text, owner.rolname::text,
    t.typtype::text, t.typcategory::text, t.typnotnull::text,
    COALESCE(pg_catalog.format_type(t.typbasetype, t.typtypmod), ''),
    COALESCE(pg_catalog.pg_get_expr(t.typdefaultbin, 0), t.typdefault, ''),
    concat_ws(',', COALESCE(coll_n.nspname::text || '.' || coll.collname::text, ''), t.typlen::text, t.typbyval::text)
  FROM pg_catalog.pg_type AS t
  JOIN pg_catalog.pg_namespace AS n ON n.oid = t.typnamespace
  JOIN pg_catalog.pg_roles AS owner ON owner.oid = t.typowner
  LEFT JOIN pg_catalog.pg_collation AS coll ON coll.oid = t.typcollation AND t.typcollation <> 0
  LEFT JOIN pg_catalog.pg_namespace AS coll_n ON coll_n.oid = coll.collnamespace
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname
  WHERE t.typtype IN ('d', 'e')

  UNION ALL
  SELECT 'type_acl', n.nspname::text, t.typname::text,
    grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'), acl.privilege_type,
    acl.is_grantable::text, '', '', ''
  FROM pg_catalog.pg_type AS t
  JOIN pg_catalog.pg_namespace AS n ON n.oid = t.typnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE n.nspname IN (SELECT schema_name FROM target_schemas)
     OR grantor.rolname IN (SELECT role_name FROM target_roles)
     OR grantee.rolname IN (SELECT role_name FROM target_roles)

  UNION ALL
  SELECT 'relation', n.nspname::text, c.relname::text, owner.rolname::text,
    c.relkind::text, c.relpersistence::text,
    concat_ws(',', c.relrowsecurity::text, c.relforcerowsecurity::text, c.relreplident::text),
    COALESCE(am.amname::text, ''),
    COALESCE((SELECT string_agg(o, ',' ORDER BY o) FROM unnest(COALESCE(c.reloptions, ARRAY[]::text[])) AS o), ''), ''
  FROM pg_catalog.pg_class AS c
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_roles AS owner ON owner.oid = c.relowner
  LEFT JOIN pg_catalog.pg_am AS am ON am.oid = c.relam
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname
  WHERE c.relkind IN ('r','p','v','m','S','f')

  UNION ALL
  SELECT 'relation_acl', n.nspname::text, c.relname::text,
    grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'), acl.privilege_type,
    acl.is_grantable::text, '', '', ''
  FROM pg_catalog.pg_class AS c
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE c.relkind IN ('r','p','v','m','S','f') AND (
    n.nspname IN (SELECT schema_name FROM target_schemas)
    OR grantor.rolname IN (SELECT role_name FROM target_roles)
    OR grantee.rolname IN (SELECT role_name FROM target_roles))

  UNION ALL
  SELECT 'column', n.nspname::text, c.relname::text || '.' || a.attname::text,
    a.attnum::text, pg_catalog.format_type(a.atttypid, a.atttypmod),
    a.attnotnull::text, a.attidentity::text, a.attgenerated::text,
    COALESCE(pg_catalog.pg_get_expr(ad.adbin, ad.adrelid), ''),
    COALESCE(coll.collname::text, '')
  FROM pg_catalog.pg_attribute AS a
  JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  LEFT JOIN pg_catalog.pg_attrdef AS ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
  LEFT JOIN pg_catalog.pg_collation AS coll ON coll.oid = a.attcollation AND a.attcollation <> 0
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname
  WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f')

  UNION ALL
  SELECT 'column_acl', n.nspname::text, c.relname::text || '.' || a.attname::text,
    grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'), acl.privilege_type,
    acl.is_grantable::text, '', '', ''
  FROM pg_catalog.pg_attribute AS a
  JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE a.attnum > 0 AND NOT a.attisdropped AND (
    n.nspname IN (SELECT schema_name FROM target_schemas)
    OR grantor.rolname IN (SELECT role_name FROM target_roles)
    OR grantee.rolname IN (SELECT role_name FROM target_roles))

  UNION ALL
  SELECT 'constraint', n.nspname::text, c.relname::text || '.' || con.conname::text,
    con.contype::text, con.condeferrable::text, con.condeferred::text,
    con.convalidated::text, pg_catalog.pg_get_constraintdef(con.oid, true),
    COALESCE(fn.nspname::text || '.' || f.relname::text, ''), ''
  FROM pg_catalog.pg_constraint AS con
  JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  LEFT JOIN pg_catalog.pg_class AS f ON f.oid = con.confrelid
  LEFT JOIN pg_catalog.pg_namespace AS fn ON fn.oid = f.relnamespace
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname

  UNION ALL
  SELECT 'index', n.nspname::text, i.relname::text, c.relname::text,
    x.indisunique::text, x.indisprimary::text, x.indisexclusion::text,
    x.indimmediate::text, x.indisvalid::text, pg_catalog.pg_get_indexdef(i.oid)
  FROM pg_catalog.pg_index AS x
  JOIN pg_catalog.pg_class AS i ON i.oid = x.indexrelid
  JOIN pg_catalog.pg_class AS c ON c.oid = x.indrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname

  UNION ALL
  SELECT 'policy', n.nspname::text, c.relname::text || '.' || p.polname::text,
    p.polcmd::text, p.polpermissive::text,
    COALESCE((SELECT string_agg(COALESCE(r.rolname::text, 'PUBLIC'), ',' ORDER BY COALESCE(r.rolname::text, 'PUBLIC')) FROM unnest(p.polroles) AS role_oid LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = role_oid), ''),
    COALESCE(pg_catalog.pg_get_expr(p.polqual, p.polrelid), ''),
    COALESCE(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), ''), '', ''
  FROM pg_catalog.pg_policy AS p
  JOIN pg_catalog.pg_class AS c ON c.oid = p.polrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname

  UNION ALL
  SELECT 'trigger', n.nspname::text, c.relname::text || '.' || t.tgname::text,
    t.tgenabled::text, t.tgisinternal::text, pg_catalog.pg_get_triggerdef(t.oid, true),
    pn.nspname::text || '.' || p.proname::text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
    '', '', ''
  FROM pg_catalog.pg_trigger AS t
  JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
  JOIN pg_catalog.pg_namespace AS pn ON pn.oid = p.pronamespace
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname
  WHERE NOT t.tgisinternal

  UNION ALL
  SELECT 'routine', n.nspname::text,
    p.proname::text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
    owner.rolname::text, l.lanname::text, p.prokind::text,
    concat_ws(',', p.prosecdef::text, p.proleakproof::text, p.proisstrict::text, p.provolatile::text, p.proparallel::text),
    pg_catalog.pg_get_function_result(p.oid),
    COALESCE((SELECT string_agg(s, ',' ORDER BY s) FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS s), ''),
    pg_catalog.pg_get_functiondef(p.oid)
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  JOIN pg_catalog.pg_roles AS owner ON owner.oid = p.proowner
  JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
  JOIN target_schemas AS ts ON ts.schema_name = n.nspname

  UNION ALL
  SELECT 'routine_acl', n.nspname::text,
    p.proname::text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
    grantor.rolname::text, COALESCE(grantee.rolname::text, 'PUBLIC'), acl.privilege_type,
    acl.is_grantable::text, '', '', ''
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
  JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = acl.grantor
  LEFT JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
  WHERE n.nspname IN (SELECT schema_name FROM target_schemas)
     OR grantor.rolname IN (SELECT role_name FROM target_roles)
     OR grantee.rolname IN (SELECT role_name FROM target_roles)
)
SELECT category, schema_name, identity, fact1, fact2, fact3, fact4, fact5, fact6, fact7
FROM catalog_rows
ORDER BY category, schema_name, identity, fact1, fact2, fact3, fact4, fact5, fact6, fact7`

func schema56PostgresAdminPlaneTargetCatalogAuditSQL() string {
	return schema56PostgresAdminPlaneTargetCatalogAuditQuery
}

func schema56PostgresAdminPlaneReadTargetCatalogRows(
	ctx context.Context,
	transaction *sql.Tx,
) (result [][]string, resultErr error) {
	if ctx == nil || ctx.Err() != nil || transaction == nil {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	rows, err := transaction.QueryContext(ctx, schema56PostgresAdminPlaneTargetCatalogAuditSQL())
	if err != nil {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	defer func() {
		if err := rows.Close(); err != nil {
			result = nil
			resultErr = errSchema56PostgresAdminPlaneTargetCatalogAudit
		}
	}()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlaneTargetCatalogRawWidth {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	result = make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, schema56PostgresAdminPlaneTargetCatalogRawWidth)
		destinations := make([]any, len(values))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
		}
		row := make([]string, len(values))
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
			}
			row[index] = value.String
		}
		result = append(result, row)
	}
	if rows.Err() != nil {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return result, nil
}

func schema56PostgresAdminPlaneTargetCatalogRowsSHA256(rows [][]string) ([sha256.Size]byte, error) {
	return schema56PostgresAdminPlaneTargetRowsSHA256(
		rows,
		schema56PostgresAdminPlaneTargetCatalogAuditDomain,
		schema56PostgresAdminPlaneTargetCatalogAuditVersion,
	)
}

func schema56PostgresAdminPlaneTargetRowsSHA256(
	rows [][]string,
	domain string,
	version string,
) ([sha256.Size]byte, error) {
	if len(rows) == 0 {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	if domain == "" || version == "" {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	canonical := make([][]string, len(rows))
	for index, row := range rows {
		if len(row) != schema56PostgresAdminPlaneTargetCatalogRawWidth || row[0] == "" || row[2] == "" {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
		}
		canonical[index] = append([]string(nil), row...)
		for _, cell := range row {
			if len(cell) > 1<<20 {
				return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
			}
		}
	}
	sort.Slice(canonical, func(left, right int) bool {
		leftDigest := schema56CanonicalRowsSHA256([][]string{canonical[left]})
		rightDigest := schema56CanonicalRowsSHA256([][]string{canonical[right]})
		return string(leftDigest[:]) < string(rightDigest[:])
	})
	for index := 1; index < len(canonical); index++ {
		if schema56CanonicalRowsSHA256([][]string{canonical[index-1]}) ==
			schema56CanonicalRowsSHA256([][]string{canonical[index]}) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
		}
	}
	bound := make([][]string, 0, len(canonical)+1)
	bound = append(bound, []string{domain, version})
	bound = append(bound, canonical...)
	return schema56CanonicalRowsSHA256(bound), nil
}

func schema56PostgresAdminPlaneTargetAuthorizationRows(rows [][]string) ([][]string, error) {
	if len(rows) == 0 {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	authorizationCategories := map[string]bool{
		"role": true, "membership": true,
		"schema": true, "schema_acl": true, "default_acl": true,
		"type": true, "type_acl": true,
		"relation": true, "relation_acl": true, "column_acl": true,
		"policy":  true,
		"routine": true, "routine_acl": true,
	}
	result := make([][]string, 0, len(rows))
	for _, row := range rows {
		if len(row) != schema56PostgresAdminPlaneTargetCatalogRawWidth ||
			row[0] == "" || row[2] == "" {
			return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
		}
		if authorizationCategories[row[0]] {
			result = append(result, append([]string(nil), row...))
		}
	}
	if len(result) == 0 {
		return nil, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return result, nil
}

func schema56PostgresAdminPlaneTargetAuthorizationRowsSHA256(
	rows [][]string,
) ([sha256.Size]byte, error) {
	authorizationRows, err := schema56PostgresAdminPlaneTargetAuthorizationRows(rows)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return schema56PostgresAdminPlaneTargetRowsSHA256(
		authorizationRows,
		schema56PostgresAdminPlaneTargetAuthorizationAuditDomain,
		schema56PostgresAdminPlaneTargetAuthorizationAuditVersion,
	)
}

func schema56PostgresAdminPlaneAuditTargetCatalogRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	if len(rows) != schema56PostgresAdminPlaneTargetCatalogExpectedRows {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	digest, err := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(rows)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	expected, ok := schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneTargetCatalogExpectedSHA256,
	)
	if !ok || digest != expected {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return digest, nil
}

func schema56PostgresAdminPlaneAuditTargetAuthorizationRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	authorizationRows, err := schema56PostgresAdminPlaneTargetAuthorizationRows(rows)
	if err != nil || len(authorizationRows) != schema56PostgresAdminPlaneTargetAuthorizationExpectedRows {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	digest, err := schema56PostgresAdminPlaneTargetAuthorizationRowsSHA256(rows)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	expected, ok := schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256,
	)
	if !ok || digest != expected {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return digest, nil
}

func schema56PostgresAdminPlaneAuditTargetCatalog(
	ctx context.Context,
	transaction *sql.Tx,
) ([sha256.Size]byte, error) {
	rows, err := schema56PostgresAdminPlaneReadTargetCatalogRows(ctx, transaction)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetCatalogAudit
	}
	return schema56PostgresAdminPlaneAuditTargetCatalogRows(rows)
}
