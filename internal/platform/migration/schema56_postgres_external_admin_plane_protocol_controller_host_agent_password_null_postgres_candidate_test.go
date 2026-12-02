package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerFake struct {
	testing *testing.T
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate
	calls   int
	null    int64
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerFake) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) pgx.Row {
	fake.calls++
	if fake.calls == 1 {
		if len(arguments) != 0 || !strings.Contains(query, "session_user::text") ||
			!strings.Contains(query, "role_state.rolsuper") {
			fake.testing.Fatal("unexpected administrator identity query")
		}
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRowFake{
			scan: func(destinations ...any) error {
				if len(destinations) != 10 {
					return errors.New("identity destination count")
				}
				*destinations[0].(*string) = fake.request.selector.clusterSystemID
				*destinations[1].(*uint32) = fake.request.selector.targetDatabaseOID
				*destinations[2].(*string) = fake.request.selector.targetDatabaseName
				*destinations[3].(*string) = fake.request.expectedAdminRole
				*destinations[4].(*string) = fake.request.expectedAdminRole
				*destinations[5].(*bool) = true
				*destinations[6].(*bool) = true
				*destinations[7].(*bool) = false
				*destinations[8].(*bool) = false
				*destinations[9].(*int) = 160014
				return nil
			},
		}
	}
	if len(arguments) != 2 || !strings.Contains(query, "pg_catalog.pg_authid") ||
		!strings.Contains(query, "auth.rolpassword IS NULL") {
		fake.testing.Fatal("unexpected password-null query")
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRowFake{
		scan: func(destinations ...any) error {
			count := int64(len(fake.request.roles))
			*destinations[0].(*int64) = count
			*destinations[1].(*int64) = count
			*destinations[2].(*int64) = fake.null
			return nil
		},
	}
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRowFake struct {
	scan func(...any) error
}

func (row schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRowFake) Scan(
	destinations ...any,
) error {
	return row.scan(destinations...)
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestation(t *testing.T) {
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestForTest(t)
	queryer := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerFake{
		testing: t, request: request, null: int64(len(request.roles)),
	}
	attestation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		context.Background(), queryer, request,
	)
	if err != nil {
		t.Fatal(err)
	}
	if queryer.calls != 2 ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
			request, attestation,
		) != nil {
		t.Fatal("password-null attestation did not validate")
	}
	drift := attestation
	drift.roleCount++
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, drift,
	) == nil {
		t.Fatal("accepted role-count drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationRefusesIncompleteTruth(t *testing.T) {
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestForTest(t)
	queryer := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerFake{
		testing: t, request: request, null: int64(len(request.roles) - 1),
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		context.Background(), queryer, request,
	); err == nil {
		t.Fatal("accepted one non-null role password")
	}
	invalid := request
	invalid.expectedAdminRole = schema56PostgresExpectedMigrationRole
	if _, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(invalid); err == nil {
		t.Fatal("accepted migration owner as external administrator")
	}
	invalid = request
	invalid.roleACLFenceSHA256 = [sha256.Size]byte{}
	if _, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(invalid); err == nil {
		t.Fatal("accepted an unbound role/ACL fence")
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestForTest(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate {
	t.Helper()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	roles := make([]schema56PostgresRoleACLFenceRoleBinding, 0, 27)
	roles = append(roles, schema56PostgresRoleACLFenceRoleBinding{
		Name: schema56PostgresExpectedMigrationRole,
		OID:  1000,
	})
	for index := 1; index < 27; index++ {
		roles = append(roles, schema56PostgresRoleACLFenceRoleBinding{
			Name: "w2cpay_password_null_role_" + string(rune('a'+index-1)),
			OID:  uint32(1000 + index),
		})
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{
		selector:           selector,
		expectedAdminRole:  "w2cpay_schema56_external_admin",
		roleACLFenceSHA256: sha256.Sum256([]byte("role-acl-fence-receipt")),
		roles:              roles,
	}
}
