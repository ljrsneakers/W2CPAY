package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneExternalCurrentPrimaryBindingTransactionFixture struct {
	rows          [][]string
	err           error
	query         string
	capability    schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
	closeLifetime *schema56PostgresExternalAdminPlaneLeaseLifetime
}

func (fixture *schema56PostgresAdminPlaneExternalCurrentPrimaryBindingTransactionFixture) loadExternalCurrentPrimaryIdentityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.capability = capability
	fixture.query = query
	if fixture.closeLifetime != nil {
		fixture.closeLifetime.close()
	}
	return fixture.rows, fixture.err
}

func schema56PostgresAdminPlaneOpenLeaseEvidence(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
) schema56PostgresExternalAdminPlaneLeaseEvidence {
	t.Helper()
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	evidence.lifetime = schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	return evidence
}

func TestSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingSQLIsFixed(t *testing.T) {
	t.Parallel()
	query := schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditSQL()
	for _, exact := range []string{
		"FROM pg_catalog.pg_control_system() AS control",
		"JOIN pg_catalog.pg_database AS database ON database.datname = pg_catalog.current_database()",
		"ORDER BY control.system_identifier,database.oid,database.datname",
	} {
		if strings.Count(query, exact) != 1 {
			t.Fatalf("external current-primary SQL count %q = %d", exact, strings.Count(query, exact))
		}
	}
	for _, forbidden := range []string{
		"statement_timestamp()", "clock_timestamp()", "current_timestamp",
		" LIMIT ", " OFFSET ", " UPDATE ", " INSERT ", " DELETE ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("external current-primary SQL contains unsafe shortcut %q", forbidden)
		}
	}
}

func TestSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingRequiresOpenLeaseLifetime(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	lease := schema56PostgresAdminPlaneOpenLeaseEvidence(t, selector)
	transition := sha256.Sum256([]byte("external-current-primary-binding"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	rows := [][]string{{
		selector.clusterSystemID,
		strconv.FormatUint(uint64(selector.targetDatabaseOID), 10),
		selector.targetDatabaseName,
	}}
	fixture := &schema56PostgresAdminPlaneExternalCurrentPrimaryBindingTransactionFixture{rows: rows}
	digest, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(
		context.Background(), capability, selector, lease, fixture,
	)
	if err != nil || digest == ([sha256.Size]byte{}) ||
		fixture.query != schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditSQL() ||
		fixture.capability.state != capability.state {
		t.Fatalf("external current-primary binding = %x/%v query=%t capability=%t", digest, err, fixture.query != "", fixture.capability.state == capability.state)
	}

	lease.lifetime.close()
	if digest, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(context.Background(), capability, selector, lease, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit) || digest != ([sha256.Size]byte{}) {
		t.Fatalf("closed lifetime = %x/%v", digest, err)
	}
	lease = schema56PostgresAdminPlaneOpenLeaseEvidence(t, selector)
	fixture.closeLifetime = lease.lifetime
	if digest, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(context.Background(), capability, selector, lease, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit) || digest != ([sha256.Size]byte{}) {
		t.Fatalf("lifetime closed during query = %x/%v", digest, err)
	}
}

func TestSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingRefusesIdentityDrift(t *testing.T) {
	t.Parallel()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	valid := []string{
		selector.clusterSystemID,
		strconv.FormatUint(uint64(selector.targetDatabaseOID), 10),
		selector.targetDatabaseName,
	}
	for name, rows := range map[string][][]string{
		"empty":        nil,
		"short":        {valid[:2]},
		"duplicate":    {append([]string(nil), valid...), append([]string(nil), valid...)},
		"cluster":      {{"1", valid[1], valid[2]}},
		"oid":          {{valid[0], "0", valid[2]}},
		"oid encoding": {{valid[0], "0" + valid[1], valid[2]}},
		"database":     {{valid[0], valid[1], valid[2] + "_other"}},
	} {
		lease := schema56PostgresAdminPlaneOpenLeaseEvidence(t, selector)
		if digest, err := schema56PostgresAdminPlaneClassifyExternalCurrentPrimaryBindingRows(selector, lease, rows); !errors.Is(err, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
}
