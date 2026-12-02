package webhookdispatcherpg

import (
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcher"
)

func TestBoundarySQLPinsExactWorkerIdentity(t *testing.T) {
	for _, required := range []string{
		"w2cpay_worker_login",
		"w2cpay_worker",
		"session_user = 'w2cpay_worker_login'",
		"current_user = session_user",
		"NOT login_role.rolsuper",
		"NOT capability.rolcanlogin",
		"NOT membership.admin_option",
		"membership.inherit_option",
		"NOT membership.set_option",
		"max_prepared_transactions",
		"search_path=pg_catalog, payments, infra, merchant, audit",
	} {
		if !strings.Contains(boundarySQL, required) {
			t.Errorf("boundarySQL missing %q", required)
		}
	}
	if strings.Contains(boundarySQL, "pg_has_role") {
		t.Fatal("boundarySQL accepts transitive role membership")
	}
}

func TestDatabaseCallsUseNarrowSecurityDefinerFunctions(t *testing.T) {
	for query, function := range map[string]string{
		materializeSQL: "webhook.materialize_outbox_events_v1",
		claimSQL:       "webhook.claim_deliveries_v1",
		completeSQL:    "webhook.complete_delivery_v1",
		failSQL:        "webhook.fail_delivery_v1",
	} {
		if !strings.Contains(query, function) {
			t.Errorf("query does not call %s", function)
		}
		upper := strings.ToUpper(query)
		for _, forbidden := range []string{"INSERT ", "UPDATE ", "DELETE ", "TRUNCATE "} {
			if strings.Contains(upper, forbidden) {
				t.Errorf("query contains direct DML %q", forbidden)
			}
		}
	}
}

func TestCompletionStatusMappingFailsClosed(t *testing.T) {
	now := time.Now().UTC()
	result, err := mapCompletionStatus("DELIVERED", true)
	if err != nil || result.Status != webhookdispatcher.CompletionApplied {
		t.Fatalf("delivered = %#v, %v", result, err)
	}
	result, err = mapCompletionStatus("STALE_LEASE", false)
	if err != nil || result.Status != webhookdispatcher.CompletionStaleLease {
		t.Fatalf("stale = %#v, %v", result, err)
	}
	if _, err := mapCompletionStatus("DELIVERED", false); err == nil {
		t.Fatal("delivery without timestamp was accepted")
	}
	if _, err := mapFailureStatus("RETRYING", nil); err == nil {
		t.Fatal("retry without next timestamp was accepted")
	}
	result, err = mapFailureStatus("RETRYING", &now)
	if err != nil || result.Status != webhookdispatcher.CompletionApplied {
		t.Fatalf("retry = %#v, %v", result, err)
	}
	if _, err := mapFailureStatus("DEAD_LETTER", &now); err == nil {
		t.Fatal("dead letter with retry timestamp was accepted")
	}
}
