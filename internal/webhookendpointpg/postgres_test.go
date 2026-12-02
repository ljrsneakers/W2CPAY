package webhookendpointpg

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
)

type scanFunc func(...any) error

func (f scanFunc) Scan(v ...any) error { return f(v...) }

type call struct {
	q string
	a []any
}
type stub struct {
	calls []call
	row   rowScanner
}

func (s *stub) QueryRow(_ context.Context, q string, a ...any) rowScanner {
	s.calls = append(s.calls, call{q, append([]any(nil), a...)})
	return s.row
}

func endpointScan(status, issuance string, replayed bool) scanFunc {
	return func(v ...any) error {
		if len(v) != 15 {
			return errors.New("wrong projection")
		}
		*v[0].(*string) = status
		*v[1].(*bool) = replayed
		*v[2].(*string) = issuance
		vals := []string{"018f0000-0000-7000-8000-000000000001", "whep_01K00000000000000000000000", "018f0000-0000-7000-8000-000000000002", "018f0000-0000-7000-8000-000000000003", "https://example.com/hook", "orders", webhookendpoint.StatusPendingVerify}
		for i, x := range vals {
			*v[3+i].(*string) = x
		}
		*v[10].(*bool) = false
		*v[11].(*int32) = 1
		*v[12].(*int64) = 1
		now := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
		*v[13].(*time.Time) = now
		*v[14].(*time.Time) = now
		return nil
	}
}

func TestBoundaryPinsLoginCapabilitySearchPathAndNoTableGrant(t *testing.T) {
	s := &stub{row: scanFunc(func(v ...any) error {
		*v[0].(*string) = apiLoginRole
		*v[1].(*string) = apiLoginRole
		*v[2].(*bool) = true
		return nil
	})}
	r, _ := newRepository(s)
	if err := r.CheckBoundary(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := strings.ToLower(boundarySQL)
	for _, want := range []string{"w2cpay_api_login", "w2cpay_api", "pg_catalog.pg_auth_members", "membership.inherit_option", "not membership.set_option", "current_setting('search_path')", "information_schema.role_table_grants", "table_schema='webhook'"} {
		if !strings.Contains(n, want) {
			t.Fatalf("boundary lacks %q", want)
		}
	}
	for _, bad := range []string{"webhook.endpoints", " insert ", " update ", " delete "} {
		if strings.Contains(n, bad) {
			t.Fatalf("boundary contains %q", bad)
		}
	}
}

func TestCreateUsesAggregateV2AndRequiresIssuanceEcho(t *testing.T) {
	issuance := "018f0000-0000-7000-8000-000000000009"
	s := &stub{row: endpointScan(webhookendpoint.ResultCreated, issuance, false)}
	r, _ := newRepository(s)
	h := sha256.Sum256([]byte("x"))
	c := webhookendpoint.CreateRepositoryCommand{CreateCommand: webhookendpoint.CreateCommand{Security: webhookendpoint.SecurityContext{ActorID: "018f0000-0000-7000-8000-000000000004", SessionID: "018f0000-0000-7000-8000-000000000005", RequestID: "req", StepUpProofHash: h, StepUpBindingHash: h, RawBodyHash: h, IdempotencyKeyHash: h, ClientIP: netip.MustParseAddr("203.0.113.10"), UserAgent: "test"}, MerchantID: "018f0000-0000-7000-8000-000000000002", StoreID: "018f0000-0000-7000-8000-000000000003", EndpointNo: "whep_01K00000000000000000000000", URL: "https://example.com/hook", Description: "orders"}, EndpointID: "018f0000-0000-7000-8000-000000000001", IssuanceID: issuance, Secret: webhookendpoint.SecretRecord{Envelope: webhooksecret.Envelope{Ciphertext: make([]byte, 48), Nonce: make([]byte, 12), KeyVersion: 1}}}
	got, err := r.Create(context.Background(), c)
	if err != nil || got.IssuanceID != issuance {
		t.Fatalf("got %#v %v", got, err)
	}
	if len(s.calls) != 1 || s.calls[0].q != createSQL || len(s.calls[0].a) != 22 {
		t.Fatalf("call %#v", s.calls)
	}
	s.row = endpointScan(webhookendpoint.ResultCreated, "wrong", false)
	if _, err = r.Create(context.Background(), c); !errors.Is(err, webhookendpoint.ErrUnavailable) {
		t.Fatalf("issuance mismatch %v", err)
	}
}

func TestReplayCannotEchoIssuance(t *testing.T) {
	s := &stub{row: endpointScan(webhookendpoint.ResultReplayed, "leak", true)}
	r, _ := newRepository(s)
	if _, err := r.scanResult(context.Background(), "test", createSQL, "wanted"); !errors.Is(err, webhookendpoint.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestErrorMapping(t *testing.T) {
	for _, x := range []struct {
		code string
		want error
	}{{"W2V01", webhookendpoint.ErrConflict}, {"23505", webhookendpoint.ErrConflict}, {"40001", webhookendpoint.ErrUnavailable}, {"XX000", webhookendpoint.ErrUnavailable}} {
		err := dbError(context.Background(), "op", &pgconn.PgError{Code: x.code})
		if !errors.Is(err, x.want) {
			t.Errorf("%s: %v", x.code, err)
		}
	}
}

func TestSQLContractsNeverReadTablesDirectly(t *testing.T) {
	for name, q := range map[string]string{"resolve": resolveSQL, "create": createSQL, "activate": activateSQL, "rotate": rotateSQL, "disable": disableSQL} {
		n := strings.ToLower(q)
		if !strings.Contains(n, "webhook.") || !strings.Contains(n, "_v2(") {
			t.Errorf("%s is not V2 function", name)
		}
		for _, bad := range []string{" from webhook.endpoints", " join webhook.", " insert ", " update ", " delete "} {
			if strings.Contains(n, bad) {
				t.Errorf("%s contains direct access %q", name, bad)
			}
		}
	}
}
