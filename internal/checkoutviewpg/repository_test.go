package checkoutviewpg

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutview"
)

// stubRow drives FindByTokenHash's single Scan without a live database. A
// per-test scan closure fills the exact destination shapes the repository
// passes (11 *string, *time.Time, **time.Time, two more *string, two **string
// for the nullable URLs, and *[]byte for the transactions jsonb).
type stubRow struct {
	scan func(dest ...any) error
}

func (r stubRow) Scan(dest ...any) error { return r.scan(dest...) }

// stubQueryer records the SQL and arguments of the single QueryRow it receives
// and returns a preset pgx.Row.
type stubQueryer struct {
	row     pgx.Row
	gotSQL  string
	gotArgs []any
	calls   int
}

func (q *stubQueryer) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.calls++
	q.gotSQL = sql
	q.gotArgs = args
	return q.row
}

func ptr(s string) *string { return &s }

// projectionScan fills the 18 destinations in the order the definer function
// returns them. Callers control the nullable URLs, paid_at and the raw
// transactions jsonb; the scalar identity fields are fixed.
func projectionScan(logoURL, returnURL *string, paidAt *time.Time, txJSON []byte) func(dest ...any) error {
	return func(dest ...any) error {
		if len(dest) != 18 {
			return errors.New("unexpected scan arity")
		}
		*(dest[0].(*string)) = "inv_public"
		*(dest[1].(*string)) = "order_public"
		*(dest[2].(*string)) = "PAID"
		*(dest[3].(*string)) = "TRON"
		*(dest[4].(*string)) = "USDT"
		*(dest[5].(*string)) = "TAddress"
		*(dest[6].(*string)) = "10.0001"
		*(dest[7].(*string)) = "10.0001"
		*(dest[8].(*string)) = "EXACT"
		*(dest[9].(*string)) = "10.00"
		*(dest[10].(*string)) = "USD"
		*(dest[11].(*time.Time)) = time.Unix(1700000000, 0).UTC()
		*(dest[12].(**time.Time)) = paidAt
		*(dest[13].(*string)) = "Merchant"
		*(dest[14].(*string)) = "Store"
		*(dest[15].(**string)) = logoURL
		*(dest[16].(**string)) = returnURL
		*(dest[17].(*[]byte)) = txJSON
		return nil
	}
}

func newTestRepository(t *testing.T, q Queryer) *Repository {
	t.Helper()
	repository, err := New(q)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return repository
}

func TestFindByTokenHashDecodesProjectionAndTransactions(t *testing.T) {
	paidAt := time.Unix(1700000500, 0).UTC()
	q := &stubQueryer{row: stubRow{scan: projectionScan(
		ptr("https://cdn.example.com/logo.png"),
		ptr("https://shop.example.com/return"),
		&paidAt,
		[]byte(`[{"txid":"aa","amount":"1.5"},{"txid":"bb","amount":"2.0"}]`),
	)}}
	repository := newTestRepository(t, q)

	var hash [32]byte
	hash[0], hash[31] = 0x11, 0x22
	view, err := repository.FindByTokenHash(context.Background(), hash)
	if err != nil {
		t.Fatalf("FindByTokenHash: %v", err)
	}

	if view.InvoiceNo != "inv_public" || view.OrderID != "order_public" || view.Status != "PAID" ||
		view.Network != "TRON" || view.Asset != "USDT" || view.Address != "TAddress" ||
		view.ExpectedAmount != "10.0001" || view.ReceivedAmount != "10.0001" ||
		view.FundingOutcome != "EXACT" || view.PricingAmount != "10.00" || view.PricingCurrency != "USD" ||
		view.Merchant.Name != "Merchant" || view.Store.Name != "Store" {
		t.Fatalf("scalar projection mismatch: %+v", view)
	}
	if view.NetworkLabel != "TRON (TRC20)" {
		t.Fatalf("network label not derived: %q", view.NetworkLabel)
	}
	if view.PaidAt == nil || !view.PaidAt.Equal(paidAt) {
		t.Fatalf("paid_at not scanned: %v", view.PaidAt)
	}
	if view.Store.LogoURL == nil || *view.Store.LogoURL != "https://cdn.example.com/logo.png" {
		t.Fatalf("https logo url not preserved: %v", view.Store.LogoURL)
	}
	if view.ReturnURL == nil || *view.ReturnURL != "https://shop.example.com/return" {
		t.Fatalf("https return url not preserved: %v", view.ReturnURL)
	}
	if len(view.Transactions) != 2 ||
		view.Transactions[0] != (checkoutview.Transaction{TxID: "aa", Amount: "1.5"}) ||
		view.Transactions[1] != (checkoutview.Transaction{TxID: "bb", Amount: "2.0"}) {
		t.Fatalf("transactions not decoded in order: %+v", view.Transactions)
	}

	// The read must go through the definer function and bind the raw 32-byte
	// token hash as the sole argument — never the internal invoice id.
	if q.calls != 1 || !strings.Contains(q.gotSQL, "payments.checkout_view_by_token_hash_v1") {
		t.Fatalf("did not call the definer once: calls=%d sql=%q", q.calls, q.gotSQL)
	}
	if len(q.gotArgs) != 1 {
		t.Fatalf("expected exactly one bound arg, got %v", q.gotArgs)
	}
	bound, ok := q.gotArgs[0].([]byte)
	if !ok || len(bound) != 32 || bound[0] != 0x11 || bound[31] != 0x22 {
		t.Fatalf("token hash not bound as 32 raw bytes: %v", q.gotArgs[0])
	}
}

func TestFindByTokenHashEmptyTransactionsIsNonNilSlice(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: projectionScan(nil, nil, nil, []byte("[]"))}}
	repository := newTestRepository(t, q)

	view, err := repository.FindByTokenHash(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("FindByTokenHash: %v", err)
	}
	if view.Transactions == nil || len(view.Transactions) != 0 {
		t.Fatalf("empty jsonb must decode to a non-nil empty slice, got %#v", view.Transactions)
	}
	if view.PaidAt != nil {
		t.Fatalf("nil paid_at must stay nil, got %v", view.PaidAt)
	}
}

func TestFindByTokenHashStripsNonHTTPSURLs(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: projectionScan(
		ptr("http://insecure.example.com/logo.png"),
		ptr("javascript:alert(1)"),
		nil,
		[]byte("[]"),
	)}}
	repository := newTestRepository(t, q)

	view, err := repository.FindByTokenHash(context.Background(), [32]byte{})
	if err != nil {
		t.Fatalf("FindByTokenHash: %v", err)
	}
	if view.Store.LogoURL != nil {
		t.Fatalf("non-https logo url must be stripped, got %v", *view.Store.LogoURL)
	}
	if view.ReturnURL != nil {
		t.Fatalf("non-https return url must be stripped, got %v", *view.ReturnURL)
	}
}

func TestFindByTokenHashInvalidTransactionsJSONIsUnavailable(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: projectionScan(nil, nil, nil, []byte("{not-an-array"))}}
	repository := newTestRepository(t, q)

	_, err := repository.FindByTokenHash(context.Background(), [32]byte{})
	if !errors.Is(err, checkoutview.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
}

func TestFindByTokenHashNoRowsIsNotFound(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: func(...any) error { return pgx.ErrNoRows }}}
	repository := newTestRepository(t, q)

	_, err := repository.FindByTokenHash(context.Background(), [32]byte{})
	if !errors.Is(err, checkoutview.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestFindByTokenHashScanErrorIsUnavailable(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: func(...any) error { return errors.New("connection reset") }}}
	repository := newTestRepository(t, q)

	_, err := repository.FindByTokenHash(context.Background(), [32]byte{})
	if !errors.Is(err, checkoutview.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
}

func TestFindByTokenHashContextCancellationIssuesNoQuery(t *testing.T) {
	q := &stubQueryer{row: stubRow{scan: func(...any) error {
		t.Fatal("query issued despite a cancelled context")
		return nil
	}}}
	repository := newTestRepository(t, q)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repository.FindByTokenHash(ctx, [32]byte{})
	if !errors.Is(err, checkoutview.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
	if q.calls != 0 {
		t.Fatalf("a cancelled context still issued a query: calls=%d", q.calls)
	}
}

func TestNewRejectsNilQueryer(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, checkoutview.ErrInvalidConfiguration) {
		t.Fatalf("got %v, want ErrInvalidConfiguration", err)
	}
	var typedNil *stubQueryer
	if _, err := New(typedNil); !errors.Is(err, checkoutview.ErrInvalidConfiguration) {
		t.Fatalf("typed-nil got %v, want ErrInvalidConfiguration", err)
	}
}
