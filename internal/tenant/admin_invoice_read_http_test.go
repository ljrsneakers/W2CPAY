package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const adminInvoiceReadTestNo = "inv_0123456789abcdef"

type adminInvoiceReaderFake struct {
	page          Page[Invoice]
	invoice       Invoice
	history       Page[InvoiceStatusHistoryEntry]
	err           error
	calls         int
	gotAuth       *auth.Authorization
	gotInvoiceNo  string
	gotListOpts   ListOptions
	gotFilter     OrderListFilter
	gotHistoryOpt ListOptions
}

func (f *adminInvoiceReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions, filter OrderListFilter) (Page[Invoice], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	f.gotFilter = filter
	return f.page, f.err
}

func (f *adminInvoiceReaderFake) Resolve(_ context.Context, a *auth.Authorization, invoiceNo string) (Invoice, error) {
	f.calls++
	f.gotAuth = a
	f.gotInvoiceNo = invoiceNo
	return f.invoice, f.err
}

func (f *adminInvoiceReaderFake) ListStatusHistory(_ context.Context, a *auth.Authorization, invoiceNo string, options ListOptions) (Page[InvoiceStatusHistoryEntry], error) {
	f.calls++
	f.gotAuth = a
	f.gotInvoiceNo = invoiceNo
	f.gotHistoryOpt = options
	return f.history, f.err
}

func newAdminInvoiceReadTestHandler(t *testing.T, reader AdminInvoiceReader, principals auth.AdminRequestPrincipalProvider) *AdminInvoiceReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminInvoiceReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct invoice read handler: %v", err)
	}
	return handler
}

// adminInvoiceReadTestAuthorization 授予平台范围的 invoice.read。
func adminInvoiceReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionInvoiceRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionInvoiceRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminInvoiceReadDetailRequest(invoiceNo string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/invoices/"+invoiceNo, nil)
	request.SetPathValue("invoice_no", invoiceNo)
	return request
}

func adminInvoiceReadHistoryRequest(invoiceNo string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/invoices/"+invoiceNo+"/status-history", nil)
	request.SetPathValue("invoice_no", invoiceNo)
	return request
}

func adminInvoiceReadSampleInvoice() Invoice {
	detected := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return Invoice{
		InvoiceNo:              adminInvoiceReadTestNo,
		PaymentID:              "pay_public0001",
		AttemptNo:              1,
		Network:                "TRON",
		Asset:                  "USDT",
		TokenContract:          "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		AssetDecimals:          6,
		PaymentAddress:         "TJRabcdefghijklmnopqrstuvwxyz01234",
		BasePaymentAmount:      "100.000000000000000000",
		ExpectedPaymentAmount:  "100.120000000000000000",
		ReceivedPaymentAmount:  "0.000000000000000000",
		ConfirmedPaymentAmount: "0.000000000000000000",
		ExchangeRate:           "7.230000000000000000",
		RateSource:             "reference-desk",
		Status:                 "PENDING",
		FundingOutcome:         "NONE",
		ReviewRequired:         false,
		Version:                1,
		CreatedAt:              time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		DetectedAt:             &detected,
		ExpiresAt:              time.Date(2026, 1, 2, 3, 30, 0, 0, time.UTC),
		MatchingUntil:          time.Date(2026, 1, 2, 3, 40, 0, 0, time.UTC),
		ReuseAfter:             time.Date(2026, 1, 2, 3, 50, 0, 0, time.UTC),
		UpdatedAt:              time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID、结账令牌、client_ip 或
// metadata_snapshot。
func assertInvoiceResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "store_id", "wallet_id", "chain_asset_id",
		"payment_intent_id", "exchange_rate_quote_id", "supersedes_invoice_id",
		"checkout_token", "payment_address_canonical", "client_ip",
		"metadata_snapshot", "cause_id", "actor_user_id", "snapshot",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminInvoiceReadHTTPDetailOmitsInternalIdentifiers(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	reader := &adminInvoiceReaderFake{invoice: adminInvoiceReadSampleInvoice()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminInvoiceReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetInvoice(recorder, adminInvoiceReadDetailRequest(adminInvoiceReadTestNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotInvoiceNo != adminInvoiceReadTestNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertInvoiceResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			InvoiceNo             string `json:"invoice_no"`
			PaymentID             string `json:"payment_id"`
			Status                string `json:"status"`
			ExpectedPaymentAmount string `json:"expected_payment_amount"`
			Version               int64  `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || envelope.Data.InvoiceNo != adminInvoiceReadTestNo ||
		envelope.Data.PaymentID != "pay_public0001" || envelope.Data.Status != "PENDING" ||
		envelope.Data.ExpectedPaymentAmount != "100.120000000000000000" || envelope.Data.Version != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

func TestAdminInvoiceReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	reader := &adminInvoiceReaderFake{page: Page[Invoice]{
		Items:      []Invoice{adminInvoiceReadSampleInvoice()},
		NextCursor: adminInvoiceReadTestNo,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminInvoiceReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/invoices?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListInvoices(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertInvoiceResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items      []map[string]any `json:"items"`
			NextCursor string           `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 || envelope.Data.NextCursor != adminInvoiceReadTestNo {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

func TestAdminInvoiceReadHTTPStatusHistoryOmitsInternalIdentifiers(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	reader := &adminInvoiceReaderFake{history: Page[InvoiceStatusHistoryEntry]{
		Items: []InvoiceStatusHistoryEntry{{
			FromStatus:     "PENDING",
			ToStatus:       "DETECTED",
			InvoiceVersion: 2,
			CauseType:      "CHAIN_EVENT",
			ActorType:      "SYSTEM",
			ReasonCode:     "payment_detected",
			Reason:         "observed inbound transfer",
			CreatedAt:      time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		}},
		NextCursor: "2",
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminInvoiceReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.ListStatusHistory(recorder, adminInvoiceReadHistoryRequest(adminInvoiceReadTestNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || reader.gotInvoiceNo != adminInvoiceReadTestNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertInvoiceResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ToStatus       string `json:"to_status"`
				InvoiceVersion int64  `json:"invoice_version"`
				CauseType      string `json:"cause_type"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 ||
		envelope.Data.Items[0].ToStatus != "DETECTED" || envelope.Data.Items[0].InvoiceVersion != 2 ||
		envelope.Data.Items[0].CauseType != "CHAIN_EVENT" || envelope.Data.NextCursor != "2" {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminInvoiceReadHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminInvoiceReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminInvoiceReadTestAuthorization(t)}}
			handler := newAdminInvoiceReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.GetInvoice(recorder, adminInvoiceReadDetailRequest(adminInvoiceReadTestNo))

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/路径参数非法时必须先于主体解析和服务层被拒绝。
func TestAdminInvoiceReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		invoiceNo string
		want      int
	}{
		{"wrong method", http.MethodPost, adminInvoiceReadTestNo, http.StatusMethodNotAllowed},
		{"invalid invoice_no", http.MethodGet, "not-an-invoice", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminInvoiceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminInvoiceReadTestAuthorization(t)}}
			handler := newAdminInvoiceReadTestHandler(t, reader, principals)

			request := adminInvoiceReadDetailRequest(c.invoiceNo)
			request.Method = c.method
			recorder := httptest.NewRecorder()
			handler.GetInvoice(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 可选过滤参数（status / created_from / created_to）被正确解析并透传给服务层；
// 不带过滤参数时保持零值过滤器（IsZero）——既有无过滤语义不变。
func TestAdminInvoiceReadHTTPListForwardsFilter(t *testing.T) {
	from := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		query string
		check func(t *testing.T, got OrderListFilter)
	}{
		{
			name:  "no filter unchanged",
			query: "limit=25&cursor=" + adminInvoiceReadTestNo,
			check: func(t *testing.T, got OrderListFilter) {
				if !got.IsZero() {
					t.Fatalf("filter not zero: %#v", got)
				}
			},
		},
		{
			name:  "status filter applied",
			query: "status=PAID",
			check: func(t *testing.T, got OrderListFilter) {
				if got.Status != "PAID" || got.CreatedFrom != nil || got.CreatedTo != nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
			},
		},
		{
			name:  "created range applied",
			query: "created_from=2024-01-01T00:00:00Z&created_to=2024-02-01T00:00:00Z",
			check: func(t *testing.T, got OrderListFilter) {
				if got.Status != "" || got.CreatedFrom == nil || got.CreatedTo == nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
				if !got.CreatedFrom.Equal(from) || got.CreatedFrom.Location().String() != "UTC" {
					t.Fatalf("created_from mismatch: %#v", got.CreatedFrom)
				}
				if !got.CreatedTo.Equal(to) || got.CreatedTo.Location().String() != "UTC" {
					t.Fatalf("created_to mismatch: %#v", got.CreatedTo)
				}
			},
		},
		{
			name:  "external order id applied",
			query: "external_order_id=ORD-12345",
			check: func(t *testing.T, got OrderListFilter) {
				if got.ExternalOrderID != "ORD-12345" ||
					got.Status != "" || got.CreatedFrom != nil || got.CreatedTo != nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
			},
		},
		{
			name:  "funding outcome applied",
			query: "funding_outcome=OVERPAID",
			check: func(t *testing.T, got OrderListFilter) {
				if got.FundingOutcome != "OVERPAID" ||
					got.Status != "" || got.ExternalOrderID != "" ||
					got.CreatedFrom != nil || got.CreatedTo != nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
			},
		},
		{
			name:  "review required true applied",
			query: "review_required=true",
			check: func(t *testing.T, got OrderListFilter) {
				if got.ReviewRequired == nil || *got.ReviewRequired != true ||
					got.Status != "" || got.FundingOutcome != "" ||
					got.ExternalOrderID != "" || got.CreatedFrom != nil || got.CreatedTo != nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
			},
		},
		{
			name:  "review required false applied",
			query: "review_required=false",
			check: func(t *testing.T, got OrderListFilter) {
				if got.ReviewRequired == nil || *got.ReviewRequired != false ||
					got.Status != "" || got.FundingOutcome != "" ||
					got.ExternalOrderID != "" || got.CreatedFrom != nil || got.CreatedTo != nil {
					t.Fatalf("unexpected filter: %#v", got)
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			authorization := adminInvoiceReadTestAuthorization(t)
			reader := &adminInvoiceReaderFake{page: Page[Invoice]{
				Items: []Invoice{adminInvoiceReadSampleInvoice()},
			}}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
			handler := newAdminInvoiceReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/invoices?"+c.query, nil)
			recorder := httptest.NewRecorder()
			handler.ListInvoices(recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
			c.check(t, reader.gotFilter)
			assertInvoiceResponseHasNoInternalLeak(t, recorder.Body.String())
		})
	}
}

// 非法过滤参数与未知查询参数必须先于主体解析和服务层被拒为 400。
func TestAdminInvoiceReadHTTPListRejectsInvalidFilter(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"invalid status", "status=NOPE"},
		{"invalid time", "created_from=not-a-time"},
		{"inverted range", "created_from=2024-02-01T00:00:00Z&created_to=2024-01-01T00:00:00Z"},
		{"empty external order id", "external_order_id="},
		{"oversized external order id", "external_order_id=" + strings.Repeat("x", 129)},
		{"untrimmed external order id", "external_order_id=%20abc"},
		{"invalid funding outcome", "funding_outcome=NOPE"},
		{"empty funding outcome", "funding_outcome="},
		{"lowercase funding outcome", "funding_outcome=overpaid"},
		{"invalid review required", "review_required=yes"},
		{"empty review required", "review_required="},
		{"uppercase review required", "review_required=TRUE"},
		{"numeric review required", "review_required=1"},
		{"unknown query param", "foo=bar"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminInvoiceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminInvoiceReadTestAuthorization(t)}}
			handler := newAdminInvoiceReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/invoices?"+c.query, nil)
			recorder := httptest.NewRecorder()
			handler.ListInvoices(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
