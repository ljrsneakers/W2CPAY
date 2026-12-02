package checkoutview

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type repoStub struct {
	view  View
	err   error
	calls int
}

func (r *repoStub) FindByTokenHash(context.Context, [32]byte) (View, error) {
	r.calls++
	return r.view, r.err
}

type limiterStub struct {
	allowed bool
	retry   time.Duration
	err     error
	calls   int
}

func (l *limiterStub) Allow(context.Context, string, [32]byte) (bool, time.Duration, error) {
	l.calls++
	return l.allowed, l.retry, l.err
}
func validCarrier() string {
	return tokenPrefix + base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
}
func validCheckoutView(status string) View {
	return View{InvoiceNo: "inv_public", OrderID: "order_public", Status: status, FundingOutcome: "EXACT", Network: "TRON", NetworkLabel: "TRON (TRC20)", Asset: "USDT", Address: "TAddress", ExpectedAmount: "10.0001", ReceivedAmount: "10.0001", PricingAmount: "10.00", PricingCurrency: "USD", ExpiresAt: time.Now().Add(time.Minute), Merchant: Brand{Name: "Merchant"}, Store: StoreBrand{Name: "Store"}}
}

func TestHandlerPaidIsPaymentFactNotFulfillment(t *testing.T) {
	repo := &repoStub{view: validCheckoutView("PAID")}
	limiter := &limiterStub{allowed: true}
	service, _ := NewService(repo)
	handler, _ := NewHandler(service, limiter, 2*time.Second)
	req := httptest.NewRequest(http.MethodGet, PathPrefix+validCarrier(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(body, `"payment_success":true`) || !strings.Contains(body, `"requires_review":false`) || !strings.Contains(body, `"fulfillment_confirmed":false`) || strings.Contains(body, "merchant_id") {
		t.Fatalf("response=%d %s", rec.Code, body)
	}
}

func TestPendingProjectionIsNeitherSuccessNorReview(t *testing.T) {
	view := validCheckoutView("PENDING")
	view.FundingOutcome = "NONE"
	repo := &repoStub{view: view}
	service, _ := NewService(repo)
	result, _, err := service.Get(context.Background(), validCarrier())
	if err != nil || result.PaymentSuccess || result.RequiresReview || result.FulfillmentConfirmed {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestHandlerReviewStatesAreNotSuccess(t *testing.T) {
	for _, status := range []string{"OVERPAID", "MANUAL_REVIEW"} {
		t.Run(status, func(t *testing.T) {
			repo := &repoStub{view: validCheckoutView(status)}
			limiter := &limiterStub{allowed: true}
			service, _ := NewService(repo)
			handler, _ := NewHandler(service, limiter, time.Second)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, PathPrefix+validCarrier(), nil))
			if !strings.Contains(rec.Body.String(), `"payment_success":false`) {
				t.Fatal(rec.Body.String())
			}
		})
	}
}

func TestPaidPostPaymentOverageRemainsPaymentFactAndRequiresReview(t *testing.T) {
	view := validCheckoutView("PAID")
	view.FundingOutcome = "OVERPAID"
	repo := &repoStub{view: view}
	service, _ := NewService(repo)
	result, _, err := service.Get(context.Background(), validCarrier())
	if err != nil || !result.PaymentSuccess || !result.RequiresReview || result.FulfillmentConfirmed {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestHandlerRejectsMalformedWithoutLookupAndFailsRateLimitClosed(t *testing.T) {
	repo := &repoStub{view: validCheckoutView("PENDING")}
	limiter := &limiterStub{allowed: true}
	service, _ := NewService(repo)
	handler, _ := NewHandler(service, limiter, time.Second)
	for _, path := range []string{PathPrefix + "bad", PathPrefix + validCarrier() + "/x", PathPrefix + validCarrier() + "?x=1"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 404 {
			t.Fatalf("%s=%d", path, rec.Code)
		}
	}
	if repo.calls != 0 || limiter.calls != 0 {
		t.Fatal("malformed bearer reached dependencies")
	}
	limiter.err = errors.New("redis down")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, PathPrefix+validCarrier(), nil))
	if rec.Code != 503 {
		t.Fatalf("code=%d", rec.Code)
	}
}

func TestHandlerRateLimited(t *testing.T) {
	repo := &repoStub{view: validCheckoutView("PENDING")}
	limiter := &limiterStub{allowed: false, retry: 1500 * time.Millisecond}
	service, _ := NewService(repo)
	handler, _ := NewHandler(service, limiter, time.Second)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, PathPrefix+validCarrier(), nil))
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "2" {
		t.Fatalf("%d %s", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestHandlerNotFoundAndDatabaseFailureAreOpaqueNoStore(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		code int
		body string
	}{
		{name: "not found", err: ErrNotFound, code: 404, body: "CHECKOUT_NOT_FOUND"},
		{name: "database unavailable", err: ErrUnavailable, code: 503, body: "CHECKOUT_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			repo := &repoStub{err: test.err}
			limiter := &limiterStub{allowed: true}
			service, _ := NewService(repo)
			handler, _ := NewHandler(service, limiter, time.Second)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, PathPrefix+validCarrier(), nil))
			if rec.Code != test.code || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), test.body) || strings.Contains(rec.Body.String(), "database") {
				t.Fatalf("response=%d %s", rec.Code, rec.Body.String())
			}
		})
	}
}
