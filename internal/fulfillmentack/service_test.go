package fulfillmentack

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

type repositoryStub struct {
	command Command
	result  Result
	err     error
}

func (r *repositoryStub) Acknowledge(_ context.Context, c Command) (Result, error) {
	r.command = c
	return r.result, r.err
}

func TestServicePreservesAuthenticatedStoreScope(t *testing.T) {
	command := Command{APIKeyID: "a", MerchantID: "m", StoreID: "s", APIKeyVersion: 1, MerchantVersion: 2, StoreVersion: 3, InvoiceNo: "inv_public", DeliveryID: "whd_public", EventID: "evt_public", InvoiceVersion: 4, MerchantOrderStatus: "PROCESSING", ProcessingResult: "ACCEPTED", ClientIP: netip.MustParseAddr("192.0.2.1")}
	repository := &repositoryStub{result: Result{Disposition: "CREATED", AckNo: "fack_public", InvoiceNo: command.InvoiceNo, DeliveryID: command.DeliveryID, EventID: command.EventID, InvoiceVersion: command.InvoiceVersion, Status: "ACKNOWLEDGED", MerchantOrderStatus: command.MerchantOrderStatus, ProcessingResult: command.ProcessingResult, AcknowledgedAt: time.Now()}}
	service, _ := NewService(repository)
	result, err := service.Acknowledge(context.Background(), command)
	if err != nil || result.AckNo != "fack_public" || repository.command.StoreID != "s" {
		t.Fatalf("result=%+v command=%+v err=%v", result, repository.command, err)
	}
}

func TestServiceRejectsMismatchedProjection(t *testing.T) {
	command := Command{APIKeyID: "a", MerchantID: "m", StoreID: "s", APIKeyVersion: 1, MerchantVersion: 1, StoreVersion: 1, InvoiceNo: "inv_a", DeliveryID: "whd_a", EventID: "evt_a", InvoiceVersion: 1, MerchantOrderStatus: "COMPLETED", ProcessingResult: "ACCEPTED", ClientIP: netip.MustParseAddr("192.0.2.1")}
	repository := &repositoryStub{result: Result{Disposition: "CREATED", AckNo: "fack_a", InvoiceNo: "inv_other", DeliveryID: "whd_a", EventID: "evt_a"}}
	service, _ := NewService(repository)
	if _, err := service.Acknowledge(context.Background(), command); err != ErrUnavailable {
		t.Fatalf("err=%v", err)
	}
}

func TestServiceRejectsMismatchedInvoiceVersion(t *testing.T) {
	command := Command{APIKeyID: "a", MerchantID: "m", StoreID: "s", APIKeyVersion: 1, MerchantVersion: 1, StoreVersion: 1, InvoiceNo: "inv_a", DeliveryID: "whd_a", EventID: "evt_a", InvoiceVersion: 7, MerchantOrderStatus: "ON_HOLD", ProcessingResult: "ACCEPTED", ClientIP: netip.MustParseAddr("192.0.2.1")}
	repository := &repositoryStub{result: Result{Disposition: "CREATED", AckNo: "fack_a", InvoiceNo: command.InvoiceNo, DeliveryID: command.DeliveryID, EventID: command.EventID, InvoiceVersion: 6, Status: "ACKNOWLEDGED", ProcessingResult: command.ProcessingResult}}
	service, _ := NewService(repository)
	if _, err := service.Acknowledge(context.Background(), command); err != ErrUnavailable {
		t.Fatalf("err=%v", err)
	}
}

func TestUniqueTopLevelFieldsRejectsDuplicateSecurityField(t *testing.T) {
	if uniqueTopLevelFields([]byte(`{"invoice_no":"a","invoice_no":"b"}`)) {
		t.Fatal("duplicate field accepted")
	}
	if !uniqueTopLevelFields([]byte(`{"invoice_no":"a","metadata":{"x":1}}`)) {
		t.Fatal("valid object rejected")
	}
}
