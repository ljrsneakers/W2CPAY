// Package fulfillmentack implements the Store-authenticated acknowledgement
// boundary for webhook consumption. An acknowledgement proves only that the
// Store accepted and idempotently processed a delivery; it is not proof that
// goods were shipped or a service was fulfilled.
package fulfillmentack

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"
)

const (
	CreatePath            = "/api/v1/fulfillment-acks"
	CreatePermission      = "fulfillment.ack"
	DefaultMaxBodyBytes   = int64(8 << 10)
	DefaultRequestTimeout = 10 * time.Second
)

var (
	ErrInvalidConfiguration = errors.New("invalid fulfillment acknowledgement configuration")
	ErrInvalidRequest       = errors.New("invalid fulfillment acknowledgement request")
	ErrUnavailable          = errors.New("fulfillment acknowledgement unavailable")
	ErrNotFound             = errors.New("webhook delivery or invoice not found")
	ErrConflict             = errors.New("fulfillment acknowledgement conflict")
)

type Command struct {
	APIKeyID, MerchantID, StoreID                string
	APIKeyVersion, MerchantVersion, StoreVersion int64
	IdempotencyKeyHash, RequestFingerprint       [sha256.Size]byte
	InvoiceNo, DeliveryID, EventID               string
	InvoiceVersion                               int64
	MerchantOrderStatus, ProcessingResult        string
	ClientIP                                     netip.Addr
}

type Result struct {
	Disposition         string    `json:"-"`
	AckNo               string    `json:"ack_no"`
	InvoiceNo           string    `json:"invoice_no"`
	DeliveryID          string    `json:"delivery_id"`
	EventID             string    `json:"event_id"`
	InvoiceVersion      int64     `json:"invoice_version"`
	Status              string    `json:"status"`
	MerchantOrderStatus string    `json:"merchant_order_status"`
	ProcessingResult    string    `json:"processing_result"`
	AcknowledgedAt      time.Time `json:"acknowledged_at"`
}

type Repository interface {
	Acknowledge(context.Context, Command) (Result, error)
}

type Service struct{ repository Repository }

func NewService(repository Repository) (*Service, error) {
	if repository == nil {
		return nil, ErrInvalidConfiguration
	}
	return &Service{repository: repository}, nil
}

func (s *Service) Acknowledge(ctx context.Context, command Command) (Result, error) {
	if s == nil || s.repository == nil || ctx == nil || !validCommand(command) {
		return Result{}, ErrInvalidRequest
	}
	result, err := s.repository.Acknowledge(ctx, command)
	if err != nil {
		return Result{}, err
	}
	if result.Disposition != "CREATED" && result.Disposition != "REPLAYED" {
		return Result{}, ErrUnavailable
	}
	if result.AckNo == "" || result.InvoiceNo != command.InvoiceNo || result.DeliveryID != command.DeliveryID || result.EventID != command.EventID || result.InvoiceVersion != command.InvoiceVersion {
		return Result{}, ErrUnavailable
	}
	expectedStatus := "ACKNOWLEDGED"
	if command.ProcessingResult == "REJECTED" {
		expectedStatus = "MANUAL_REVIEW"
	}
	if result.Status != expectedStatus || result.ProcessingResult != command.ProcessingResult {
		return Result{}, ErrUnavailable
	}
	result.MerchantOrderStatus = command.MerchantOrderStatus
	return result, nil
}

func validCommand(c Command) bool {
	return c.APIKeyID != "" && c.MerchantID != "" && c.StoreID != "" && c.APIKeyVersion > 0 && c.MerchantVersion > 0 && c.StoreVersion > 0 &&
		c.InvoiceNo != "" && c.DeliveryID != "" && c.EventID != "" && c.InvoiceVersion > 0 &&
		validOrderStatus(c.MerchantOrderStatus) && validProcessingResult(c.ProcessingResult) && c.ClientIP.IsValid()
}

func validOrderStatus(v string) bool {
	switch v {
	case "PROCESSING", "COMPLETED", "FAILED", "ON_HOLD":
		return true
	}
	return false
}
func validProcessingResult(v string) bool {
	switch v {
	case "ACCEPTED", "DUPLICATE", "REJECTED":
		return true
	}
	return false
}
