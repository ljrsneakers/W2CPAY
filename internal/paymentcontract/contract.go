// Package paymentcontract defines the public payment and fulfillment semantics
// shared by checkout, webhook materialization and merchant receivers. It owns
// no money state; PostgreSQL remains authoritative.
package paymentcontract

import "fmt"

type Input struct {
	Status            string `json:"status"`
	FundingOutcome    string `json:"funding_outcome"`
	Trigger           string `json:"trigger"`
	PaidDeliveryState string `json:"paid_delivery_state"`
	PaidACKState      string `json:"paid_ack_state"`
}

type Decision struct {
	EventType           string `json:"event_type"`
	PaymentSuccess      bool   `json:"payment_success"`
	FulfillmentReady    bool   `json:"fulfillment_ready"`
	FulfillmentHold     bool   `json:"fulfillment_hold"`
	PaidOutboxAction    string `json:"paid_outbox_action"`
	DeliveryUncertainty bool   `json:"delivery_uncertainty"`
}

// Evaluate is deliberately total only over the bounded external contract.
// Trigger is STATUS_CHANGE, LATE_PAYMENT, POST_PAID_OVERPAYMENT or REORG.
func Evaluate(in Input) (Decision, error) {
	if !validOutcome(in.FundingOutcome) || !validDelivery(in.PaidDeliveryState) || !validACK(in.PaidACKState) {
		return Decision{}, fmt.Errorf("invalid payment contract input")
	}
	event, ok := eventFor(in.Status)
	if !ok {
		return Decision{}, fmt.Errorf("invalid invoice status")
	}
	d := Decision{EventType: event, PaidOutboxAction: "NONE"}
	unsafe := in.Trigger == "LATE_PAYMENT" || in.Trigger == "POST_PAID_OVERPAYMENT" || in.Trigger == "REORG"
	if in.Trigger != "STATUS_CHANGE" && !unsafe {
		return Decision{}, fmt.Errorf("invalid trigger")
	}
	if unsafe {
		d.EventType = "payment.manual_review"
		d.FulfillmentHold = true
		switch in.PaidDeliveryState {
		case "NONE", "PENDING":
			d.PaidOutboxAction = "DEAD_LETTER"
		case "FAILED", "PROCESSING":
			d.PaidOutboxAction = "DEAD_LETTER"
			d.DeliveryUncertainty = true
		case "PUBLISHED", "DELIVERED":
			d.PaidOutboxAction = "PRESERVE_IMMUTABLE"
			d.DeliveryUncertainty = true
		}
		return d, nil
	}
	d.PaymentSuccess = in.Status == "PAID" && in.FundingOutcome == "EXACT"
	// OVERPAID never becomes an automatic fulfillment signal, including after
	// an earlier PAID event. Merchant policy/manual acceptance must create a new
	// exact PAID aggregate version through the authoritative state machine.
	d.FulfillmentHold = in.Status == "OVERPAID" || in.Status == "MANUAL_REVIEW" || in.Status == "REFUNDED"
	// This bit belongs to the immutable event snapshot and means "eligible for
	// the receiver's once-only READY command". It does not assert delivery, ACK,
	// claim, shipment or completion. Checkout must never reinterpret it as a
	// fulfillment confirmation.
	d.FulfillmentReady = d.PaymentSuccess
	return d, nil
}

func eventFor(status string) (string, bool) {
	m := map[string]string{
		"PENDING": "payment.created", "DETECTED": "payment.detected", "PARTIAL": "payment.partial",
		"CONFIRMING": "payment.confirming", "PAID": "payment.paid", "OVERPAID": "payment.overpaid",
		"EXPIRED": "payment.expired", "CANCELLED": "payment.cancelled",
		"MANUAL_REVIEW": "payment.manual_review", "REFUNDED": "payment.refunded",
	}
	v, ok := m[status]
	return v, ok
}

func validOutcome(v string) bool {
	return v == "NONE" || v == "PARTIAL" || v == "EXACT" || v == "OVERPAID"
}
func validDelivery(v string) bool {
	return v == "NONE" || v == "PENDING" || v == "FAILED" || v == "PROCESSING" || v == "PUBLISHED" || v == "DELIVERED"
}
func validACK(v string) bool {
	return v == "NONE" || v == "PENDING" || v == "ACKNOWLEDGED" || v == "REJECTED"
}
