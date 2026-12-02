package discoveryrecovery

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	uuidA = "018f9f7e-7b2a-7c01-8a11-0123456789ab"
	uuidB = "018f9f7e-7b2a-7c01-8a11-0123456789ac"
	uuidC = "018f9f7e-7b2a-7c01-8a11-0123456789ad"
	digA  = "1111111111111111111111111111111111111111111111111111111111111111"
	digB  = "2222222222222222222222222222222222222222222222222222222222222222"
	digC  = "3333333333333333333333333333333333333333333333333333333333333333"
)

func TestScopeValidation(t *testing.T) {
	a, _ := ParseDigest(digA)
	b, _ := ParseDigest(digB)
	c, _ := ParseDigest(digC)
	valid := Scope{IncidentID: uuidA, PromotionID: uuidB, AggregationID: uuidC, Generation: 2, OldAnchorBlock: 10, NewAnchorBlock: 20, OldAnchorHash: a, NewAnchorHash: b, ReplayRoot: c}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := valid
	bad.Generation = 0
	if bad.Validate() == nil {
		t.Fatal("zero generation accepted")
	}
	bad = valid
	bad.NewAnchorBlock = 9
	if bad.Validate() == nil {
		t.Fatal("reversed anchors accepted")
	}
}

func TestStrictInputs(t *testing.T) {
	if _, err := ParseDigest(digA); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", digA[:63], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", string(make([]byte, 64))} {
		if _, err := ParseDigest(v); err == nil {
			t.Fatalf("digest accepted: %q", v)
		}
	}
	if _, err := ParseDatabase("w2cpay_prod"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "W2CPAY", "x-y", "x.y", "1prod"} {
		if _, err := ParseDatabase(v); err == nil {
			t.Fatalf("database accepted: %q", v)
		}
	}
	if _, err := ParseReason("reviewed replay evidence"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReason("short"); err == nil {
		t.Fatal("short reason accepted")
	}
	if _, err := ParseReason("reviewed replay\nevidence"); err == nil {
		t.Fatal("control character accepted")
	}
	if NoMoneyMutation().PaymentsChanged || NoMoneyMutation().FulfillmentChanged {
		t.Fatal("money mutation envelope is not false")
	}
}

func TestDatabaseContractStatusAndMoneyEnvelope(t *testing.T) {
	for _, status := range []string{"PENDING_APPROVALS", "APPROVED", "REJECTED", "EXPIRED", "EXECUTED"} {
		if !validRequestStatus(status) {
			t.Fatalf("valid status rejected: %s", status)
		}
	}
	for _, status := range []string{"", "PENDING_SECURITY", "PROMOTED", "SKIPPED"} {
		if validRequestStatus(status) {
			t.Fatalf("unknown status accepted: %s", status)
		}
	}
	b, err := json.Marshal(ExecuteResult{MutationEnvelope: NoMoneyMutation()})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"payments_changed":false`) || !strings.Contains(s, `"fulfillment_changed":false`) {
		t.Fatalf("missing no-money-mutation facts: %s", s)
	}
}

func TestRequestRequiresContainedIncident(t *testing.T) {
	a, _ := ParseDigest(digA)
	b, _ := ParseDigest(digB)
	in := RequestInput{BlockedPromotionID: uuidA, ReplayAggregationID: uuidB, ActivationAttestationID: uuidC, Reason: "reviewed replay evidence", Evidence: a, Idempotency: b, TTL: 300}
	if in.Validate() == nil {
		t.Fatal("request without containment was accepted")
	}
	contained := "018f9f7e-7b2a-7c01-8a11-0123456789ae"
	in.ContainmentAssessmentID = &contained
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
}
