package finalityanchorexactledgerv2

import "testing"

func TestAuthenticatedCallFieldsV2ReturnsValidatedCopy(t *testing.T) {
	call, err := NewAuthenticatedCallV2(AuthenticatedCallFieldsV2{PrincipalID: "principal.accessor"})
	if err != nil {
		t.Fatalf("construct authenticated call: %v", err)
	}
	fields, err := call.FieldsV2()
	if err != nil || fields.PrincipalID != "principal.accessor" {
		t.Fatalf("validated accessor mismatch: fields=%+v err=%v", fields, err)
	}
	fields.PrincipalID = "principal.mutated-copy"
	again, err := call.FieldsV2()
	if err != nil || again.PrincipalID != "principal.accessor" {
		t.Fatalf("accessor exposed mutable backing state: fields=%+v err=%v", again, err)
	}
}

func TestAuthenticatedCallFieldsV2RejectsZeroAndTamperedSeal(t *testing.T) {
	if _, err := (AuthenticatedCallV2{}).FieldsV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero authenticated call accepted: %v", err)
	}
	call, err := NewAuthenticatedCallV2(AuthenticatedCallFieldsV2{PrincipalID: "principal.accessor"})
	if err != nil {
		t.Fatalf("construct authenticated call: %v", err)
	}
	call.binding.fields.PrincipalID = "principal.tampered"
	if _, err = call.FieldsV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("tampered authenticated call accepted: %v", err)
	}
}
