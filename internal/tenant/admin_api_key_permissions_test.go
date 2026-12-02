package tenant

import (
	"reflect"
	"testing"
)

func TestNormalizeAdminAPIKeyPermissions(t *testing.T) {
	got, err := normalizeAdminAPIKeyPermissions([]string{
		"payment_intent.create",
		"fulfillment.ack",
		"fulfillment.ack",
	})
	want := []string{"fulfillment.ack", "payment_intent.create"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions=%v err=%v", got, err)
	}
}

func TestNormalizeAdminAPIKeyPermissionsRejectsUnknown(t *testing.T) {
	if _, err := normalizeAdminAPIKeyPermissions([]string{"invoice.write"}); err == nil {
		t.Fatal("expected unknown permission to be rejected")
	}
}
