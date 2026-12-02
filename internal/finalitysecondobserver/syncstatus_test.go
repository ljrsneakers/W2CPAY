package finalitysecondobserver

import (
	"context"
	"testing"
	"time"
)

func TestPinnedSyncStatusProvider(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	value := SyncStatusReceiptV1{Schema: SyncStatusSchemaV1, VerificationPolicyVersion: 1, InstanceID: "routinator-a", BuildSHA256: shaHex([]byte("build")), TALSetSHA256: shaHex([]byte("tal")), SPKISHA256: shaHex([]byte("spki")), EvidenceSHA256: shaHex([]byte("evidence")), SynchronizedAt: formatTime(now)}
	raw, err := CanonicalSyncStatusReceiptV1(value)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewPinnedSyncStatusProvider(raw, shaHex(raw))
	if err != nil {
		t.Fatal(err)
	}
	status, err := provider.Status(context.Background())
	if err != nil || status.InstanceID != value.InstanceID || !status.SynchronizedAt.Equal(now) {
		t.Fatalf("status=%#v err=%v", status, err)
	}
	if _, err := NewPinnedSyncStatusProvider(raw, shaHex([]byte("wrong"))); ClassOf(err) != FailureTrustPin {
		t.Fatalf("wrong pin: %v", err)
	}
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-2] ^= 1
	if _, err := NewPinnedSyncStatusProvider(tampered, shaHex(tampered)); err == nil {
		t.Fatal("tampered canonical status accepted")
	}
}
