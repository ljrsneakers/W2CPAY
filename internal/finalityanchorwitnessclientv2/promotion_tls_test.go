package finalityanchorwitnessclientv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

func promotionClientRequestV3(t *testing.T, principal string) finalityanchorwitnesspromotionv3.AdvanceRequestV3 {
	t.Helper()
	value, err := finalityanchorwitnesspromotionv3.NewAdvanceRequestV3(finalityanchorwitnesspromotionv3.AdvanceRequestFieldsV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: principal,
		ExternalIncarnation: 12, PreviousClusterEpoch: 7, NewClusterEpoch: 8,
		PreviousAuthorizationGeneration: 8, NewAuthorizationGeneration: 9,
		RestoreManifestSHA256: strings.Repeat("a", 64), NonceSHA256: strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestPromotionClientRealTLSBindsExactReceiptV3(t *testing.T) {
	request := promotionClientRequestV3(t, testPrincipalIDV2)
	requestRaw, _ := request.CanonicalCopyV3()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	receipt, _ := finalityanchorwitnesspromotionv3.NewAdvanceReceiptV3(request, "witness.key.client.1", 100, 500, private)
	receiptRaw, _ := receipt.CanonicalCopyV3()
	pki := makeClientPKIV2(t)
	server := startRawTLSServerV2(t, pki, func(got testRequestV2) testReplyV2 {
		if got.path != AdvanceGenerationPathV3 || !bytes.Equal(got.body, requestRaw) {
			t.Errorf("path=%s body=%q", got.path, got.body)
		}
		return testReplyV2{status: 200, body: receiptRaw}
	})
	client := clientForRawServerV2(t, pki, server)
	got, err := client.AdvanceGenerationV3(context.Background(), request)
	gotRaw, rawErr := got.CanonicalCopyV3()
	if err != nil || rawErr != nil || !bytes.Equal(gotRaw, receiptRaw) {
		t.Fatalf("err=%v rawErr=%v got=%q", err, rawErr, gotRaw)
	}
	paths := server.pathSnapshotV2()
	if len(paths) != 1 || paths[0] != AdvanceGenerationPathV3 {
		t.Fatalf("paths=%v", paths)
	}
}

func TestPromotionClientNeverRetriesAmbiguousAdvanceV3(t *testing.T) {
	request := promotionClientRequestV3(t, testPrincipalIDV2)
	for name, test := range map[string]struct {
		status int
		body   []byte
		class  FailureClassV2
	}{
		"conflict":    {status: 409, class: FailureConflictV2},
		"unavailable": {status: 503, class: FailureUnknownCommitV2},
		"bad receipt": {status: 200, body: []byte("{}"), class: FailureUnknownCommitV2},
	} {
		t.Run(name, func(t *testing.T) {
			pki := makeClientPKIV2(t)
			server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
				return testReplyV2{status: test.status, body: test.body}
			})
			client := clientForRawServerV2(t, pki, server)
			_, err := client.AdvanceGenerationV3(context.Background(), request)
			if ClassOfV2(err) != test.class || PhaseOfV2(err) != PhasePromotionV3 {
				t.Fatalf("class=%s phase=%s err=%v", ClassOfV2(err), PhaseOfV2(err), err)
			}
			if paths := server.pathSnapshotV2(); len(paths) != 1 {
				t.Fatalf("advance attempts=%d paths=%v", len(paths), paths)
			}
		})
	}
}

func TestPromotionClientRejectsPrincipalBeforeWireV3(t *testing.T) {
	pki := makeClientPKIV2(t)
	server := startRawTLSServerV2(t, pki, func(testRequestV2) testReplyV2 {
		return testReplyV2{status: 500}
	})
	client := clientForRawServerV2(t, pki, server)
	_, err := client.AdvanceGenerationV3(context.Background(), promotionClientRequestV3(t, "principal.other"))
	if ClassOfV2(err) != FailureInputV2 || PhaseOfV2(err) != PhasePromotionV3 {
		t.Fatalf("class=%s phase=%s err=%v", ClassOfV2(err), PhaseOfV2(err), err)
	}
	if paths := server.pathSnapshotV2(); len(paths) != 0 {
		t.Fatalf("unexpected wire paths=%v", paths)
	}
}
