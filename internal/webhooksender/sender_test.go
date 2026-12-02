package webhooksender

import (
	"bytes"
	"context"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcher"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookprotocol"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooktransport"
)

type transportFunc func(
	context.Context,
	webhooktransport.Delivery,
) (webhooktransport.Result, error)

func (function transportFunc) Send(
	ctx context.Context,
	delivery webhooktransport.Delivery,
) (webhooktransport.Result, error) {
	return function(ctx, delivery)
}

func TestSenderDecryptsMapsAndWipes(t *testing.T) {
	manager, err := webhooksecret.New(bytes.Repeat([]byte{0x31}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Wipe()
	binding := webhooksecret.Binding{
		EndpointID:    "019fa772-0af4-7b43-88fe-f7befa9b827f",
		SecretVersion: 2,
	}
	secret := bytes.Repeat([]byte{0x52}, webhooksecret.SecretLen)
	envelope, err := manager.Encrypt(secret, binding)
	if err != nil {
		t.Fatal(err)
	}

	var plaintextAlias []byte
	transport := transportFunc(func(
		_ context.Context,
		delivery webhooktransport.Delivery,
	) (webhooktransport.Result, error) {
		plaintextAlias = delivery.Secret
		if !bytes.Equal(delivery.Secret, secret) ||
			delivery.Timestamp != 1785252000 ||
			delivery.DeliveryID != "whd_0123456789abcdef0123456789abcdef" ||
			delivery.WebhookVersion != webhookprotocol.Version {
			t.Fatalf("transport delivery = %#v", delivery)
		}
		return webhooktransport.Result{
			StatusCode:   204,
			ResponseBody: []byte("accepted"),
			Success:      true,
			Category:     webhooktransport.ErrorNone,
			ResolvedIP:   "8.8.8.8",
			RemoteIP:     "8.8.8.8",
		}, nil
	})
	sender, err := newSender(manager, transport)
	if err != nil {
		t.Fatal(err)
	}
	result, err := sender.Send(context.Background(), webhookdispatcher.Delivery{
		DeliveryID:               "whd_0123456789abcdef0123456789abcdef",
		EventType:                "payment.paid",
		EndpointID:               binding.EndpointID,
		CallbackURL:              "https://hooks.example.com/payment",
		ProtocolSignatureVersion: "v1",
		SecretVersion:            binding.SecretVersion,
		Secret: webhookdispatcher.SecretEnvelope{
			EnvelopeVersion: 1,
			Ciphertext:      envelope.Ciphertext,
			Nonce:           envelope.Nonce,
			KeyVersion:      envelope.KeyVersion,
		},
		Payload:          []byte(`{"status":"PAID"}`),
		RequestTimestamp: 1785252000,
	})
	if err != nil || result.Disposition != webhookdispatcher.SendDelivered ||
		result.HTTPStatus == nil || *result.HTTPStatus != 204 ||
		len(result.ResponseDigest) != 32 || result.ResponseBody != "accepted" {
		t.Fatalf("Send() = %#v, %v", result, err)
	}
	if !allZero(plaintextAlias) {
		t.Fatal("plaintext Webhook secret was not wiped")
	}
}

func TestMapTransportResultClassifiesHTTPFailures(t *testing.T) {
	for _, test := range []struct {
		status int
		want   webhookdispatcher.SendDisposition
	}{
		{400, webhookdispatcher.SendTerminal},
		{408, webhookdispatcher.SendRetryable},
		{429, webhookdispatcher.SendRetryable},
		{503, webhookdispatcher.SendRetryable},
	} {
		result := mapTransportResult(webhooktransport.Result{
			StatusCode: test.status,
			Category:   webhooktransport.ErrorHTTPStatus,
		}, nil)
		if result.Disposition != test.want || result.ErrorCode != "HTTP_STATUS" {
			t.Errorf("status %d = %#v", test.status, result)
		}
	}
}

func TestSenderFailsClosedOnEnvelopeSubstitution(t *testing.T) {
	manager, err := webhooksecret.New(bytes.Repeat([]byte{0x61}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Wipe()
	sender, err := newSender(
		manager,
		transportFunc(func(
			context.Context,
			webhooktransport.Delivery,
		) (webhooktransport.Result, error) {
			t.Fatal("transport called with unauthenticated secret")
			return webhooktransport.Result{}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := sender.Send(context.Background(), webhookdispatcher.Delivery{
		EndpointID:               "019fa772-0af4-7b43-88fe-f7befa9b827f",
		ProtocolSignatureVersion: "v1",
		SecretVersion:            1,
		Secret: webhookdispatcher.SecretEnvelope{
			EnvelopeVersion: 1,
			Ciphertext:      make([]byte, 48),
			Nonce:           make([]byte, 12),
			KeyVersion:      1,
		},
	})
	if err != nil || result.Disposition != webhookdispatcher.SendRetryable ||
		result.ErrorCode != "SECRET_DECRYPTION_FAILED" {
		t.Fatalf("Send() = %#v, %v", result, err)
	}
}

func allZero(value []byte) bool {
	for _, character := range value {
		if character != 0 {
			return false
		}
	}
	return true
}
