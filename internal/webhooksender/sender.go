// Package webhooksender joins encrypted delivery snapshots to the hardened
// HTTPS transport without allowing plaintext Webhook secrets into durable
// queue state or logs.
package webhooksender

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcher"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookprotocol"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooktransport"
)

type secretDecryptor interface {
	Decrypt(webhooksecret.Envelope, webhooksecret.Binding) ([]byte, error)
}

type transportSender interface {
	Send(context.Context, webhooktransport.Delivery) (webhooktransport.Result, error)
}

type Sender struct {
	secrets   secretDecryptor
	transport transportSender
}

func New(
	secrets *webhooksecret.Manager,
	transport *webhooktransport.Sender,
) (*Sender, error) {
	return newSender(secrets, transport)
}

func newSender(
	secrets secretDecryptor,
	transport transportSender,
) (*Sender, error) {
	if isNil(secrets) || isNil(transport) {
		return nil, webhookdispatcher.ErrInvalidConfiguration
	}
	return &Sender{secrets: secrets, transport: transport}, nil
}

func (sender *Sender) Send(
	ctx context.Context,
	delivery webhookdispatcher.Delivery,
) (webhookdispatcher.SendResult, error) {
	if sender == nil || isNil(sender.secrets) || isNil(sender.transport) ||
		ctx == nil {
		return webhookdispatcher.SendResult{},
			webhookdispatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return webhookdispatcher.SendResult{}, err
	}
	if delivery.ProtocolSignatureVersion != webhookprotocol.HMACSHA256VersionV1 ||
		delivery.Secret.EnvelopeVersion != 1 ||
		delivery.SecretVersion < 1 {
		return terminal("UNSUPPORTED_SECRET_VERSION"), nil
	}

	secret, err := sender.secrets.Decrypt(
		webhooksecret.Envelope{
			Ciphertext: delivery.Secret.Ciphertext,
			Nonce:      delivery.Secret.Nonce,
			KeyVersion: delivery.Secret.KeyVersion,
		},
		webhooksecret.Binding{
			EndpointID:    delivery.EndpointID,
			SecretVersion: delivery.SecretVersion,
		},
	)
	if err != nil {
		return retryable("SECRET_DECRYPTION_FAILED"), nil
	}
	defer wipe(secret)

	transportResult, transportErr := sender.transport.Send(
		ctx,
		webhooktransport.Delivery{
			URL:            delivery.CallbackURL,
			Event:          delivery.EventType,
			DeliveryID:     delivery.DeliveryID,
			WebhookVersion: webhookprotocol.Version,
			SecretVersion:  uint32(delivery.SecretVersion),
			Timestamp:      delivery.RequestTimestamp,
			Secret:         secret,
			Payload:        delivery.Payload,
		},
	)
	result := mapTransportResult(transportResult, transportErr)
	if !validAdapterResult(result) {
		return webhookdispatcher.SendResult{}, fmt.Errorf(
			"%w: invalid transport evidence",
			webhookdispatcher.ErrInvalidContract,
		)
	}
	return result, nil
}

func mapTransportResult(
	result webhooktransport.Result,
	err error,
) webhookdispatcher.SendResult {
	mapped := webhookdispatcher.SendResult{
		ErrorCode:    string(result.Category),
		ResponseBody: string(result.ResponseBody),
		ResolvedIP:   result.ResolvedIP,
		RemoteIP:     result.RemoteIP,
	}
	if len(result.ResponseBody) != 0 {
		digest := sha256.Sum256(result.ResponseBody)
		mapped.ResponseDigest = append([]byte(nil), digest[:]...)
	}
	if result.StatusCode != 0 {
		status := result.StatusCode
		mapped.HTTPStatus = &status
	}
	if result.Success && err == nil {
		mapped.Disposition = webhookdispatcher.SendDelivered
		mapped.ErrorCode = ""
		return mapped
	}

	if terminalTransportFailure(result.Category, result.StatusCode) {
		mapped.Disposition = webhookdispatcher.SendTerminal
	} else {
		mapped.Disposition = webhookdispatcher.SendRetryable
	}
	if mapped.ErrorCode == "" || mapped.ErrorCode == string(webhooktransport.ErrorNone) {
		mapped.ErrorCode = "TRANSPORT_FAILURE"
	}
	return mapped
}

func terminalTransportFailure(
	category webhooktransport.ErrorCategory,
	status int,
) bool {
	switch category {
	case webhooktransport.ErrorInvalidRequest,
		webhooktransport.ErrorUnsafeDestination,
		webhooktransport.ErrorRedirect,
		webhooktransport.ErrorResponseTooLarge:
		return true
	case webhooktransport.ErrorHTTPStatus:
		return status >= 400 && status < 500 &&
			status != 408 && status != 409 && status != 425 && status != 429
	default:
		return false
	}
}

func terminal(code string) webhookdispatcher.SendResult {
	return webhookdispatcher.SendResult{
		Disposition: webhookdispatcher.SendTerminal,
		ErrorCode:   code,
	}
}

func retryable(code string) webhookdispatcher.SendResult {
	return webhookdispatcher.SendResult{
		Disposition: webhookdispatcher.SendRetryable,
		ErrorCode:   code,
	}
}

// validForAdapter catches accidental evidence mappings before the dispatcher
// accepts them. The dispatcher performs its own independent validation too.
func validAdapterResult(result webhookdispatcher.SendResult) bool {
	if len(result.ResponseDigest) != 0 && len(result.ResponseDigest) != sha256.Size {
		return false
	}
	if result.HTTPStatus != nil && (*result.HTTPStatus < 100 || *result.HTTPStatus > 599) {
		return false
	}
	return result.Disposition == webhookdispatcher.SendDelivered ||
		result.Disposition == webhookdispatcher.SendRetryable ||
		result.Disposition == webhookdispatcher.SendTerminal
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
