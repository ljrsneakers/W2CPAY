// Package webhookverify verifies W2C Pay webhook requests without parsing or
// re-encoding their JSON payload. Merchants must pass the exact HTTP body bytes.
package webhookverify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookprotocol"
)

const (
	EventHeader          = "X-W2CPay-Event"
	DeliveryHeader       = "X-W2CPay-Delivery"
	TimestampHeader      = "X-W2CPay-Timestamp"
	SignatureHeader      = "X-W2CPay-Signature"
	WebhookVersionHeader = "X-W2CPay-Webhook-Version"
	SecretVersionHeader  = "X-W2CPay-Secret-Version"
	ProtocolVersion      = webhookprotocol.Version
	SecretSize           = 32
)

var (
	ErrInvalidSecret          = errors.New("webhook secret must contain exactly 32 bytes")
	ErrMalformedHeaders       = errors.New("malformed webhook headers")
	ErrUnsupportedVersion     = errors.New("unsupported webhook protocol version")
	ErrTimestampOutsideWindow = errors.New("webhook timestamp outside acceptance window")
	ErrSignatureMismatch      = errors.New("webhook signature mismatch")
)

// Result contains authenticated routing metadata. Its fields are safe to use
// only after Verify returns nil.
type Result struct {
	Event         string
	DeliveryID    string
	Timestamp     time.Time
	SecretVersion uint32
}

// Verifier applies a symmetric timestamp window around Clock(). MaxSkew must
// be positive. The default window is five minutes.
type Verifier struct {
	MaxSkew time.Duration
	Clock   func() time.Time
}

// Verify authenticates headers and the exact rawBody using the selected
// delivery secret. JSON decoding must happen only after this method succeeds.
func (verifier Verifier) Verify(headers http.Header, rawBody, secret []byte) (Result, error) {
	if len(secret) != SecretSize {
		return Result{}, ErrInvalidSecret
	}
	maxSkew := verifier.MaxSkew
	if maxSkew == 0 {
		maxSkew = 5 * time.Minute
	}
	if maxSkew < 0 {
		return Result{}, fmt.Errorf("%w: negative timestamp window", ErrTimestampOutsideWindow)
	}
	clock := verifier.Clock
	if clock == nil {
		clock = time.Now
	}

	event, err := exactlyOne(headers, EventHeader)
	if err != nil {
		return Result{}, err
	}
	delivery, err := exactlyOne(headers, DeliveryHeader)
	if err != nil {
		return Result{}, err
	}
	timestampText, err := exactlyOne(headers, TimestampHeader)
	if err != nil {
		return Result{}, err
	}
	signatureText, err := exactlyOne(headers, SignatureHeader)
	if err != nil {
		return Result{}, err
	}
	protocolVersion, err := exactlyOne(headers, WebhookVersionHeader)
	if err != nil {
		return Result{}, err
	}
	secretVersionText, err := exactlyOne(headers, SecretVersionHeader)
	if err != nil {
		return Result{}, err
	}
	if protocolVersion != ProtocolVersion {
		return Result{}, ErrUnsupportedVersion
	}

	timestamp, err := parseCanonicalInt64(timestampText)
	if err != nil || timestamp < 0 {
		return Result{}, fmt.Errorf("%w: invalid timestamp", ErrMalformedHeaders)
	}
	secretVersion, err := parseCanonicalUint32(secretVersionText)
	if err != nil || secretVersion == 0 {
		return Result{}, fmt.Errorf("%w: invalid secret version", ErrMalformedHeaders)
	}

	// Decode malformed signatures into a fixed-size buffer and still perform
	// the HMAC and constant-time comparison. This avoids a cheap signature-shape
	// timing oracle while keeping one canonical wire representation.
	provided := make([]byte, sha256.Size)
	signaturePrefix := webhookprotocol.HMACSHA256VersionV1 + "="
	canonicalSignature := strings.HasPrefix(signatureText, signaturePrefix) && len(signatureText) == len(signaturePrefix)+sha256.Size*2
	if canonicalSignature {
		encoded := signatureText[len(signaturePrefix):]
		for _, char := range encoded {
			if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
				canonicalSignature = false
				break
			}
		}
		if canonicalSignature {
			_, decodeErr := hex.Decode(provided, []byte(encoded))
			canonicalSignature = decodeErr == nil
		}
	}
	expected := compute(secret, timestampText, rawBody)
	signatureOK := hmac.Equal(expected, provided)
	if !canonicalSignature || !signatureOK {
		return Result{}, ErrSignatureMismatch
	}

	now := clock().UTC()
	signedAt := time.Unix(timestamp, 0).UTC()
	delta := now.Sub(signedAt)
	if delta < -maxSkew || delta > maxSkew {
		return Result{}, ErrTimestampOutsideWindow
	}
	return Result{Event: event, DeliveryID: delivery, Timestamp: signedAt, SecretVersion: secretVersion}, nil
}

func exactlyOne(headers http.Header, name string) (string, error) {
	values := headers.Values(name)
	if len(values) != 1 {
		return "", fmt.Errorf("%w: %s must occur exactly once", ErrMalformedHeaders, name)
	}
	value := values[0]
	if value == "" || strings.TrimSpace(value) != value || strings.Contains(value, ",") {
		return "", fmt.Errorf("%w: invalid %s", ErrMalformedHeaders, name)
	}
	for _, char := range value {
		if char < 0x21 || char > 0x7e {
			return "", fmt.Errorf("%w: invalid %s", ErrMalformedHeaders, name)
		}
	}
	return value, nil
}

func parseCanonicalInt64(value string) (int64, error) {
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || strconv.FormatInt(parsed, 10) != value {
		return 0, errors.New("non-canonical integer")
	}
	return parsed, nil
}

func parseCanonicalUint32(value string) (uint32, error) {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || strconv.FormatUint(parsed, 10) != value {
		return 0, errors.New("non-canonical integer")
	}
	return uint32(parsed), nil
}

func compute(secret []byte, timestamp string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return mac.Sum(nil)
}
