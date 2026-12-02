package paymentintentruntime

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
)

func TestCheckoutURLBuilderValidBases(t *testing.T) {
	carrier := runtimeTestCarrier(0x81)
	defer wipeBytes(carrier)
	tests := []struct {
		name string
		base string
		want string
	}{
		{
			name: "origin",
			base: "https://checkout.example.com",
			want: "https://checkout.example.com/checkout/",
		},
		{
			name: "origin trailing slash",
			base: "https://checkout.example.com/",
			want: "https://checkout.example.com/checkout/",
		},
		{
			name: "path prefix",
			base: "https://checkout.example.com/payments/v1",
			want: "https://checkout.example.com/payments/v1/checkout/",
		},
		{
			name: "path prefix trailing slash",
			base: "https://checkout.example.com/payments/v1/",
			want: "https://checkout.example.com/payments/v1/checkout/",
		},
		{
			name: "explicit port",
			base: "https://localhost:8443/hosted",
			want: "https://localhost:8443/hosted/checkout/",
		},
		{
			name: "IPv6 origin",
			base: "https://[2001:db8::1]:443/gateway",
			want: "https://[2001:db8::1]:443/gateway/checkout/",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			builder, err := NewCheckoutURLBuilder(test.base)
			if err != nil {
				t.Fatalf("NewCheckoutURLBuilder() error = %v", err)
			}
			carrierBefore := append([]byte(nil), carrier...)
			defer wipeBytes(carrierBefore)
			got, err := builder.BuildCheckoutURL(carrier)
			if err != nil {
				t.Fatalf("BuildCheckoutURL() error = %v", err)
			}
			if got != test.want+string(carrier) {
				t.Fatalf("BuildCheckoutURL() = %q", got)
			}
			if !bytes.Equal(carrier, carrierBefore) {
				t.Fatal("BuildCheckoutURL() mutated its carrier")
			}
			parsed, parseErr := url.Parse(got)
			if parseErr != nil ||
				parsed.Scheme != "https" ||
				parsed.User != nil ||
				parsed.RawQuery != "" ||
				parsed.Fragment != "" {
				t.Fatalf("unsafe built URL = %q, %v", got, parseErr)
			}
		})
	}
}

func TestCheckoutURLBuilderRejectsUnsafeBases(t *testing.T) {
	longBase := "https://checkout.example.com/" +
		strings.Repeat("a", maxCheckoutURLBytes)
	tests := []struct {
		name string
		base string
	}{
		{name: "empty"},
		{name: "leading whitespace", base: " https://checkout.example.com"},
		{name: "trailing whitespace", base: "https://checkout.example.com "},
		{name: "HTTP", base: "http://checkout.example.com"},
		{name: "uppercase scheme", base: "HTTPS://checkout.example.com"},
		{name: "userinfo", base: "https://user@checkout.example.com"},
		{name: "password", base: "https://user:pass@checkout.example.com"},
		{name: "query", base: "https://checkout.example.com?mode=hosted"},
		{name: "empty query", base: "https://checkout.example.com?"},
		{name: "fragment", base: "https://checkout.example.com#fragment"},
		{name: "empty fragment", base: "https://checkout.example.com#"},
		{name: "opaque", base: "https:checkout.example.com"},
		{name: "missing host", base: "https:///checkout"},
		{name: "uppercase host", base: "https://Checkout.example.com"},
		{name: "trailing host dot", base: "https://checkout.example.com."},
		{name: "host underscore", base: "https://check_out.example.com"},
		{name: "leading label hyphen", base: "https://-checkout.example.com"},
		{name: "zero port", base: "https://checkout.example.com:0"},
		{name: "large port", base: "https://checkout.example.com:65536"},
		{name: "empty port", base: "https://checkout.example.com:"},
		{name: "encoded path", base: "https://checkout.example.com/pay%2Fv1"},
		{name: "dot segment", base: "https://checkout.example.com/./v1"},
		{name: "parent segment", base: "https://checkout.example.com/pay/../v1"},
		{name: "empty segment", base: "https://checkout.example.com/pay//v1"},
		{name: "two trailing slashes", base: "https://checkout.example.com/pay//"},
		{name: "backslash", base: "https://checkout.example.com/pay\\v1"},
		{name: "newline", base: "https://checkout.example.com/\nv1"},
		{name: "too long", base: longBase},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			builder, err := NewCheckoutURLBuilder(test.base)
			if builder != nil ||
				!errors.Is(err, ErrInvalidCheckoutBaseURL) {
				t.Fatalf(
					"NewCheckoutURLBuilder(%q) = %#v, %v",
					test.base,
					builder,
					err,
				)
			}
		})
	}
}

func TestCheckoutURLBuilderRejectsInvalidCarriers(t *testing.T) {
	builder, err := NewCheckoutURLBuilder(
		"https://checkout.example.com/prefix",
	)
	if err != nil {
		t.Fatalf("NewCheckoutURLBuilder() error = %v", err)
	}
	valid := runtimeTestCarrier(0x91)
	defer wipeBytes(valid)
	nonCanonical := append([]byte(nil), valid...)
	nonCanonical[len(nonCanonical)-1] = 'B'
	defer wipeBytes(nonCanonical)
	withSlash := append([]byte(nil), valid...)
	withSlash[len(withSlash)-1] = '/'
	defer wipeBytes(withSlash)
	withQuery := append([]byte(nil), valid...)
	withQuery[len(withQuery)-1] = '?'
	defer wipeBytes(withQuery)
	wrongPrefix := append([]byte(nil), valid...)
	wrongPrefix[0] = 'x'
	defer wipeBytes(wrongPrefix)

	tests := []struct {
		name    string
		carrier []byte
	}{
		{name: "nil"},
		{name: "short", carrier: []byte("w2c_ck_short")},
		{name: "slash", carrier: withSlash},
		{name: "query delimiter", carrier: withQuery},
		{name: "wrong prefix", carrier: wrongPrefix},
		{name: "non canonical base64url", carrier: nonCanonical},
		{name: "padded", carrier: append(valid, '=')},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, buildErr := builder.BuildCheckoutURL(test.carrier)
			if got != "" ||
				!errors.Is(
					buildErr,
					ErrInvalidCheckoutCarrier,
				) {
				t.Fatalf(
					"BuildCheckoutURL(%q) = %q, %v",
					test.carrier,
					got,
					buildErr,
				)
			}
		})
	}

	var nilBuilder *CheckoutURLBuilder
	if got, buildErr := nilBuilder.BuildCheckoutURL(valid); got != "" ||
		!errors.Is(buildErr, ErrInvalidConfiguration) {
		t.Fatalf("nil BuildCheckoutURL() = %q, %v", got, buildErr)
	}
	emptyBuilder := &CheckoutURLBuilder{}
	if got, buildErr := emptyBuilder.BuildCheckoutURL(valid); got != "" ||
		!errors.Is(buildErr, ErrInvalidConfiguration) {
		t.Fatalf("empty BuildCheckoutURL() = %q, %v", got, buildErr)
	}
}

func TestCheckoutURLBuilderHonorsMaximumURLLength(t *testing.T) {
	const origin = "https://a.example/"
	maxSegmentLength := maxCheckoutURLBytes -
		len(checkoutPath) -
		checkoutCarrierSize -
		len(strings.TrimSuffix(origin, "/")) -
		1
	base := origin + strings.Repeat("a", maxSegmentLength)
	builder, err := NewCheckoutURLBuilder(base)
	if err != nil {
		t.Fatalf("maximum NewCheckoutURLBuilder() error = %v", err)
	}
	carrier := runtimeTestCarrier(0xa1)
	defer wipeBytes(carrier)
	result, err := builder.BuildCheckoutURL(carrier)
	if err != nil {
		t.Fatalf("maximum BuildCheckoutURL() error = %v", err)
	}
	if len(result) != maxCheckoutURLBytes {
		t.Fatalf("maximum URL length = %d", len(result))
	}
	if tooLong, tooLongErr := NewCheckoutURLBuilder(
		base + "a",
	); tooLong != nil ||
		!errors.Is(tooLongErr, ErrInvalidCheckoutBaseURL) {
		t.Fatalf("overlong base = %#v, %v", tooLong, tooLongErr)
	}
}

func runtimeTestCarrier(fill byte) []byte {
	randomMaterial := bytes.Repeat(
		[]byte{fill},
		checkouttoken.RandomSize,
	)
	defer wipeBytes(randomMaterial)
	result := make([]byte, checkoutCarrierSize)
	copy(result, checkouttoken.TokenPrefix)
	base64.RawURLEncoding.Encode(
		result[len(checkouttoken.TokenPrefix):],
		randomMaterial,
	)
	return result
}
