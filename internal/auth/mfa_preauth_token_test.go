package auth

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestAdminMFAPreauthTokenRoundTripAndEntropy(t *testing.T) {
	entropy := bytes.Repeat(
		[]byte{0x7b},
		AdminMFAPreauthTokenEntropySize,
	)
	token, generatedDigest, err := GenerateAdminMFAPreauthTokenWithEntropy(
		bytes.NewReader(entropy),
	)
	if err != nil {
		t.Fatalf("generate pre-auth token: %v", err)
	}
	if len(token) != AdminMFAPreauthTokenLength ||
		!strings.HasPrefix(token, AdminMFAPreauthTokenPrefix) {
		t.Fatalf("non-canonical carrier %q", token)
	}
	hashedDigest, err := HashAdminMFAPreauthToken(token)
	if err != nil {
		t.Fatalf("hash pre-auth token: %v", err)
	}
	if generatedDigest != hashedDigest ||
		generatedDigest != sha256.Sum256([]byte(token)) ||
		!validAdminMFAPreauthDigest(generatedDigest) {
		t.Fatal("generated and parsed pre-auth digests differ")
	}
}

func TestAdminMFAPreauthTokenRejectsMalformedCarriersUniformly(t *testing.T) {
	valid, _, err := GenerateAdminMFAPreauthTokenWithEntropy(
		bytes.NewReader(bytes.Repeat(
			[]byte{0x42},
			AdminMFAPreauthTokenEntropySize,
		)),
	)
	if err != nil {
		t.Fatalf("generate fixture: %v", err)
	}
	malformed := []string{
		"",
		valid[:len(valid)-1],
		valid + "A",
		"w2c_pa_0_" + valid[len(AdminMFAPreauthTokenPrefix):],
		valid[:len(valid)-1] + "=",
		valid[:len(valid)-1] + "+",
	}
	var zero [sha256.Size]byte
	for _, carrier := range malformed {
		digest, hashErr := HashAdminMFAPreauthToken(carrier)
		if !errors.Is(hashErr, ErrInvalidAdminMFAPreauthToken) ||
			digest != zero ||
			validAdminMFAPreauthDigest(digest) {
			t.Fatalf(
				"carrier=%q digest=%x error=%v",
				carrier,
				digest,
				hashErr,
			)
		}
	}
}

func TestAdminMFAPreauthTokenHidesEntropyFailures(t *testing.T) {
	for _, entropy := range []io.Reader{
		nil,
		&adminMFAPreauthFailingReader{},
		bytes.NewReader(make(
			[]byte,
			AdminMFAPreauthTokenEntropySize-1,
		)),
	} {
		token, digest, err := GenerateAdminMFAPreauthTokenWithEntropy(entropy)
		if !errors.Is(err, ErrAdminMFAPreauthTokenEntropy) ||
			token != "" ||
			digest != ([sha256.Size]byte{}) {
			t.Fatalf(
				"token=%q digest=%x error=%v",
				token,
				digest,
				err,
			)
		}
	}
}

func TestAdminMFAClientBindingTokenRoundTripAndSeparation(t *testing.T) {
	entropy := bytes.Repeat(
		[]byte{0x6d},
		AdminMFAClientBindingTokenEntropySize,
	)
	token, generatedDigest, err :=
		GenerateAdminMFAClientBindingTokenWithEntropy(
			bytes.NewReader(entropy),
		)
	if err != nil {
		t.Fatalf("generate client binding: %v", err)
	}
	if len(token) != AdminMFAClientBindingTokenLength ||
		!strings.HasPrefix(token, AdminMFAClientBindingTokenPrefix) ||
		strings.HasPrefix(token, AdminMFAPreauthTokenPrefix) {
		t.Fatalf("non-canonical or non-separated client binding %q", token)
	}
	hashedDigest, err := HashAdminMFAClientBindingToken(token)
	if err != nil || hashedDigest != generatedDigest ||
		!validAdminMFAClientBindingHash(generatedDigest) {
		t.Fatalf(
			"generated=%x hashed=%x error=%v",
			generatedDigest,
			hashedDigest,
			err,
		)
	}
}

func TestAdminMFAClientBindingRejectsMalformedAndEntropyFailure(t *testing.T) {
	digest, err := HashAdminMFAClientBindingToken("not-a-binding")
	if !errors.Is(err, ErrInvalidAdminMFAClientBindingToken) ||
		digest != (AdminMFAClientBindingHash{}) {
		t.Fatalf("digest=%x error=%v", digest, err)
	}

	token, digest, err := GenerateAdminMFAClientBindingTokenWithEntropy(
		&adminMFAPreauthFailingReader{},
	)
	if !errors.Is(err, ErrAdminMFAClientBindingTokenEntropy) ||
		token != "" ||
		digest != (AdminMFAClientBindingHash{}) {
		t.Fatalf("token=%q digest=%x error=%v", token, digest, err)
	}
}

type adminMFAPreauthFailingReader struct{}

func (*adminMFAPreauthFailingReader) Read([]byte) (int, error) {
	return 0, errors.New("sensitive entropy implementation error")
}
