package auth

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
)

type retainingEntropyReader struct {
	value    byte
	retained []byte
	err      error
	limit    int
}

func (reader *retainingEntropyReader) Read(destination []byte) (int, error) {
	reader.retained = destination
	limit := len(destination)
	if reader.limit >= 0 && reader.limit < limit {
		limit = reader.limit
	}
	for index := 0; index < limit; index++ {
		destination[index] = reader.value
	}
	if reader.err != nil {
		return limit, reader.err
	}
	if limit < len(destination) {
		return limit, io.EOF
	}
	return limit, nil
}

func TestRefreshTokenGenerationAndHashStability(t *testing.T) {
	entropy := bytes.Repeat([]byte{0xa5}, RefreshTokenEntropySize)
	carrier, generatedDigest, err := GenerateRefreshTokenWithEntropy(bytes.NewReader(entropy))
	if err != nil {
		t.Fatal(err)
	}
	if len(carrier) != RefreshTokenLength || len(carrier) > MaxRefreshTokenLength {
		t.Fatalf("carrier length = %d; want %d", len(carrier), RefreshTokenLength)
	}
	if !strings.HasPrefix(carrier, RefreshTokenPrefix) {
		t.Fatalf("carrier does not use the fixed prefix: %q", carrier)
	}
	if strings.Contains(carrier, "=") {
		t.Fatalf("carrier contains Base64 padding: %q", carrier)
	}

	wantDigest := sha256.Sum256([]byte(carrier))
	if generatedDigest != wantDigest {
		t.Fatalf("generated digest = %x; want %x", generatedDigest, wantDigest)
	}
	for attempt := 0; attempt < 3; attempt++ {
		digest, hashErr := HashRefreshToken(carrier)
		if hashErr != nil {
			t.Fatalf("HashRefreshToken() attempt %d: %v", attempt, hashErr)
		}
		if digest != generatedDigest {
			t.Fatalf("digest attempt %d = %x; want %x", attempt, digest, generatedDigest)
		}
	}
}

func TestRefreshTokenGenerationUsesUniqueCryptoRandomValues(t *testing.T) {
	const sampleSize = 128
	seen := make(map[string]struct{}, sampleSize)
	for index := 0; index < sampleSize; index++ {
		carrier, digest, err := GenerateRefreshToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := seen[carrier]; exists {
			t.Fatalf("duplicate refresh token at sample %d", index)
		}
		seen[carrier] = struct{}{}

		hashed, err := HashRefreshToken(carrier)
		if err != nil {
			t.Fatal(err)
		}
		if hashed != digest {
			t.Fatalf("digest mismatch at sample %d", index)
		}
	}
}

func TestRefreshTokenEntropyFailuresAreUniformAndWiped(t *testing.T) {
	secretError := errors.New("entropy reader exposed SHOULD_NOT_ESCAPE")
	tests := []struct {
		name   string
		reader io.Reader
	}{
		{name: "nil reader", reader: nil},
		{name: "short read", reader: bytes.NewReader(bytes.Repeat([]byte{0x7b}, RefreshTokenEntropySize-1))},
		{
			name: "reader error after partial secret",
			reader: &retainingEntropyReader{
				value: 0x6c,
				err:   secretError,
				limit: RefreshTokenEntropySize / 2,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			carrier, digest, err := GenerateRefreshTokenWithEntropy(test.reader)
			if !errors.Is(err, ErrRefreshTokenEntropy) || err != ErrRefreshTokenEntropy {
				t.Fatalf("error = %v; want uniform ErrRefreshTokenEntropy", err)
			}
			if carrier != "" {
				t.Fatalf("failure returned a partial carrier: %q", carrier)
			}
			if digest != [sha256.Size]byte{} {
				t.Fatalf("failure returned a digest: %x", digest)
			}
			if strings.Contains(err.Error(), "SHOULD_NOT_ESCAPE") {
				t.Fatalf("entropy error leaked reader content: %v", err)
			}
		})
	}

	reader := &retainingEntropyReader{value: 0x5a, limit: RefreshTokenEntropySize}
	if _, _, err := GenerateRefreshTokenWithEntropy(reader); err != nil {
		t.Fatal(err)
	}
	if len(reader.retained) != RefreshTokenEntropySize {
		t.Fatalf("retained buffer length = %d", len(reader.retained))
	}
	for index, value := range reader.retained {
		if value != 0 {
			t.Fatalf("entropy byte %d was not wiped", index)
		}
	}
}

func TestRefreshTokenRejectsMalformedCarriersWithDummyDigest(t *testing.T) {
	valid, validDigest, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{0x42}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HashRefreshToken(valid); err != nil {
		t.Fatal(err)
	}

	nonCanonicalTail := []byte(valid)
	const rawBase64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastIndex := strings.IndexByte(rawBase64URLAlphabet, nonCanonicalTail[len(nonCanonicalTail)-1])
	if lastIndex < 0 || lastIndex&0x03 != 0 {
		t.Fatalf("unexpected canonical final character %q", nonCanonicalTail[len(nonCanonicalTail)-1])
	}
	nonCanonicalTail[len(nonCanonicalTail)-1] = rawBase64URLAlphabet[lastIndex+1]

	badCharacter := []byte(valid)
	badCharacter[len(RefreshTokenPrefix)+3] = '+'
	padded := valid[:len(valid)-1] + "="
	wrongPrefix := "w2c_rt_2_" + valid[len(RefreshTokenPrefix):]
	tests := []struct {
		name    string
		carrier string
	}{
		{name: "empty", carrier: ""},
		{name: "one byte short", carrier: valid[:len(valid)-1]},
		{name: "one byte long", carrier: valid + "A"},
		{name: "well beyond maximum", carrier: strings.Repeat("A", MaxRefreshTokenLength+4096)},
		{name: "wrong version prefix", carrier: wrongPrefix},
		{name: "padding", carrier: padded},
		{name: "appended padding", carrier: valid + "="},
		{name: "standard Base64 character", carrier: string(badCharacter)},
		{name: "space", carrier: valid[:len(valid)-1] + " "},
		{name: "newline", carrier: valid[:len(valid)-1] + "\n"},
		{name: "NUL", carrier: valid[:len(valid)-1] + "\x00"},
		{name: "Unicode", carrier: valid[:len(valid)-1] + "界"},
		{name: "noncanonical trailing bits", carrier: string(nonCanonicalTail)},
	}

	var dummyDigest [sha256.Size]byte
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			digest, hashErr := HashRefreshToken(test.carrier)
			if !errors.Is(hashErr, ErrInvalidRefreshToken) || hashErr != ErrInvalidRefreshToken {
				t.Fatalf("error = %v; want uniform ErrInvalidRefreshToken", hashErr)
			}
			if strings.Contains(hashErr.Error(), test.carrier) && test.carrier != "" {
				t.Fatalf("error leaked the supplied carrier: %v", hashErr)
			}
			if index == 0 {
				dummyDigest = digest
			} else if digest != dummyDigest {
				t.Fatalf("malformed digest = %x; want fixed dummy %x", digest, dummyDigest)
			}
			if digest == validDigest {
				t.Fatal("malformed carrier used the valid carrier digest")
			}
		})
	}
}

func TestRefreshTokenCanonicalMutationChangesDigest(t *testing.T) {
	valid, originalDigest, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{0x33}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	mutated := []byte(valid)
	payloadIndex := len(RefreshTokenPrefix) + 1
	if mutated[payloadIndex] == 'A' {
		mutated[payloadIndex] = 'B'
	} else {
		mutated[payloadIndex] = 'A'
	}

	mutatedDigest, err := HashRefreshToken(string(mutated))
	if err != nil {
		t.Fatalf("canonical mutation should remain structurally valid: %v", err)
	}
	if mutatedDigest == originalDigest {
		t.Fatal("canonical mutation did not change the database digest")
	}
}

func TestRefreshTokenWipeBytes(t *testing.T) {
	buffer := bytes.Repeat([]byte{0xd4}, 64)
	wipeRefreshTokenBytes(buffer)
	for index, value := range buffer {
		if value != 0 {
			t.Fatalf("buffer byte %d was not wiped", index)
		}
	}

	wipeRefreshTokenBytes(nil)
}
