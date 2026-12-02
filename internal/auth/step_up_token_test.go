package auth

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
)

type adminStepUpTokenTestCase struct {
	name         string
	prefix       string
	entropySize  int
	length       int
	invalidError error
	entropyError error
	generate     func() (string, [sha256.Size]byte, error)
	withEntropy  func(io.Reader) (string, [sha256.Size]byte, error)
	hash         func(string) ([sha256.Size]byte, error)
}

func adminStepUpTokenTestCases() []adminStepUpTokenTestCase {
	return []adminStepUpTokenTestCase{
		{
			name:         "challenge",
			prefix:       AdminStepUpChallengeTokenPrefix,
			entropySize:  AdminStepUpChallengeTokenEntropySize,
			length:       AdminStepUpChallengeTokenLength,
			invalidError: ErrInvalidAdminStepUpChallengeToken,
			entropyError: ErrAdminStepUpChallengeTokenEntropy,
			generate:     GenerateAdminStepUpChallengeToken,
			withEntropy:  GenerateAdminStepUpChallengeTokenWithEntropy,
			hash:         HashAdminStepUpChallengeToken,
		},
		{
			name:         "browser binding",
			prefix:       AdminStepUpBrowserBindingTokenPrefix,
			entropySize:  AdminStepUpBrowserBindingTokenEntropySize,
			length:       AdminStepUpBrowserBindingTokenLength,
			invalidError: ErrInvalidAdminStepUpBrowserBindingToken,
			entropyError: ErrAdminStepUpBrowserBindingTokenEntropy,
			generate:     GenerateAdminStepUpBrowserBindingToken,
			withEntropy:  GenerateAdminStepUpBrowserBindingTokenWithEntropy,
			hash:         HashAdminStepUpBrowserBindingToken,
		},
		{
			name:         "proof",
			prefix:       AdminStepUpProofTokenPrefix,
			entropySize:  AdminStepUpProofTokenEntropySize,
			length:       AdminStepUpProofTokenLength,
			invalidError: ErrInvalidAdminStepUpProofToken,
			entropyError: ErrAdminStepUpProofTokenEntropy,
			generate:     GenerateAdminStepUpProofToken,
			withEntropy:  GenerateAdminStepUpProofTokenWithEntropy,
			hash:         HashAdminStepUpProofToken,
		},
	}
}

func TestAdminStepUpTokenRoundTrips(t *testing.T) {
	for index, test := range adminStepUpTokenTestCases() {
		t.Run(test.name, func(t *testing.T) {
			entropy := bytes.Repeat(
				[]byte{byte(0x31 + index)},
				test.entropySize,
			)
			carrier, generatedDigest, err := test.withEntropy(
				bytes.NewReader(entropy),
			)
			if err != nil {
				t.Fatalf("generate carrier: %v", err)
			}
			if len(carrier) != test.length ||
				!strings.HasPrefix(carrier, test.prefix) ||
				strings.Contains(carrier, "=") {
				t.Fatalf("non-canonical carrier %q", carrier)
			}
			if generatedDigest != sha256.Sum256([]byte(carrier)) {
				t.Fatalf("generated digest does not hash the full carrier")
			}

			hashedDigest, err := test.hash(carrier)
			if err != nil {
				t.Fatalf("hash carrier: %v", err)
			}
			if hashedDigest != generatedDigest {
				t.Fatalf(
					"generated digest %x differs from parsed digest %x",
					generatedDigest,
					hashedDigest,
				)
			}

			randomCarrier, randomDigest, err := test.generate()
			if err != nil {
				t.Fatalf("generate with crypto/rand: %v", err)
			}
			randomHashedDigest, err := test.hash(randomCarrier)
			if err != nil || randomHashedDigest != randomDigest {
				t.Fatalf(
					"crypto/rand carrier digest=%x parsed=%x error=%v",
					randomDigest,
					randomHashedDigest,
					err,
				)
			}
		})
	}
}

func TestAdminStepUpTokensRejectMalformedCarriersUniformly(t *testing.T) {
	const rawBase64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	for _, test := range adminStepUpTokenTestCases() {
		t.Run(test.name, func(t *testing.T) {
			valid, validDigest, err := test.withEntropy(bytes.NewReader(
				bytes.Repeat([]byte{0x42}, test.entropySize),
			))
			if err != nil {
				t.Fatalf("generate fixture: %v", err)
			}

			nonCanonicalTail := []byte(valid)
			lastIndex := strings.IndexByte(
				rawBase64URLAlphabet,
				nonCanonicalTail[len(nonCanonicalTail)-1],
			)
			if lastIndex < 0 || lastIndex&0x03 != 0 {
				t.Fatalf(
					"unexpected canonical final character %q",
					nonCanonicalTail[len(nonCanonicalTail)-1],
				)
			}
			nonCanonicalTail[len(nonCanonicalTail)-1] =
				rawBase64URLAlphabet[lastIndex+1]

			badCharacter := []byte(valid)
			badCharacter[len(test.prefix)+3] = '+'
			wrongVersion := test.prefix[:len(test.prefix)-2] +
				"0_" +
				valid[len(test.prefix):]

			malformed := []struct {
				name    string
				carrier string
			}{
				{name: "empty", carrier: ""},
				{name: "short", carrier: valid[:len(valid)-1]},
				{name: "long", carrier: valid + "A"},
				{name: "very long", carrier: strings.Repeat("A", 4096)},
				{name: "wrong version", carrier: wrongVersion},
				{name: "padding", carrier: valid[:len(valid)-1] + "="},
				{name: "bad alphabet", carrier: string(badCharacter)},
				{name: "space", carrier: valid[:len(valid)-1] + " "},
				{name: "newline", carrier: valid[:len(valid)-1] + "\n"},
				{name: "NUL", carrier: valid[:len(valid)-1] + "\x00"},
				{name: "Unicode", carrier: valid[:len(valid)-1] + "界"},
				{
					name:    "noncanonical trailing bits",
					carrier: string(nonCanonicalTail),
				},
			}

			for _, malformedCase := range malformed {
				t.Run(malformedCase.name, func(t *testing.T) {
					digest, hashErr := test.hash(malformedCase.carrier)
					if hashErr != test.invalidError ||
						!errors.Is(hashErr, test.invalidError) {
						t.Fatalf(
							"error=%v; want uniform %v",
							hashErr,
							test.invalidError,
						)
					}
					if digest != ([sha256.Size]byte{}) {
						t.Fatalf(
							"malformed carrier returned digest %x",
							digest,
						)
					}
					if digest == validDigest {
						t.Fatal("malformed carrier reused the valid digest")
					}
					if malformedCase.carrier != "" &&
						strings.Contains(
							hashErr.Error(),
							malformedCase.carrier,
						) {
						t.Fatalf("error leaked supplied carrier: %v", hashErr)
					}
				})
			}
		})
	}
}

func TestAdminStepUpTokensKeepCarrierDomainsSeparate(t *testing.T) {
	tests := adminStepUpTokenTestCases()
	carriers := make([]string, len(tests))
	digests := make([][sha256.Size]byte, len(tests))
	entropy := bytes.Repeat([]byte{0x7e}, adminStepUpTokenEntropySize)

	for index, test := range tests {
		carrier, digest, err := test.withEntropy(bytes.NewReader(entropy))
		if err != nil {
			t.Fatalf("%s generation: %v", test.name, err)
		}
		carriers[index] = carrier
		digests[index] = digest
	}

	for leftIndex, left := range tests {
		for rightIndex, rightCarrier := range carriers {
			if leftIndex == rightIndex {
				continue
			}
			if digests[leftIndex] == digests[rightIndex] {
				t.Fatalf(
					"%s and %s carriers shared a digest",
					left.name,
					tests[rightIndex].name,
				)
			}
			digest, err := left.hash(rightCarrier)
			if err != left.invalidError ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf(
					"%s accepted %s carrier: digest=%x error=%v",
					left.name,
					tests[rightIndex].name,
					digest,
					err,
				)
			}
		}
	}
}

func TestAdminStepUpTokenEntropyFailuresAreUniformAndWiped(t *testing.T) {
	secretError := errors.New("reader detail SHOULD_NOT_ESCAPE")

	for _, test := range adminStepUpTokenTestCases() {
		t.Run(test.name, func(t *testing.T) {
			var typedNil *adminStepUpRetainingEntropyReader
			readers := []io.Reader{
				nil,
				typedNil,
				bytes.NewReader(make([]byte, test.entropySize-1)),
				&adminStepUpRetainingEntropyReader{
					value: 0x6c,
					limit: test.entropySize / 2,
					err:   secretError,
				},
			}

			for index, reader := range readers {
				carrier, digest, err := test.withEntropy(reader)
				if err != test.entropyError ||
					!errors.Is(err, test.entropyError) {
					t.Fatalf(
						"reader %d error=%v; want uniform %v",
						index,
						err,
						test.entropyError,
					)
				}
				if carrier != "" || digest != ([sha256.Size]byte{}) {
					t.Fatalf(
						"reader %d returned carrier=%q digest=%x",
						index,
						carrier,
						digest,
					)
				}
				if strings.Contains(err.Error(), "SHOULD_NOT_ESCAPE") {
					t.Fatalf("reader %d leaked entropy error: %v", index, err)
				}
			}

			reader := &adminStepUpRetainingEntropyReader{
				value: 0x5a,
				limit: test.entropySize,
			}
			if _, _, err := test.withEntropy(reader); err != nil {
				t.Fatalf("generate wipe fixture: %v", err)
			}
			if len(reader.retained) != test.entropySize {
				t.Fatalf(
					"retained buffer length=%d; want %d",
					len(reader.retained),
					test.entropySize,
				)
			}
			for index, value := range reader.retained {
				if value != 0 {
					t.Fatalf("entropy byte %d was not wiped", index)
				}
			}
		})
	}
}

func TestAdminStepUpTokenCanonicalMutationChangesDigest(t *testing.T) {
	for _, test := range adminStepUpTokenTestCases() {
		t.Run(test.name, func(t *testing.T) {
			carrier, originalDigest, err := test.withEntropy(bytes.NewReader(
				bytes.Repeat([]byte{0x33}, test.entropySize),
			))
			if err != nil {
				t.Fatal(err)
			}
			mutated := []byte(carrier)
			payloadIndex := len(test.prefix) + 1
			if mutated[payloadIndex] == 'A' {
				mutated[payloadIndex] = 'B'
			} else {
				mutated[payloadIndex] = 'A'
			}

			mutatedDigest, err := test.hash(string(mutated))
			if err != nil {
				t.Fatalf("canonical mutation was rejected: %v", err)
			}
			if mutatedDigest == originalDigest {
				t.Fatal("canonical mutation did not change the digest")
			}
		})
	}
}

func TestAdminStepUpTokenWipeBytes(t *testing.T) {
	buffer := bytes.Repeat([]byte{0xd4}, 64)
	wipeAdminStepUpTokenBytes(buffer)
	for index, value := range buffer {
		if value != 0 {
			t.Fatalf("buffer byte %d was not wiped", index)
		}
	}
	wipeAdminStepUpTokenBytes(nil)
}

type adminStepUpRetainingEntropyReader struct {
	value    byte
	retained []byte
	err      error
	limit    int
}

func (reader *adminStepUpRetainingEntropyReader) Read(
	destination []byte,
) (int, error) {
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
