package auth

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTOTPRFC6238SHA1Vectors(t *testing.T) {
	t.Parallel()

	secret := []byte("12345678901234567890")
	totp, err := NewTOTP(TOTPOptions{
		Digits: 8,
		Period: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}

	tests := []struct {
		unixSeconds int64
		want        string
	}{
		{unixSeconds: 59, want: "94287082"},
		{unixSeconds: 1_111_111_109, want: "07081804"},
		{unixSeconds: 1_111_111_111, want: "14050471"},
		{unixSeconds: 1_234_567_890, want: "89005924"},
		{unixSeconds: 2_000_000_000, want: "69279037"},
		{unixSeconds: 20_000_000_000, want: "65353130"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.want, func(t *testing.T) {
			t.Parallel()
			code, timeStep, err := totp.CodeAt(
				secret,
				time.Unix(test.unixSeconds, 0),
			)
			if err != nil {
				t.Fatalf("CodeAt() error = %v", err)
			}
			if code != test.want {
				t.Fatalf("CodeAt() code = %q, want %q", code, test.want)
			}
			if timeStep != test.unixSeconds/30 {
				t.Fatalf("CodeAt() time step = %d, want %d", timeStep, test.unixSeconds/30)
			}
		})
	}
}

func TestTOTPDefaultsAndInjectedClock(t *testing.T) {
	t.Parallel()

	now := time.Unix(59, 987_654_321)
	totp, err := NewTOTP(TOTPOptions{
		Clock: TOTPClockFunc(func() time.Time { return now }),
	})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}
	secret := []byte("12345678901234567890")

	code, timeStep, err := totp.Code(secret)
	if err != nil {
		t.Fatalf("Code() error = %v", err)
	}
	if code != "287082" {
		t.Fatalf("Code() = %q, want %q", code, "287082")
	}
	if timeStep != 1 {
		t.Fatalf("Code() time step = %d, want 1", timeStep)
	}
	matchedStep, err := totp.Verify(secret, code)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if matchedStep != timeStep {
		t.Fatalf("Verify() time step = %d, want %d", matchedStep, timeStep)
	}
}

func TestTOTPWindowReturnsExactTimeStep(t *testing.T) {
	t.Parallel()

	secret := []byte("window-test-secret-123")
	now := time.Unix(3_000, 0)
	totp, err := NewTOTP(TOTPOptions{Window: 2})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}

	for offset := -2; offset <= 2; offset++ {
		at := now.Add(time.Duration(offset) * DefaultTOTPPeriod)
		code, wantStep, err := totp.CodeAt(secret, at)
		if err != nil {
			t.Fatalf("CodeAt(offset=%d) error = %v", offset, err)
		}
		gotStep, err := totp.VerifyAt(secret, code, now)
		if err != nil {
			t.Fatalf("VerifyAt(offset=%d) error = %v", offset, err)
		}
		if gotStep != wantStep {
			t.Fatalf("VerifyAt(offset=%d) step = %d, want %d", offset, gotStep, wantStep)
		}
	}

	outsideCode, _, err := totp.CodeAt(secret, now.Add(3*DefaultTOTPPeriod))
	if err != nil {
		t.Fatalf("CodeAt(outside window) error = %v", err)
	}
	if _, err := totp.VerifyAt(secret, outsideCode, now); !errors.Is(err, ErrInvalidTOTPCode) {
		t.Fatalf("VerifyAt(outside window) error = %v, want %v", err, ErrInvalidTOTPCode)
	}
}

func TestTOTPReplayTimeStepIsStable(t *testing.T) {
	t.Parallel()

	secret := []byte("replay-test-secret-12")
	now := time.Unix(1_234_567_890, 0)
	totp, err := NewTOTP(TOTPOptions{})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}
	code, issuedStep, err := totp.CodeAt(secret, now)
	if err != nil {
		t.Fatalf("CodeAt() error = %v", err)
	}

	firstStep, err := totp.VerifyAt(secret, code, now)
	if err != nil {
		t.Fatalf("first VerifyAt() error = %v", err)
	}
	secondStep, err := totp.VerifyAt(secret, code, now)
	if err != nil {
		t.Fatalf("second VerifyAt() error = %v", err)
	}
	if firstStep != issuedStep || secondStep != issuedStep {
		t.Fatalf(
			"replayed code steps = (%d, %d), want %d",
			firstStep,
			secondStep,
			issuedStep,
		)
	}
}

func TestTOTPRejectsMalformedAndIncorrectCodesUniformly(t *testing.T) {
	t.Parallel()

	secret := []byte("malformed-test-secret")
	now := time.Unix(1_234_567_890, 0)
	totp, err := NewTOTP(TOTPOptions{})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}

	for _, code := range []string{
		"",
		"1",
		"12345",
		"1234567",
		"0000000000000000000000",
		"abcdef",
		"１２３４５６",
		"00000 ",
		"00000\n",
		"999999",
	} {
		if _, err := totp.VerifyAt(secret, code, now); !errors.Is(err, ErrInvalidTOTPCode) {
			t.Errorf("VerifyAt(%q) error = %v, want %v", code, err, ErrInvalidTOTPCode)
		}
	}
}

func TestTOTPTimeStepZeroDoesNotAcceptSyntheticPreviousStep(t *testing.T) {
	t.Parallel()

	secret := []byte("time-zero-test-secret")
	totp, err := NewTOTP(TOTPOptions{Window: 2})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}
	code, issuedStep, err := totp.CodeAt(secret, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("CodeAt() error = %v", err)
	}
	if issuedStep != 0 {
		t.Fatalf("CodeAt() time step = %d, want 0", issuedStep)
	}
	matchedStep, err := totp.VerifyAt(secret, code, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("VerifyAt() error = %v", err)
	}
	if matchedStep != 0 {
		t.Fatalf("VerifyAt() time step = %d, want 0", matchedStep)
	}
}

func TestTOTPSecretGenerationAndCanonicalBase32(t *testing.T) {
	t.Parallel()

	entropy := bytes.Repeat([]byte{0xa5}, MaxTOTPSecretSize)
	secret, err := GenerateTOTPSecretWithEntropy(
		MaxTOTPSecretSize,
		bytes.NewReader(entropy),
	)
	if err != nil {
		t.Fatalf("GenerateTOTPSecretWithEntropy() error = %v", err)
	}
	if !bytes.Equal(secret, entropy) {
		t.Fatal("GenerateTOTPSecretWithEntropy() did not return entropy bytes")
	}

	encoded, err := EncodeTOTPSecret(secret)
	if err != nil {
		t.Fatalf("EncodeTOTPSecret() error = %v", err)
	}
	if strings.Contains(encoded, "=") || encoded != strings.ToUpper(encoded) {
		t.Fatalf("EncodeTOTPSecret() = %q, want uppercase unpadded Base32", encoded)
	}
	decoded, err := DecodeTOTPSecret(encoded)
	if err != nil {
		t.Fatalf("DecodeTOTPSecret() error = %v", err)
	}
	if !bytes.Equal(decoded, secret) {
		t.Fatal("DecodeTOTPSecret() did not round-trip secret")
	}

	defaultSecret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret() error = %v", err)
	}
	if len(defaultSecret) != DefaultTOTPSecretSize {
		t.Fatalf(
			"GenerateTOTPSecret() length = %d, want %d",
			len(defaultSecret),
			DefaultTOTPSecretSize,
		)
	}
}

func TestTOTPRejectsInvalidSecretsAndEncodings(t *testing.T) {
	t.Parallel()

	for _, size := range []int{-1, 0, MinTOTPSecretSize - 1, MaxTOTPSecretSize + 1} {
		if _, err := GenerateTOTPSecretWithEntropy(size, strings.NewReader("unused")); !errors.Is(err, ErrInvalidTOTPSecret) {
			t.Errorf(
				"GenerateTOTPSecretWithEntropy(size=%d) error = %v, want %v",
				size,
				err,
				ErrInvalidTOTPSecret,
			)
		}
	}
	if _, err := GenerateTOTPSecretWithEntropy(DefaultTOTPSecretSize, nil); !errors.Is(err, ErrTOTPEntropy) {
		t.Fatalf("nil entropy error = %v, want %v", err, ErrTOTPEntropy)
	}
	if _, err := GenerateTOTPSecretWithEntropy(DefaultTOTPSecretSize, errorReader{}); !errors.Is(err, ErrTOTPEntropy) {
		t.Fatalf("failed entropy error = %v, want %v", err, ErrTOTPEntropy)
	}

	for _, secret := range [][]byte{
		nil,
		make([]byte, MinTOTPSecretSize-1),
		make([]byte, MaxTOTPSecretSize+1),
	} {
		if _, err := EncodeTOTPSecret(secret); !errors.Is(err, ErrInvalidTOTPSecret) {
			t.Errorf("EncodeTOTPSecret(length=%d) error = %v, want %v", len(secret), err, ErrInvalidTOTPSecret)
		}
	}

	validEncoded, err := EncodeTOTPSecret(make([]byte, MinTOTPSecretSize))
	if err != nil {
		t.Fatalf("EncodeTOTPSecret(valid) error = %v", err)
	}
	invalidEncodings := []string{
		"",
		strings.ToLower(validEncoded),
		validEncoded + "=",
		" " + validEncoded,
		validEncoded + " ",
		strings.Repeat("A", rawTOTPBase32Encoding().EncodedLen(MaxTOTPSecretSize)+1),
		"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
		strings.Repeat("A", 33) + "B",
	}
	for _, encoded := range invalidEncodings {
		if _, err := DecodeTOTPSecret(encoded); !errors.Is(err, ErrInvalidTOTPSecret) {
			t.Errorf("DecodeTOTPSecret(%q) error = %v, want %v", encoded, err, ErrInvalidTOTPSecret)
		}
	}
}

func TestTOTPConfigurationBoundaries(t *testing.T) {
	t.Parallel()

	valid := []TOTPOptions{
		{},
		{Digits: 6},
		{Digits: 8},
		{Period: MinTOTPPeriod},
		{Period: MaxTOTPPeriod},
		{Window: MaxTOTPWindow},
	}
	for _, options := range valid {
		if _, err := NewTOTP(options); err != nil {
			t.Errorf("NewTOTP(%+v) error = %v", options, err)
		}
	}

	invalid := []TOTPOptions{
		{Digits: -1},
		{Digits: 5},
		{Digits: 7},
		{Digits: 9},
		{Period: -time.Second},
		{Period: MinTOTPPeriod - time.Second},
		{Period: MaxTOTPPeriod + time.Second},
		{Period: DefaultTOTPPeriod + time.Nanosecond},
		{Window: -1},
		{Window: MaxTOTPWindow + 1},
		{Clock: TOTPClockFunc(nil)},
	}
	for _, options := range invalid {
		if _, err := NewTOTP(options); !errors.Is(err, ErrInvalidTOTPConfig) {
			t.Errorf(
				"NewTOTP(%+v) error = %v, want %v",
				options,
				err,
				ErrInvalidTOTPConfig,
			)
		}
	}
}

func TestTOTPRejectsInvalidTimeAndSecret(t *testing.T) {
	t.Parallel()

	totp, err := NewTOTP(TOTPOptions{})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}
	validSecret := make([]byte, MinTOTPSecretSize)
	if _, _, err := totp.CodeAt(validSecret, time.Unix(-1, 0)); !errors.Is(err, ErrInvalidTOTPTime) {
		t.Fatalf("CodeAt(pre-epoch) error = %v, want %v", err, ErrInvalidTOTPTime)
	}
	if _, err := totp.VerifyAt(validSecret, "000000", time.Unix(-1, 0)); !errors.Is(err, ErrInvalidTOTPTime) {
		t.Fatalf("VerifyAt(pre-epoch) error = %v, want %v", err, ErrInvalidTOTPTime)
	}
	for _, secret := range [][]byte{
		nil,
		make([]byte, MinTOTPSecretSize-1),
		make([]byte, MaxTOTPSecretSize+1),
	} {
		if _, _, err := totp.CodeAt(secret, time.Unix(0, 0)); !errors.Is(err, ErrInvalidTOTPSecret) {
			t.Errorf("CodeAt(secret length=%d) error = %v, want %v", len(secret), err, ErrInvalidTOTPSecret)
		}
		if _, err := totp.VerifyAt(secret, "000000", time.Unix(0, 0)); !errors.Is(err, ErrInvalidTOTPSecret) {
			t.Errorf("VerifyAt(secret length=%d) error = %v, want %v", len(secret), err, ErrInvalidTOTPSecret)
		}
	}

	var nilTOTP *TOTP
	if _, _, err := nilTOTP.CodeAt(validSecret, time.Unix(0, 0)); !errors.Is(err, ErrInvalidTOTPConfig) {
		t.Fatalf("nil CodeAt() error = %v, want %v", err, ErrInvalidTOTPConfig)
	}
	if _, err := nilTOTP.VerifyAt(validSecret, "000000", time.Unix(0, 0)); !errors.Is(err, ErrInvalidTOTPConfig) {
		t.Fatalf("nil VerifyAt() error = %v, want %v", err, ErrInvalidTOTPConfig)
	}
}

func TestTOTPConcurrentUse(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_234_567_890, 0)
	totp, err := NewTOTP(TOTPOptions{
		Window: 1,
		Clock:  TOTPClockFunc(func() time.Time { return now }),
	})
	if err != nil {
		t.Fatalf("NewTOTP() error = %v", err)
	}
	secret := []byte("concurrency-test-key!")
	code, wantStep, err := totp.Code(secret)
	if err != nil {
		t.Fatalf("Code() error = %v", err)
	}

	const goroutines = 32
	var waitGroup sync.WaitGroup
	errorsChannel := make(chan error, goroutines)
	for index := 0; index < goroutines; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			gotStep, err := totp.Verify(secret, code)
			if err != nil {
				errorsChannel <- err
				return
			}
			if gotStep != wantStep {
				errorsChannel <- errors.New("unexpected matched time step")
			}
		}()
	}
	waitGroup.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		t.Errorf("concurrent Verify() error = %v", err)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}
