package secureid

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

var fixedTime = time.Date(
	2026,
	time.July,
	30,
	8,
	0,
	0,
	123000000,
	time.UTC,
)

func TestGeneratorCreatesCanonicalUUIDv7AndPublicID(t *testing.T) {
	entropy := bytes.NewReader(bytes.Repeat([]byte{0xab}, 64))
	generator, err := newGenerator(entropy, func() time.Time {
		return fixedTime
	})
	if err != nil {
		t.Fatal(err)
	}

	uuid, err := generator.UUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if len(uuid) != 36 ||
		uuid[8] != '-' ||
		uuid[13] != '-' ||
		uuid[18] != '-' ||
		uuid[23] != '-' ||
		uuid[14] != '7' ||
		!strings.ContainsRune("89ab", rune(uuid[19])) ||
		uuid != strings.ToLower(uuid) {
		t.Fatalf("UUIDv7=%q", uuid)
	}

	publicID, err := generator.PublicID("inv_")
	if err != nil {
		t.Fatal(err)
	}
	if len(publicID) != len("inv_")+ulidTextSize ||
		!strings.HasPrefix(publicID, "inv_") {
		t.Fatalf("public ID=%q", publicID)
	}
	for _, character := range publicID[len("inv_"):] {
		if !strings.ContainsRune(crockfordAlphabet, character) {
			t.Fatalf("non-Crockford character %q in %q", character, publicID)
		}
	}
	if publicID[len("inv_")] > '7' {
		t.Fatalf("ULID overflow prefix in %q", publicID)
	}
}

func TestGeneratorRejectsInvalidInputsAndDependencyFailures(t *testing.T) {
	if _, err := newGenerator(nil, time.Now); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("nil entropy error=%v", err)
	}
	if _, err := newGenerator(bytes.NewReader(nil), nil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("nil clock error=%v", err)
	}

	var nilGenerator *Generator
	if _, err := nilGenerator.UUIDv7(); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("nil UUID generator error=%v", err)
	}
	if _, err := nilGenerator.PublicID("pi_"); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("nil public generator error=%v", err)
	}

	generator, err := newGenerator(
		bytes.NewReader(bytes.Repeat([]byte{1}, 64)),
		func() time.Time { return fixedTime },
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{
		"",
		"_",
		"PI_",
		"1pi_",
		"pi",
		"pi-_",
		strings.Repeat("a", maxPrefixBytes) + "_",
	} {
		if _, err := generator.PublicID(prefix); !errors.Is(
			err,
			ErrInvalidPrefix,
		) {
			t.Fatalf("prefix %q error=%v", prefix, err)
		}
	}

	exhausted, err := newGenerator(
		bytes.NewReader(nil),
		func() time.Time { return fixedTime },
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exhausted.UUIDv7(); !errors.Is(
		err,
		ErrEntropyUnavailable,
	) {
		t.Fatalf("UUID entropy error=%v", err)
	}
	if _, err := exhausted.PublicID("q_"); !errors.Is(
		err,
		ErrEntropyUnavailable,
	) {
		t.Fatalf("ULID entropy error=%v", err)
	}

	outOfRange, err := newGenerator(
		bytes.NewReader(bytes.Repeat([]byte{1}, 64)),
		func() time.Time { return time.UnixMilli(-1) },
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outOfRange.UUIDv7(); !errors.Is(
		err,
		ErrClockOutOfRange,
	) {
		t.Fatalf("UUID clock error=%v", err)
	}
	if _, err := outOfRange.PublicID("q_"); !errors.Is(
		err,
		ErrClockOutOfRange,
	) {
		t.Fatalf("ULID clock error=%v", err)
	}
}

type serialOnlyReader struct {
	mu     sync.Mutex
	active bool
}

func (reader *serialOnlyReader) Read(destination []byte) (int, error) {
	reader.mu.Lock()
	if reader.active {
		reader.mu.Unlock()
		return 0, errors.New("concurrent read")
	}
	reader.active = true
	reader.mu.Unlock()

	for index := range destination {
		destination[index] = byte(index + 1)
	}

	reader.mu.Lock()
	reader.active = false
	reader.mu.Unlock()
	return len(destination), nil
}

func TestGeneratorSerializesEntropyAndProducesUniqueConcurrentIDs(
	t *testing.T,
) {
	generator, err := newGenerator(
		&serialOnlyReader{},
		func() time.Time { return fixedTime },
	)
	if err != nil {
		t.Fatal(err)
	}

	const count = 32
	results := make(chan string, count)
	errorsChannel := make(chan error, count)
	var wait sync.WaitGroup
	for index := 0; index < count; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			identifier, generateErr := generator.PublicID("pi_")
			if generateErr != nil {
				errorsChannel <- generateErr
				return
			}
			results <- identifier
		}()
	}
	wait.Wait()
	close(results)
	close(errorsChannel)
	for generateErr := range errorsChannel {
		t.Fatal(generateErr)
	}

	// A hostile deterministic reader proves serialization but not uniqueness.
	// Production uses crypto/rand; verify uniqueness separately with it.
	production := New()
	seen := make(map[string]struct{}, count)
	for index := 0; index < count; index++ {
		identifier, generateErr := production.PublicID("pi_")
		if generateErr != nil {
			t.Fatal(generateErr)
		}
		if _, duplicate := seen[identifier]; duplicate {
			t.Fatalf("duplicate identifier %q", identifier)
		}
		seen[identifier] = struct{}{}
	}
}

func TestTypedNilReaderIsRejected(t *testing.T) {
	var typedNil *bytes.Reader
	if _, err := newGenerator(typedNil, time.Now); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("typed nil error=%v", err)
	}
}

var _ io.Reader = (*serialOnlyReader)(nil)
