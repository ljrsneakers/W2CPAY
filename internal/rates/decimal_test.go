package rates

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseDecimalCanonicalizesWithoutFloatingPoint(t *testing.T) {
	valid := map[string]string{
		"0":                    "0",
		"000.000":              "0",
		"1":                    "1",
		"001.2300":             "1.23",
		"0.000000000000000001": "0.000000000000000001",
		"99999999999999999999": "99999999999999999999",
		"99999999999999999999.999999999999999999": "99999999999999999999.999999999999999999",
	}
	for input, expected := range valid {
		decimal, err := ParseDecimal(input)
		if err != nil ||
			!decimal.Valid() ||
			decimal.String() != expected {
			t.Errorf(
				"ParseDecimal(%q) = %q, %v",
				input,
				decimal.String(),
				err,
			)
		}
	}

	for _, input := range []string{
		"",
		"-1",
		"+1",
		".1",
		"1.",
		"1.2.3",
		"1e2",
		" 1",
		"1 ",
		"1,000",
		"NaN",
		"Infinity",
		"0.0000000000000000001",
		"100000000000000000000",
		strings.Repeat("0", maxDecimalInputLength+1),
	} {
		if decimal, err := ParseDecimal(input); err == nil ||
			!errors.Is(err, ErrInvalidDecimal) ||
			decimal.Valid() {
			t.Errorf(
				"ParseDecimal(%q) = %q, %v",
				input,
				decimal.String(),
				err,
			)
		}
	}
}

func TestParsePositiveDecimalRejectsOnlyCanonicalZero(t *testing.T) {
	for _, input := range []string{"0", "00", "0.0", "000.000"} {
		if decimal, err := ParsePositiveDecimal(input); err == nil ||
			decimal.Valid() {
			t.Errorf(
				"ParsePositiveDecimal(%q) = %q, %v",
				input,
				decimal.String(),
				err,
			)
		}
	}
	decimal, err := ParsePositiveDecimal("000.0100")
	if err != nil ||
		decimal.String() != "0.01" ||
		!decimal.Positive() ||
		decimal.Zero() {
		t.Fatalf("positive decimal = %#v, %v", decimal, err)
	}
}

func TestDecimalCompareIsExactAcrossScales(t *testing.T) {
	values := func(inputs ...string) []Decimal {
		t.Helper()
		result := make([]Decimal, 0, len(inputs))
		for _, input := range inputs {
			decimal, err := ParseDecimal(input)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, decimal)
		}
		return result
	}
	decimals := values(
		"1.2",
		"1.20",
		"1.200000000000000001",
		"10",
		"0.999999999999999999",
	)
	tests := []struct {
		left  int
		right int
		want  int
	}{
		{left: 0, right: 1, want: 0},
		{left: 0, right: 2, want: -1},
		{left: 3, right: 2, want: 1},
		{left: 4, right: 0, want: -1},
	}
	for _, test := range tests {
		actual, err := decimals[test.left].Compare(
			decimals[test.right],
		)
		if err != nil || actual != test.want {
			t.Errorf(
				"%s.Compare(%s) = %d, %v",
				decimals[test.left],
				decimals[test.right],
				actual,
				err,
			)
		}
	}
	if _, err := (Decimal{}).Compare(decimals[0]); !errors.Is(
		err,
		ErrInvalidDecimal,
	) {
		t.Fatalf("zero Decimal comparison error = %v", err)
	}
}

func TestDecimalJSONRequiresAStringAndPreservesExactValue(t *testing.T) {
	decimal, err := ParseDecimal("001.2300")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(decimal)
	if err != nil || string(encoded) != `"1.23"` {
		t.Fatalf("Marshal() = %s, %v", encoded, err)
	}
	var decoded Decimal
	if err := json.Unmarshal([]byte(`"0.000000000000000001"`), &decoded); err != nil ||
		decoded.String() != "0.000000000000000001" {
		t.Fatalf("Unmarshal() = %q, %v", decoded, err)
	}
	for _, encoded := range []string{`1.2`, `"-1"`, `"1e2"`, `null`} {
		var invalid Decimal
		if err := json.Unmarshal([]byte(encoded), &invalid); err == nil ||
			invalid.Valid() {
			t.Errorf("Unmarshal(%s) = %#v, %v", encoded, invalid, err)
		}
	}
	if _, err := json.Marshal(Decimal{}); !errors.Is(
		err,
		ErrInvalidDecimal,
	) {
		t.Fatalf("zero Decimal marshal error = %v", err)
	}
}
