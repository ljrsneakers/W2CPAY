package rates

import (
	"errors"
	"testing"
)

func TestNormalizeProviderRateUsesExplicitProductDirection(
	t *testing.T,
) {
	rate, err := ParsePositiveDecimal("001.2500")
	if err != nil {
		t.Fatal(err)
	}
	direct, err := NormalizeProviderRate(
		rate,
		DirectionDirect,
		RoundingHalfEven,
	)
	if err != nil || direct.String() != "1.25" {
		t.Fatalf("direct = %q, %v", direct, err)
	}
	inverse, err := NormalizeProviderRate(
		rate,
		DirectionInverse,
		RoundingHalfEven,
	)
	if err != nil || inverse.String() != "0.8" {
		t.Fatalf("inverse = %q, %v", inverse, err)
	}

	for _, input := range []struct {
		direction RateDirection
		rounding  RoundingMode
		want      error
	}{
		{
			direction: RateDirection("UNKNOWN"),
			rounding:  RoundingHalfEven,
			want:      ErrInvalidDirection,
		},
		{
			direction: DirectionDirect,
			rounding:  RoundingMode("UNKNOWN"),
			want:      ErrInvalidRounding,
		},
	} {
		if result, normalizeErr := NormalizeProviderRate(
			rate,
			input.direction,
			input.rounding,
		); result.Valid() || !errors.Is(normalizeErr, input.want) {
			t.Errorf(
				"NormalizeProviderRate(%q, %q) = %q, %v",
				input.direction,
				input.rounding,
				result,
				normalizeErr,
			)
		}
	}
	if !DirectionDirect.Valid() ||
		!DirectionInverse.Valid() ||
		RateDirection("").Valid() ||
		!RoundingHalfEven.Valid() ||
		!RoundingCeiling.Valid() ||
		RoundingMode("").Valid() {
		t.Fatal("direction or rounding validation is inconsistent")
	}
}

func TestReciprocalRoundsExactlyToNumeric38Scale18(t *testing.T) {
	tests := []struct {
		rate     string
		rounding RoundingMode
		expected string
	}{
		{
			rate:     "8",
			rounding: RoundingHalfEven,
			expected: "0.125",
		},
		{
			rate:     "3",
			rounding: RoundingHalfEven,
			expected: "0.333333333333333333",
		},
		{
			rate:     "3",
			rounding: RoundingCeiling,
			expected: "0.333333333333333334",
		},
		{
			rate:     "6",
			rounding: RoundingHalfEven,
			expected: "0.166666666666666667",
		},
		{
			// 1/524288 ends in an exact half at scale 18. HALF_EVEN
			// retains the even final digit; CEILING increments it.
			rate:     "524288",
			rounding: RoundingHalfEven,
			expected: "0.000001907348632812",
		},
		{
			rate:     "524288",
			rounding: RoundingCeiling,
			expected: "0.000001907348632813",
		},
		{
			rate:     "0.000000000000000001",
			rounding: RoundingHalfEven,
			expected: "1000000000000000000",
		},
		{
			// HALF_EVEN underflows to zero, while CEILING returns the
			// smallest representable positive numeric(38,18).
			rate:     "10000000000000000000",
			rounding: RoundingCeiling,
			expected: "0.000000000000000001",
		},
	}
	for _, test := range tests {
		rate, err := ParsePositiveDecimal(test.rate)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := Reciprocal(rate, test.rounding)
		if err != nil || actual.String() != test.expected {
			t.Errorf(
				"Reciprocal(%s, %s) = %q, %v; want %q",
				test.rate,
				test.rounding,
				actual,
				err,
				test.expected,
			)
		}
	}
}

func TestReciprocalRejectsZeroUnderflowAndInvalidInputs(
	t *testing.T,
) {
	zero, err := ParseDecimal("0")
	if err != nil {
		t.Fatal(err)
	}
	underflow, err := ParsePositiveDecimal("10000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	valid, err := ParsePositiveDecimal("1")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		rate     Decimal
		rounding RoundingMode
	}{
		{rate: Decimal{}, rounding: RoundingHalfEven},
		{rate: zero, rounding: RoundingHalfEven},
		{rate: underflow, rounding: RoundingHalfEven},
		{rate: valid, rounding: RoundingMode("UNKNOWN")},
	} {
		result, reciprocalErr := Reciprocal(
			input.rate,
			input.rounding,
		)
		if reciprocalErr == nil || result.Valid() {
			t.Errorf(
				"Reciprocal(%q, %q) = %q, %v",
				input.rate,
				input.rounding,
				result,
				reciprocalErr,
			)
		}
	}
}
