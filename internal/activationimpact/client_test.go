package activationimpact

import (
	"math"
	"strings"
	"testing"
)

func TestParseRange(t *testing.T) {
	r, err := ParseRange(1, 100)
	if err != nil || r.From != 1 || r.Through != 100 {
		t.Fatalf("range=%+v err=%v", r, err)
	}
	if _, err := ParseRange(0, 0); err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]uint64{{2, 1}, {0, 1_000_001}, {1, math.MaxUint64}} {
		if _, err := ParseRange(tc[0], tc[1]); err == nil {
			t.Fatalf("accepted range %v", tc)
		}
	}
}

func TestParseReasonMatchesDatabaseBoundary(t *testing.T) {
	if _, err := ParseReason("需要立即进行安全隔离处理并人工复核"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"too short", "123456789012345\n", strings.Repeat("a", 513)} {
		if _, err := ParseReason(value); err == nil {
			t.Fatalf("reason accepted %q", value)
		}
	}
}
