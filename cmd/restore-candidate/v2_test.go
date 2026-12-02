package main

import (
	"github.com/w2cpay/w2c-crypto-pay/internal/activationimpact"
	"testing"
)

func TestV2DryRunBoundaries(t *testing.T) {
	if validV2Limit("stage-v2", 0) || validV2Limit("stage-v2", 25) || !validV2Limit("stage-v2", 24) {
		t.Fatal("stage bounds")
	}
	if validV2Limit("build-v2", -1) || validV2Limit("build-v2", 1001) || !validV2Limit("build-v2", 1000) {
		t.Fatal("build bounds")
	}
	for _, r := range []string{"short", "valid approval reason\nforged"} {
		if _, e := activationimpact.ParseReason(r); e == nil {
			t.Fatal("unsafe reason accepted")
		}
	}
}
