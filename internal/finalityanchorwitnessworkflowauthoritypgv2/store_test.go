package finalityanchorwitnessworkflowauthoritypgv2

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	core "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

func TestStrictAuthoritativeJoinCardinalityIsManualConflictV2(t *testing.T) {
	for _, code := range []string{"P0002", "P0003"} {
		t.Run(code, func(t *testing.T) {
			status := classifyStatementV2(&pgconn.PgError{Code: code})
			if status != core.ResultManualConflictV2 {
				t.Fatalf("status=%s", status)
			}
		})
	}
}
