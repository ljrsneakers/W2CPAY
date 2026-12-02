package finalityanchorwitnessconsumptionassemblypgv2

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
)

func TestNewComposesThreeDistinctPoolsWithoutOpeningConnectionsV2(t *testing.T) {
	admission := new(pgxpool.Pool)
	fence := new(pgxpool.Pool)
	workflow := new(pgxpool.Pool)
	coordinator, err := New(admission, fence, workflow, ConfigV2{
		PrincipalID: "principal.candidate", BusinessRootID: "root.finality.primary",
	})
	if err != nil || coordinator == nil {
		t.Fatalf("coordinator=%v err=%v", coordinator, err)
	}
}

func TestNewRejectsNilAliasedAndInvalidAuthorityInputsV2(t *testing.T) {
	first := new(pgxpool.Pool)
	second := new(pgxpool.Pool)
	third := new(pgxpool.Pool)
	valid := ConfigV2{PrincipalID: "principal.candidate", BusinessRootID: "root.finality.primary"}
	for _, test := range []struct {
		admission *pgxpool.Pool
		fence     *pgxpool.Pool
		workflow  *pgxpool.Pool
		config    ConfigV2
	}{
		{nil, second, third, valid},
		{first, nil, third, valid},
		{first, second, nil, valid},
		{first, first, third, valid},
		{first, second, first, valid},
		{first, second, second, valid},
		{first, second, third, ConfigV2{PrincipalID: "BAD", BusinessRootID: valid.BusinessRootID}},
		{first, second, third, ConfigV2{PrincipalID: valid.PrincipalID}},
	} {
		coordinator, err := New(test.admission, test.fence, test.workflow, test.config)
		if coordinator != nil || !errors.Is(err, finalityanchorwitnessconsumptionassemblyv2.ErrAssemblyInvariantV2) {
			t.Fatalf("invalid assembly accepted: coordinator=%v err=%v", coordinator, err)
		}
	}
}
