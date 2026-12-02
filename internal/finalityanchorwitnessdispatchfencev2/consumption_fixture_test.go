package finalityanchorwitnessdispatchfencev2

import (
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

func storedConsumptionFixtureV2(t *testing.T, suffix string) (
	finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) {
	t.Helper()
	return finalityanchorwitnessfixture.StoredConsumptionV2(t, suffix)
}

func rebuildStoredConsumptionFixtureV2(
	t *testing.T,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	mutate func(*finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2),
) finalityanchorwitnessadmissionv2.StoredConsumptionV2 {
	t.Helper()
	return finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, stored, mutate)
}
