package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
)

type schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture struct {
	calls  []string
	failAt string
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) load(
	name string,
	rows [][]string,
) ([][]string, error) {
	fixture.calls = append(fixture.calls, name)
	if fixture.failAt == name {
		return nil, errors.New("injected business audit failure")
	}
	return rows, nil
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadCleanSourceCatalogRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("clean55-source-catalog-and-marker", [][]string{schema56PostgresAdminPlaneCleanSourceCatalogValidRow()})
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadV2AuthoritativeTransferRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("v2-authoritative-transfer", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadV3AuthorityRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("v3-provenance-aggregation-promotion-activation", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadCompetingSplitAuthorityRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("competing-and-split-authority", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadAllocationGlobalOwnershipRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("allocation-global-ownership", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadUnallocatedPositiveAuthorityRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("unallocated-positive-authority", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadInvoiceFundingProjectionRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("invoice-funding-projection", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadInvoiceHistoryPaidGenerationRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("invoice-history-and-paid-generation", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadPaidOutboxEffectRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("paid-outbox-and-effect", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadM29ManualReviewRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("m29-finding-and-manual-review", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadFulfillmentHoldACKRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("fulfillment-hold-and-ack", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadDeliveryIrreversibilityRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("delivery-irreversibility-and-uncertainty", nil)
}

func (fixture *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture) loadImmutableMatchingWindowRows(
	context.Context, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, string,
) ([][]string, error) {
	return fixture.load("immutable-matching-window", nil)
}

func schema56PostgresAdminPlaneSchema55BusinessDomainOrder() []string {
	return []string{
		"clean55-source-catalog-and-marker",
		"v2-authoritative-transfer",
		"v3-provenance-aggregation-promotion-activation",
		"competing-and-split-authority",
		"allocation-global-ownership",
		"unallocated-positive-authority",
		"invoice-funding-projection",
		"invoice-history-and-paid-generation",
		"paid-outbox-and-effect",
		"m29-finding-and-manual-review",
		"fulfillment-hold-and-ack",
		"delivery-irreversibility-and-uncertainty",
		"immutable-matching-window",
	}
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintIsExactAndDeterministic(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	firstFixture := &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{}
	first, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(context.Background(), capability, firstFixture)
	if err != nil || first == ([sha256.Size]byte{}) {
		t.Fatalf("first business fingerprint = %x/%v", first, err)
	}
	if !reflect.DeepEqual(firstFixture.calls, schema56PostgresAdminPlaneSchema55BusinessDomainOrder()) {
		t.Fatalf("business audit order = %v", firstFixture.calls)
	}
	secondFixture := &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{}
	second, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(context.Background(), capability, secondFixture)
	if err != nil || second != first {
		t.Fatalf("second business fingerprint = %x/%v, want %x", second, err, first)
	}
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintFailsClosedAtEveryDomain(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	for index, domain := range schema56PostgresAdminPlaneSchema55BusinessDomainOrder() {
		index, domain := index, domain
		t.Run(domain, func(t *testing.T) {
			t.Parallel()
			fixture := &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{failAt: domain}
			digest, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(context.Background(), capability, fixture)
			if !errors.Is(err, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("failure = %x/%v", digest, err)
			}
			if len(fixture.calls) != index+1 || fixture.calls[index] != domain {
				t.Fatalf("failure calls = %v", fixture.calls)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneSchema55BusinessFingerprintRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	fixture := &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{}
	for name, test := range map[string]struct {
		ctx         context.Context
		capability  schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
		transaction schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction
	}{
		"nil context":     {capability: capability, transaction: fixture},
		"cancelled":       {ctx: cancelled, capability: capability, transaction: fixture},
		"no capability":   {ctx: context.Background(), transaction: fixture},
		"nil transaction": {ctx: context.Background(), capability: capability},
	} {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			digest, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(test.ctx, test.capability, test.transaction)
			if !errors.Is(err, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint) || digest != ([sha256.Size]byte{}) {
				t.Fatalf("invalid input = %x/%v", digest, err)
			}
		})
	}
}
