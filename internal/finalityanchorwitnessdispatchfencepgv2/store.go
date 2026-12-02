package finalityanchorwitnessdispatchfencepgv2

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
)

// New composes durable Arm and the trusted armed endpoint delegate; callers
// cannot obtain either primitive.
func New(
	pool *pgxpool.Pool,
	credentials CredentialProviderV2,
	config ConfigV2,
) (*StoreV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newStoreV2(poolStarterV2{pool: pool}, credentials, config)
}

// NewConsumptionResolverV2 constructs only the authoritative consumption
// terminalizer. It cannot acquire a credential, Arm a fence, or dispatch a
// Witness mutation. Database-role isolation remains an independent ACL
// requirement; this constructor narrows only the Go capability surface.
func NewConsumptionResolverV2(
	pool *pgxpool.Pool,
	principalID string,
) (*finalityanchorwitnessdispatchfencev2.ConsumptionResolverV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newConsumptionResolverV2(poolStarterV2{pool: pool}, principalID)
}

func newConsumptionResolverV2(
	starter transactionStarterV2,
	principalID string,
) (*finalityanchorwitnessdispatchfencev2.ConsumptionResolverV2, error) {
	if starter == nil || !principalIdentifierV2.MatchString(principalID) {
		return nil, ErrInvalidConfigurationV2
	}
	resolver, err := finalityanchorwitnessdispatchfencev2.NewConsumptionResolverV2(&consumptionStoreV2{
		starter: starter, principalID: principalID, mode: modeFenceConsumptionV2,
	})
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	return resolver, nil
}

func newStoreV2(
	starter transactionStarterV2,
	credentials CredentialProviderV2,
	config ConfigV2,
) (*StoreV2, error) {
	if starter == nil || credentials == nil || config.Mode != ModeFencedDispatcherV2 ||
		!principalIdentifierV2.MatchString(config.PrincipalID) {
		return nil, ErrInvalidConfigurationV2
	}
	broker, err := newCredentialBrokerV2(credentials)
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	armer := &armStoreV2{starter: starter, principalID: config.PrincipalID, mode: config.Mode}
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(armer)
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	delegate := &armedEndpointStoreV2{
		starter: starter, credentials: broker,
		principalID: config.PrincipalID, mode: config.Mode, engine: engine,
	}
	fenced, err := finalityanchorwitnessdispatchfencev2.NewFencedCurrentEndpointStoreV2(engine, delegate)
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	return &StoreV2{fenced: fenced}, nil
}
