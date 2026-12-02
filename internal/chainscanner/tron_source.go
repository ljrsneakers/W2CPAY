package chainscanner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/url"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

type secureRPCDoerFactory func(
	tron.SecureRPCTransportOptions,
) (tron.HTTPDoer, error)

// TRONSourceFactory constructs one short-lived, endpoint-bound RPC client per
// leased scan window. The endpoint is selected and version-fenced by
// PostgreSQL; the process cannot inject an arbitrary URL through environment
// configuration.
type TRONSourceFactory struct {
	now     func() time.Time
	newDoer secureRPCDoerFactory
	auth    ProviderAuth
}

type ProviderAuth struct {
	Scheme, CredentialRef string
	APIKey                []byte
}

func NewTRONSourceFactory() (*TRONSourceFactory, error) {
	return NewTRONSourceFactoryWithAuth(ProviderAuth{Scheme: "NONE"})
}

func NewTRONSourceFactoryWithAuth(auth ProviderAuth) (*TRONSourceFactory, error) {
	return newTRONSourceFactory(time.Now, tron.NewSecureRPCDoer, auth)
}

func newTRONSourceFactory(
	now func() time.Time,
	newDoer secureRPCDoerFactory,
	auth ProviderAuth,
) (*TRONSourceFactory, error) {
	if now == nil || newDoer == nil || !auth.valid() {
		return nil, ErrInvalidConfiguration
	}
	return &TRONSourceFactory{now: now, newDoer: newDoer, auth: auth}, nil
}

func (auth ProviderAuth) valid() bool {
	switch auth.Scheme {
	case "NONE":
		return auth.CredentialRef == "" && len(auth.APIKey) == 0
	case "API_KEY_HEADER":
		if len(auth.CredentialRef) < 8 || len(auth.CredentialRef) > 255 || !credentialRefPattern.MatchString(auth.CredentialRef) || len(auth.APIKey) < 8 || len(auth.APIKey) > 512 {
			return false
		}
		for _, b := range auth.APIKey {
			if b < 0x21 || b > 0x7e {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (factory *TRONSourceFactory) Open(claim Claim) (Source, error) {
	if factory == nil ||
		factory.now == nil ||
		factory.newDoer == nil ||
		(claim.ValidateV1(4<<20) != nil &&
			claim.ValidateSourceV2(4<<20) != nil) {
		return nil, ErrInvalidConfiguration
	}
	endpoint, err := url.Parse(claim.EndpointURL)
	if err != nil || !validPublicHostname(endpoint.Hostname()) {
		return nil, ErrInvalidConfiguration
	}
	if claim.AuthScheme != factory.auth.Scheme || (claim.AuthScheme == "API_KEY_HEADER" && (claim.CredentialSecretRef == nil || *claim.CredentialSecretRef != factory.auth.CredentialRef)) {
		return nil, ErrInvalidContract
	}
	if claim.AuthScheme == "API_KEY_HEADER" {
		digest := sha256.Sum256(factory.auth.APIKey)
		if subtle.ConstantTimeCompare(digest[:], claim.CredentialFingerprint) != 1 {
			return nil, ErrInvalidContract
		}
	}
	doer, err := factory.newDoer(tron.SecureRPCTransportOptions{
		ProviderHostname:      endpoint.Hostname(),
		DialTimeout:           claim.ConnectTimeout,
		ResponseHeaderTimeout: claim.RequestTimeout,
	})
	if err != nil {
		return nil, tron.ErrInvalidSecureRPCTransport
	}
	client, err := tron.NewRPCClient(tron.RPCClientOptions{
		BaseURL:         claim.EndpointURL,
		TrustDomain:     endpoint.Hostname(),
		Doer:            doer,
		MaxResponseSize: int64(claim.MaxResponseBytes),
		RequestTimeout:  claim.RequestTimeout,
		Now:             factory.now,
		APIKey:          factory.auth.APIKey,
	})
	if err != nil {
		closeRPCDoer(doer)
		return nil, err
	}
	return &tronSource{client: client, doer: doer}, nil
}

type tronSource struct {
	client *tron.RPCClient
	doer   tron.HTTPDoer
}

func (source *tronSource) LatestHead(
	ctx context.Context,
) (Head, error) {
	if source == nil || source.client == nil || ctx == nil {
		return Head{}, ErrInvalidConfiguration
	}
	head, err := source.client.LatestHead(ctx)
	if err != nil {
		return Head{}, err
	}
	return projectDiscoveryHead(head)
}

func (source *tronSource) SolidifiedHead(
	ctx context.Context,
) (Head, error) {
	if source == nil || source.client == nil || ctx == nil {
		return Head{}, ErrInvalidConfiguration
	}
	head, err := source.client.SolidifiedHead(ctx)
	if err != nil {
		return Head{}, err
	}
	return projectDiscoveryHead(head)
}

func (source *tronSource) ScanBlock(
	ctx context.Context,
	number uint64,
) (Block, error) {
	if source == nil || source.client == nil || ctx == nil {
		return Block{}, ErrInvalidConfiguration
	}
	block, err := source.client.ScanBlock(ctx, number)
	if err != nil {
		return Block{}, err
	}
	return projectDiscoveryBlock(block)
}

func (source *tronSource) CloseIdleConnections() {
	if source == nil {
		return
	}
	closeRPCDoer(source.doer)
}

func closeRPCDoer(doer tron.HTTPDoer) {
	if closer, ok := doer.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

type discoveryHeadEvidence interface {
	Valid() bool
	Block() tron.BlockReference
	BlockTimestamp() time.Time
	NetworkIdentity() string
	NetworkResponseHash() [32]byte
	HeadResponseHash() [32]byte
	HeaderResponseHash() [32]byte
}

func projectDiscoveryHead(
	source discoveryHeadEvidence,
) (Head, error) {
	if !source.Valid() ||
		source.NetworkIdentity() != tron.MainnetCheckpointIdentity {
		return Head{}, tron.ErrInvalidRPCResponse
	}
	result := Head{
		Number:                source.Block().Number(),
		Hash:                  source.Block().Hash().String(),
		Timestamp:             source.BlockTimestamp().UTC(),
		NetworkIdentity:       source.NetworkIdentity(),
		NetworkResponseSHA256: source.NetworkResponseHash(),
		// This field is evidence for the provider's actual head envelope.
		// RPCDiscoveryHead separately retains the height-bound header digest
		// used when a Solidity head omits timestamp or parentHash.
		HeadResponseSHA256: source.HeadResponseHash(),
	}
	if !result.Valid() {
		return Head{}, tron.ErrInvalidRPCResponse
	}
	return result, nil
}

func projectDiscoveryBlock(
	source tron.RPCDiscoveryBlock,
) (Block, error) {
	if !source.Valid() ||
		source.NetworkIdentity() != tron.MainnetCheckpointIdentity {
		return Block{}, tron.ErrInvalidRPCResponse
	}
	receipts := source.Transfers()
	transfers := make([]Transfer, len(receipts))
	for index, receipt := range receipts {
		if !receipt.Valid() ||
			!receipt.Execution().Successful() {
			return Block{}, tron.ErrInvalidRPCResponse
		}
		event := receipt.Transfer()
		contract := event.Contract()
		from := event.From()
		to := event.To()
		contractAddress, contractOK := tron.EncodeMainnetAddress(contract)
		fromAddress, fromOK := tron.EncodeMainnetAddress(from)
		toAddress, toOK := tron.EncodeMainnetAddress(to)
		if !contractOK ||
			!fromOK ||
			!toOK ||
			contractAddress != tron.OfficialUSDTContractAddress {
			return Block{}, tron.ErrInvalidRPCResponse
		}
		transfers[index] = Transfer{
			TransactionID:   receipt.TransactionID().String(),
			EventIndex:      receipt.EventIndex(),
			Contract:        contractAddress,
			ContractPayload: contract,
			From:            fromAddress,
			FromPayload:     from,
			To:              toAddress,
			ToPayload:       to,
			AmountAtomic:    event.Amount().AtomicString(),
			AmountDecimal:   event.Amount().DecimalString(),
		}
	}
	result := Block{
		Number:                source.Block().Number(),
		Hash:                  source.Block().Hash().String(),
		ParentHash:            source.ParentHash().String(),
		Timestamp:             source.BlockTimestamp().UTC(),
		TransactionCount:      source.TransactionCount(),
		PageCount:             1,
		Complete:              true,
		NetworkIdentity:       source.NetworkIdentity(),
		NetworkResponseSHA256: source.NetworkResponseHash(),
		HeaderResponseSHA256:  source.HeaderResponseHash(),
		TransactionCountResponseSHA256: source.
			TransactionCountResponseHash(),
		ReceiptsResponseSHA256: source.ReceiptsResponseHash(),
		Transfers:              transfers,
	}
	if !result.Valid() {
		return Block{}, tron.ErrInvalidRPCResponse
	}
	return result, nil
}
