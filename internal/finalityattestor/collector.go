package finalityattestor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net/url"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

const rawEvidenceDomain = "w2cpay-tron-rpc-response-set-v1"

type verifiedTRONEvidence interface {
	Valid() bool
	Observation() tron.FinalityObservation
	NetworkIdentity() string
	NetworkResponseHash() [sha256.Size]byte
	HeadResponseHash() [sha256.Size]byte
	BlockResponseHash() [sha256.Size]byte
	ReceiptResponseHash() [sha256.Size]byte
}

type observeTRON func(
	context.Context,
	Claim,
) (verifiedTRONEvidence, error)

// TRONCollector is intentionally stateless. Each claim constructs a transport
// for exactly the endpoint authorized by the caller's database session.
type TRONCollector struct {
	now     func() time.Time
	observe observeTRON
}

func NewTRONCollector() (*TRONCollector, error) {
	collector := &TRONCollector{now: time.Now}
	collector.observe = collector.observeSecureRPC
	return collector, nil
}

func newTRONCollector(
	now func() time.Time,
	observe observeTRON,
) (*TRONCollector, error) {
	if now == nil || observe == nil {
		return nil, ErrInvalidConfiguration
	}
	return &TRONCollector{now: now, observe: observe}, nil
}

func (collector *TRONCollector) Collect(
	ctx context.Context,
	claim Claim,
) (Evidence, *Failure) {
	if collector == nil ||
		collector.now == nil ||
		collector.observe == nil ||
		ctx == nil ||
		claim.ValidateV1() != nil {
		return Evidence{}, permanentFailure("INVALID_CLAIM")
	}
	now := collector.now().UTC()
	if !claim.LeaseExpiresAt.After(now) {
		return Evidence{}, transientFailure("LEASE_EXPIRED")
	}

	rpcEvidence, err := collector.observe(ctx, claim)
	if err != nil {
		return Evidence{}, classifyRPCFailure(ctx, err)
	}
	if rpcEvidence == nil || !rpcEvidence.Valid() {
		return Evidence{}, permanentFailure("INVALID_RPC_EVIDENCE")
	}
	evidence, err := projectRPCFinalityEvidence(
		claim,
		rpcEvidence,
	)
	if err != nil {
		return Evidence{}, permanentFailure("INVALID_RPC_EVIDENCE")
	}

	now = collector.now().UTC()
	if !claim.LeaseExpiresAt.After(now) {
		return Evidence{}, transientFailure("LEASE_EXPIRED")
	}
	if evidence.ObservedAt.Before(
		now.Add(-claim.AttestationMaxAge),
	) || evidence.ObservedAt.After(now.Add(claim.MaxFutureSkew)) {
		return Evidence{}, transientFailure("STALE_OBSERVATION")
	}
	if !evidence.validFor(claim) {
		return Evidence{}, permanentFailure("INVALID_RPC_EVIDENCE")
	}
	return evidence, nil
}

func (collector *TRONCollector) observeSecureRPC(
	ctx context.Context,
	claim Claim,
) (verifiedTRONEvidence, error) {
	if claim.AuthScheme != "NONE" ||
		claim.CredentialSecretRef != nil ||
		len(claim.CredentialFingerprint) != 0 {
		return nil, tron.ErrInvalidRPCConfiguration
	}
	endpoint, err := url.Parse(claim.EndpointURL)
	if err != nil || !validProviderHostname(endpoint.Hostname()) {
		return nil, tron.ErrInvalidRPCConfiguration
	}
	doer, err := tron.NewSecureRPCDoer(
		tron.SecureRPCTransportOptions{
			ProviderHostname:      endpoint.Hostname(),
			DialTimeout:           claim.ConnectTimeout,
			ResponseHeaderTimeout: claim.RequestTimeout,
		},
	)
	if err != nil {
		return nil, err
	}
	if closer, ok := doer.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	client, err := tron.NewRPCClient(tron.RPCClientOptions{
		BaseURL:         claim.EndpointURL,
		TrustDomain:     claim.TrustDomain,
		Doer:            doer,
		MaxResponseSize: int64(claim.MaxResponseBytes),
		RequestTimeout:  claim.RequestTimeout,
		Now:             collector.now,
	})
	if err != nil {
		return nil, err
	}
	transactionID, err := tron.ParseTransactionID(claim.TxID)
	if err != nil {
		return nil, err
	}
	return client.ObserveSolidifiedTransfer(
		ctx,
		transactionID,
		uint32(claim.EventIndex),
	)
}

func projectRPCFinalityEvidence(
	claim Claim,
	source verifiedTRONEvidence,
) (Evidence, error) {
	if source == nil || !source.Valid() {
		return Evidence{}, ErrInvalidContract
	}
	observation := source.Observation()
	if !observation.Valid() ||
		observation.TrustDomain() != claim.TrustDomain ||
		source.NetworkIdentity() != claim.ExpectedNetworkIdentity {
		return Evidence{}, ErrInvalidContract
	}
	receipt := observation.Receipt()
	transfer := receipt.Transfer()
	blockNumber := int64(receipt.Block().Number())
	blockHash := receipt.Block().Hash().String()
	blockTimestamp := receipt.BlockTimestamp().UTC()
	receiptSuccess := receipt.Execution().Successful()
	tokenContract := tron.OfficialUSDTContractAddress
	amountAtomic := transfer.Amount().AtomicString()
	solidifiedNumber := int64(observation.SolidifiedHead().Number())
	solidifiedHash := observation.SolidifiedHead().Hash().String()
	receiptDigest := source.ReceiptResponseHash()
	rawDigest := aggregateRPCResponseDigest(source)
	contract := transfer.Contract()
	from := transfer.From()
	to := transfer.To()
	topic := tron.TRC20TransferTopic()

	evidence := Evidence{
		ObservationResult:       "PRESENT",
		NetworkIdentity:         source.NetworkIdentity(),
		ProviderHeadNumber:      solidifiedNumber,
		ProviderHeadHash:        solidifiedHash,
		SolidifiedHeadNumber:    solidifiedNumber,
		SolidifiedHeadHash:      solidifiedHash,
		TransactionBlockNumber:  &blockNumber,
		TransactionBlockHash:    &blockHash,
		BlockTimestamp:          &blockTimestamp,
		TxID:                    receipt.TransactionID().String(),
		EventIndex:              int32(receipt.EventIndex()),
		ReceiptSuccess:          &receiptSuccess,
		TransferTopic:           append([]byte(nil), topic[:]...),
		TokenContract:           &tokenContract,
		TokenContractCanonical:  append([]byte(nil), contract[:]...),
		FromAddressCanonical:    append([]byte(nil), from[:]...),
		ToAddressCanonical:      append([]byte(nil), to[:]...),
		AmountAtomic:            &amountAtomic,
		ReceiptDigestSHA256:     append([]byte(nil), receiptDigest[:]...),
		RawResponseDigestSHA256: append([]byte(nil), rawDigest[:]...),
		ObservedAt:              observation.ObservedAt().UTC(),
	}
	evidence.ExternalAttestationID =
		externalAttestationID(claim, evidence)
	if !evidence.validFor(claim) {
		return Evidence{}, ErrInvalidContract
	}
	return evidence, nil
}

func aggregateRPCResponseDigest(
	evidence verifiedTRONEvidence,
) [sha256.Size]byte {
	hasher := sha256.New()
	writeDigestField(hasher, []byte(rawEvidenceDomain))
	network := evidence.NetworkResponseHash()
	head := evidence.HeadResponseHash()
	block := evidence.BlockResponseHash()
	receipt := evidence.ReceiptResponseHash()
	writeDigestField(hasher, network[:])
	writeDigestField(hasher, head[:])
	writeDigestField(hasher, block[:])
	writeDigestField(hasher, receipt[:])
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result
}

func externalAttestationID(
	claim Claim,
	evidence Evidence,
) string {
	hasher := sha256.New()
	writeDigestField(
		hasher,
		[]byte("w2cpay-finality-attestation-id-v1"),
	)
	writeDigestField(hasher, []byte(claim.BlockchainTransactionID))
	writeDigestField(hasher, []byte(claim.ProviderGroupID))
	writeDigestField(
		hasher,
		[]byte(strconv.FormatInt(
			int64(claim.ProviderGroupVersion),
			10,
		)),
	)
	writeDigestField(hasher, []byte(claim.ProviderID))
	writeDigestField(
		hasher,
		[]byte(strconv.FormatInt(
			int64(claim.ProviderVersion),
			10,
		)),
	)
	writeDigestField(hasher, []byte(claim.EndpointID))
	writeDigestField(
		hasher,
		[]byte(strconv.FormatInt(
			int64(claim.EndpointVersion),
			10,
		)),
	)
	writeDigestField(hasher, []byte(claim.LeaseOwner))
	writeDigestField(
		hasher,
		[]byte(strconv.FormatInt(
			claim.LeaseGeneration,
			10,
		)),
	)
	writeDigestField(
		hasher,
		[]byte(strconv.FormatInt(
			evidence.ObservedAt.UTC().UnixMicro(),
			10,
		)),
	)
	writeDigestField(hasher, evidence.RawResponseDigestSHA256)
	return hex.EncodeToString(hasher.Sum(nil))
}

func writeDigestField(destination hash.Hash, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = destination.Write(length[:])
	_, _ = destination.Write(value)
}

func classifyRPCFailure(
	ctx context.Context,
	err error,
) *Failure {
	if ctx != nil && ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return transientFailure("RPC_TIMEOUT")
		}
		return transientFailure("CONTEXT_CANCELED")
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return transientFailure("RPC_TIMEOUT")
	case errors.Is(err, tron.ErrRPCTransactionNotFound):
		// The current strict RPC API does not retain a complete, hash-bound
		// NOT_FOUND response set. Do not fabricate a negative attestation.
		return transientFailure("RPC_NOT_FOUND_UNATTESTED")
	case errors.Is(err, tron.ErrRPCNotSolidified):
		return transientFailure("RPC_NOT_SOLIDIFIED")
	case errors.Is(err, tron.ErrRPCRequestFailed):
		return transientFailure("RPC_UNAVAILABLE")
	case errors.Is(err, tron.ErrRPCWrongNetwork):
		return permanentFailure("RPC_WRONG_NETWORK")
	case errors.Is(err, tron.ErrRPCTransactionFailed):
		return permanentFailure("RPC_EVIDENCE_CONFLICT")
	case errors.Is(err, tron.ErrInvalidRPCConfiguration),
		errors.Is(err, tron.ErrInvalidSecureRPCTransport):
		return permanentFailure("INVALID_PROVIDER_CONFIG")
	case errors.Is(err, tron.ErrInvalidRPCResponse):
		return permanentFailure("INVALID_RPC_RESPONSE")
	default:
		return transientFailure("RPC_FAILURE")
	}
}

func transientFailure(code string) *Failure {
	return &Failure{Outcome: OutcomeTransientFailure, Code: code}
}

func permanentFailure(code string) *Failure {
	return &Failure{Outcome: OutcomePermanentFailure, Code: code}
}
