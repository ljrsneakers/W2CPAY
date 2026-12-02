// Package finalityattestor leases one provider group's TRON finality probes,
// collects strictly verified evidence, and persists it only through the
// narrow SECURITY DEFINER functions installed by migration 000025.
//
// One process represents one PostgreSQL session_user and therefore one
// provider group. This package never evaluates quorum and never changes a
// payment or transaction finality state.
package finalityattestor

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

const (
	maximumResponseBytes = 4 << 20
	maximumExternalID    = 255
)

var (
	ErrInvalidConfiguration = errors.New(
		"invalid finality attestor configuration",
	)
	ErrInvalidContract = errors.New(
		"invalid finality attestor database contract",
	)
	ErrDatabaseUnavailable = errors.New(
		"finality attestor database unavailable",
	)
	ErrProvidersUnavailable = errors.New(
		"all claimed finality providers are unavailable",
	)

	uuidPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	errorCodePattern = regexp.MustCompile(
		`^[A-Z0-9][A-Z0-9_.:-]{0,63}$`,
	)
)

type Claim struct {
	BlockchainTransactionID string
	ProviderGroupID         string
	ProviderGroupVersion    int32
	TrustDomain             string
	ProviderID              string
	ProviderVersion         int32
	EndpointID              string
	EndpointVersion         int32
	EndpointURL             string
	ConnectTimeout          time.Duration
	RequestTimeout          time.Duration
	MaxResponseBytes        int
	MaxRedirects            int16
	AuthScheme              string
	CredentialSecretRef     *string
	CredentialFingerprint   []byte
	PolicyVersion           int32
	AttestationMaxAge       time.Duration
	MaxFutureSkew           time.Duration
	NotFoundMarginBlocks    int32
	Network                 string
	ChainID                 string
	ExpectedNetworkIdentity string
	TxID                    string
	EventIndex              int32
	BlockNumber             int64
	BlockHash               string
	BlockTimestamp          time.Time
	TokenContract           string
	TokenContractCanonical  []byte
	FromAddressCanonical    []byte
	ToAddressCanonical      []byte
	AmountAtomic            string
	LeaseOwner              string
	LeaseGeneration         int64
	LeaseExpiresAt          time.Time
}

// ValidateV1 checks the runtime copy of the immutable V1 TRON/USDT and
// endpoint boundary. PostgreSQL checks the authoritative copy again at ingest.
func (claim Claim) ValidateV1() error {
	if !validUUID(claim.BlockchainTransactionID) ||
		!validUUID(claim.ProviderGroupID) ||
		claim.ProviderGroupVersion < 1 ||
		!validTrustDomain(claim.TrustDomain) ||
		!validUUID(claim.ProviderID) ||
		claim.ProviderVersion < 1 ||
		!validUUID(claim.EndpointID) ||
		claim.EndpointVersion < 1 ||
		!validEndpointURL(claim.EndpointURL) ||
		claim.ConnectTimeout < 100*time.Millisecond ||
		claim.ConnectTimeout > 10*time.Second ||
		claim.RequestTimeout < claim.ConnectTimeout ||
		claim.RequestTimeout > 30*time.Second ||
		claim.MaxResponseBytes < 1024 ||
		claim.MaxResponseBytes > maximumResponseBytes ||
		claim.MaxRedirects != 0 ||
		claim.AuthScheme != "NONE" ||
		claim.CredentialSecretRef != nil ||
		len(claim.CredentialFingerprint) != 0 ||
		claim.PolicyVersion < 1 ||
		claim.AttestationMaxAge < 10*time.Second ||
		claim.AttestationMaxAge > time.Hour ||
		claim.MaxFutureSkew < 0 ||
		claim.MaxFutureSkew > 5*time.Minute ||
		claim.NotFoundMarginBlocks < 0 ||
		claim.NotFoundMarginBlocks > 1000 ||
		claim.Network != tron.MainnetNetwork ||
		claim.ChainID != tron.MainnetChainID ||
		claim.ExpectedNetworkIdentity !=
			tron.MainnetCheckpointIdentity ||
		claim.EventIndex < 0 ||
		claim.BlockNumber < 1 ||
		claim.TokenContract != tron.OfficialUSDTContractAddress ||
		!bytes.Equal(
			claim.TokenContractCanonical,
			officialContractBytes(),
		) ||
		!validCanonicalAddress(claim.FromAddressCanonical) ||
		!validCanonicalAddress(claim.ToAddressCanonical) ||
		!validAtomicAmount(claim.AmountAtomic) ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		claim.LeaseExpiresAt.IsZero() {
		return ErrInvalidContract
	}
	transactionID, err := tron.ParseTransactionID(claim.TxID)
	if err != nil || transactionID.String() != claim.TxID {
		return ErrInvalidContract
	}
	blockHash, err := tron.ParseBlockHash(claim.BlockHash)
	if err != nil ||
		blockHash.String() != claim.BlockHash ||
		int64(blockHashHeight(blockHash)) != claim.BlockNumber ||
		!validBlockTimestamp(claim.BlockTimestamp) {
		return ErrInvalidContract
	}
	return nil
}

type Evidence struct {
	ExternalAttestationID   string
	ObservationResult       string
	NetworkIdentity         string
	ProviderHeadNumber      int64
	ProviderHeadHash        string
	SolidifiedHeadNumber    int64
	SolidifiedHeadHash      string
	TransactionBlockNumber  *int64
	TransactionBlockHash    *string
	BlockTimestamp          *time.Time
	TxID                    string
	EventIndex              int32
	ReceiptSuccess          *bool
	TransferTopic           []byte
	TokenContract           *string
	TokenContractCanonical  []byte
	FromAddressCanonical    []byte
	ToAddressCanonical      []byte
	AmountAtomic            *string
	ReceiptDigestSHA256     []byte
	RawResponseDigestSHA256 []byte
	ObservedAt              time.Time
}

func (evidence Evidence) validFor(claim Claim) bool {
	if len(evidence.ExternalAttestationID) < 1 ||
		len(evidence.ExternalAttestationID) > maximumExternalID ||
		evidence.ExternalAttestationID !=
			strings.TrimSpace(evidence.ExternalAttestationID) ||
		strings.IndexFunc(
			evidence.ExternalAttestationID,
			func(value rune) bool {
				return value < 0x20 || value == 0x7f
			},
		) >= 0 ||
		evidence.ObservationResult != "PRESENT" ||
		evidence.NetworkIdentity != claim.ExpectedNetworkIdentity ||
		evidence.ProviderHeadNumber < evidence.SolidifiedHeadNumber ||
		!validBlockReference(
			evidence.ProviderHeadNumber,
			evidence.ProviderHeadHash,
		) ||
		!validBlockReference(
			evidence.SolidifiedHeadNumber,
			evidence.SolidifiedHeadHash,
		) ||
		evidence.TransactionBlockNumber == nil ||
		evidence.TransactionBlockHash == nil ||
		evidence.BlockTimestamp == nil ||
		!validBlockReference(
			*evidence.TransactionBlockNumber,
			*evidence.TransactionBlockHash,
		) ||
		!validBlockTimestamp(*evidence.BlockTimestamp) ||
		evidence.ReceiptSuccess == nil ||
		!*evidence.ReceiptSuccess ||
		evidence.TokenContract == nil ||
		*evidence.TokenContract != tron.OfficialUSDTContractAddress ||
		evidence.AmountAtomic == nil ||
		!validAtomicAmount(*evidence.AmountAtomic) ||
		evidence.TxID != claim.TxID ||
		evidence.EventIndex != claim.EventIndex ||
		evidence.SolidifiedHeadNumber < *evidence.TransactionBlockNumber ||
		(evidence.SolidifiedHeadNumber ==
			*evidence.TransactionBlockNumber &&
			evidence.SolidifiedHeadHash !=
				*evidence.TransactionBlockHash) ||
		!bytes.Equal(evidence.TransferTopic, transferTopicBytes()) ||
		!bytes.Equal(
			evidence.TokenContractCanonical,
			officialContractBytes(),
		) ||
		!validCanonicalAddress(evidence.FromAddressCanonical) ||
		!validCanonicalAddress(evidence.ToAddressCanonical) ||
		len(evidence.ReceiptDigestSHA256) != 32 ||
		len(evidence.RawResponseDigestSHA256) != 32 ||
		!nonzeroBytes(evidence.ReceiptDigestSHA256) ||
		!nonzeroBytes(evidence.RawResponseDigestSHA256) ||
		evidence.ObservedAt.IsZero() ||
		evidence.ObservedAt.Nanosecond()%1000 != 0 ||
		evidence.ObservedAt.Before(*evidence.BlockTimestamp) {
		return false
	}
	return true
}

type ProbeOutcome string

const (
	OutcomeSuccess          ProbeOutcome = "SUCCESS"
	OutcomeTransientFailure ProbeOutcome = "TRANSIENT_FAILURE"
	OutcomePermanentFailure ProbeOutcome = "PERMANENT_FAILURE"
)

type Failure struct {
	Outcome ProbeOutcome
	Code    string
}

func (failure Failure) valid() bool {
	return (failure.Outcome == OutcomeTransientFailure ||
		failure.Outcome == OutcomePermanentFailure) &&
		errorCodePattern.MatchString(failure.Code)
}

type Collector interface {
	Collect(context.Context, Claim) (Evidence, *Failure)
}

type Repository interface {
	CheckBoundary(context.Context) error
	Claim(context.Context, string, int, int) ([]Claim, error)
	Ingest(context.Context, Claim, Evidence) (IngestResult, error)
	Complete(context.Context, Claim, Completion) (CompleteResult, error)
}

type IngestResult struct {
	Status           string
	AttestationID    *string
	EventFingerprint []byte
}

type Completion struct {
	Outcome   ProbeOutcome
	ErrorCode *string
	Latency   time.Duration
}

type CompleteResult struct {
	Status              string
	ProbeStatus         *string
	ConsecutiveFailures *int32
	NextProbeAt         *time.Time
}

func validUUID(value string) bool {
	return uuidPattern.MatchString(value)
}

func validTrustDomain(value string) bool {
	return validDNSName(value, 4, 120, true)
}

func validDNSName(
	value string,
	minimumLength int,
	maximumLength int,
	requireDot bool,
) bool {
	if len(value) < minimumLength ||
		len(value) > maximumLength ||
		value != strings.ToLower(value) ||
		strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") ||
		(requireDot && !strings.Contains(value, ".")) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) < 1 ||
			len(label) > 63 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validEndpointURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil &&
		parsed.Scheme == "https" &&
		validProviderHostname(parsed.Hostname()) &&
		parsed.Port() == "" &&
		parsed.User == nil &&
		parsed.Opaque == "" &&
		parsed.Path == "/" &&
		parsed.RawPath == "" &&
		parsed.RawQuery == "" &&
		!parsed.ForceQuery &&
		parsed.Fragment == "" &&
		parsed.RawFragment == ""
}

func validProviderHostname(hostname string) bool {
	if !validDNSName(hostname, 4, 253, true) ||
		net.ParseIP(hostname) != nil {
		return false
	}
	switch hostname {
	case "metadata.google.internal", "instance-data.ec2.internal":
		return false
	}
	switch {
	case strings.HasSuffix(hostname, ".localhost"),
		strings.HasSuffix(hostname, ".local"),
		strings.HasSuffix(hostname, ".internal"),
		strings.HasSuffix(hostname, ".home"),
		strings.HasSuffix(hostname, ".lan"):
		return false
	default:
		return true
	}
}

func validCanonicalAddress(value []byte) bool {
	return len(value) == 21 && value[0] == 0x41
}

func validAtomicAmount(value string) bool {
	if value == "" ||
		(value[0] == '0' && len(value) != 1) ||
		strings.IndexFunc(value, func(character rune) bool {
			return character < '0' || character > '9'
		}) >= 0 {
		return false
	}
	number, ok := new(big.Int).SetString(value, 10)
	return ok && number.Sign() > 0 && number.BitLen() <= 256
}

func validBlockTimestamp(value time.Time) bool {
	return !value.IsZero() &&
		value.After(time.Unix(0, 0)) &&
		value.Nanosecond()%int(time.Millisecond) == 0
}

func validBlockReference(number int64, hash string) bool {
	if number < 1 {
		return false
	}
	parsed, err := tron.ParseBlockHash(hash)
	return err == nil &&
		parsed.String() == hash &&
		blockHashHeight(parsed) == uint64(number)
}

func blockHashHeight(hash tron.BlockHash) uint64 {
	bytes := hash.Bytes()
	return uint64(bytes[0])<<56 |
		uint64(bytes[1])<<48 |
		uint64(bytes[2])<<40 |
		uint64(bytes[3])<<32 |
		uint64(bytes[4])<<24 |
		uint64(bytes[5])<<16 |
		uint64(bytes[6])<<8 |
		uint64(bytes[7])
}

func transferTopicBytes() []byte {
	topic := tron.TRC20TransferTopic()
	return topic[:]
}

func officialContractBytes() []byte {
	contract := tron.OfficialUSDTContractPayload()
	return contract[:]
}

func nonzeroBytes(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}

func durationMilliseconds(duration time.Duration) int {
	if duration <= 0 {
		return 0
	}
	milliseconds := (duration + time.Millisecond - 1) / time.Millisecond
	return int(min(milliseconds, 600000))
}

func isNilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func validCompletion(completion Completion) bool {
	if completion.Latency < 0 ||
		completion.Latency > 10*time.Minute {
		return false
	}
	if completion.Outcome == OutcomeSuccess {
		return completion.ErrorCode == nil
	}
	return completion.ErrorCode != nil &&
		(completion.Outcome == OutcomeTransientFailure ||
			completion.Outcome == OutcomePermanentFailure) &&
		errorCodePattern.MatchString(*completion.ErrorCode)
}
