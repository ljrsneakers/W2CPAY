// Package chainscanner runs the database-authoritative TRON discovery cursor.
//
// Discovery is deliberately a shadow fact-ingestion stage. It may persist a
// strictly validated transfer and initialize independent finality probes, but
// it has no capability to allocate a payment, mutate an Invoice, emit a
// webhook, or declare funds final.
package chainscanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

const (
	ScannerNameTRONUSDTMainnet = "TRON_USDT_RECEIPTS_V1"

	maxScannerNameLength = 64
	maxErrorCodeLength   = 64
	maxWalletTargets     = 100_000
	maxTransfersPerBlock = 20_000
	maxCommitBlocks      = 1_000

	providerFutureClockSkew = 30 * time.Second
)

var (
	ErrInvalidConfiguration = errors.New(
		"invalid chain scanner configuration",
	)
	ErrInvalidContract = errors.New(
		"invalid chain scanner database contract",
	)
	ErrDatabaseUnavailable = errors.New(
		"chain scanner database unavailable",
	)
	ErrProviderUnavailable = errors.New(
		"chain discovery provider unavailable",
	)
	ErrDiscoveryConflict = errors.New(
		"conflicting chain discovery evidence",
	)
	ErrNoConfiguredCursor = errors.New(
		"chain discovery cursor is not configured or not due",
	)

	uuidPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	errorCodePattern = regexp.MustCompile(
		`^[A-Z0-9][A-Z0-9_.:-]{0,63}$`,
	)
	credentialRefPattern  = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$`)
	tronDiscoveryEraStart = time.UnixMilli(
		tron.MainnetCheckpointTimestampMS,
	).UTC()
	tronDiscoveryTimestampCeiling = time.Date(
		9999,
		time.December,
		31,
		23,
		59,
		59,
		999_000_000,
		time.UTC,
	)
)

type Claim struct {
	ScannerName                string
	CursorID                   string
	ChainAssetID               string
	LeaseOwner                 string
	LeaseGeneration            int64
	LeaseExpiresAt             time.Time
	ScanFromBlock              uint64
	ScanThroughBlock           uint64
	NextBlockNumber            uint64
	ProviderGroupID            string
	ProviderGroupConfigVersion int32
	ProviderID                 string
	ProviderConfigVersion      int32
	EndpointID                 string
	EndpointConfigVersion      int32
	EndpointURL                string
	ConnectTimeout             time.Duration
	RequestTimeout             time.Duration
	MaxResponseBytes           int
	MaxRedirects               int16
	AuthScheme                 string
	CredentialSecretRef        *string
	CredentialFingerprint      []byte
	ExpectedNetworkIdentity    string
}

func (claim Claim) ValidateV1(processMaxResponseBytes int) error {
	return claim.validateForScanner(
		ScannerNameTRONUSDTMainnet,
		processMaxResponseBytes,
	)
}

func (claim Claim) ValidateSourceV2(
	processMaxResponseBytes int,
) error {
	return claim.validateForScanner(
		ScannerNameTRONUSDTDualMainnet,
		processMaxResponseBytes,
	)
}

func (claim Claim) validateForScanner(
	expectedScannerName string,
	processMaxResponseBytes int,
) error {
	if processMaxResponseBytes < 64<<10 ||
		processMaxResponseBytes > 4<<20 ||
		claim.ScannerName != expectedScannerName ||
		len(claim.ScannerName) > maxScannerNameLength ||
		!validUUID(claim.CursorID) ||
		!validUUID(claim.ChainAssetID) ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		claim.LeaseExpiresAt.IsZero() ||
		claim.ScanFromBlock < 1 ||
		claim.ScanFromBlock > math.MaxInt64 ||
		claim.ScanThroughBlock < claim.ScanFromBlock ||
		claim.ScanThroughBlock > math.MaxInt64 ||
		claim.ScanThroughBlock-claim.ScanFromBlock+1 >
			maxCommitBlocks ||
		claim.NextBlockNumber < 1 ||
		claim.NextBlockNumber > math.MaxInt64 ||
		claim.NextBlockNumber < claim.ScanFromBlock ||
		claim.NextBlockNumber > claim.ScanThroughBlock ||
		!validUUID(claim.ProviderGroupID) ||
		claim.ProviderGroupConfigVersion < 1 ||
		!validUUID(claim.ProviderID) ||
		claim.ProviderConfigVersion < 1 ||
		!validUUID(claim.EndpointID) ||
		claim.EndpointConfigVersion < 1 ||
		!validDiscoveryEndpointURL(claim.EndpointURL) ||
		claim.ConnectTimeout < 100*time.Millisecond ||
		claim.ConnectTimeout > 10*time.Second ||
		claim.RequestTimeout < claim.ConnectTimeout ||
		claim.RequestTimeout > 30*time.Second ||
		claim.MaxResponseBytes < 1024 ||
		claim.MaxResponseBytes > 4<<20 ||
		claim.MaxResponseBytes > processMaxResponseBytes ||
		claim.MaxRedirects != 0 ||
		!validClaimAuthentication(claim) ||
		claim.ExpectedNetworkIdentity !=
			tron.MainnetCheckpointIdentity {
		return ErrInvalidContract
	}
	return nil
}

func validClaimAuthentication(claim Claim) bool {
	switch claim.AuthScheme {
	case "NONE":
		return claim.CredentialSecretRef == nil && len(claim.CredentialFingerprint) == 0
	case "API_KEY_HEADER":
		return claim.CredentialSecretRef != nil && len(*claim.CredentialSecretRef) >= 8 && len(*claim.CredentialSecretRef) <= 255 && credentialRefPattern.MatchString(*claim.CredentialSecretRef) && len(claim.CredentialFingerprint) == 32
	default:
		return false
	}
}

type WalletTarget struct {
	WalletID         string
	Address          string
	AddressCanonical [tron.MainnetPayloadLength]byte
	WalletVersion    int64
}

func (target WalletTarget) valid() bool {
	decoded, ok := tron.DecodeMainnetAddress(target.Address)
	return validUUID(target.WalletID) &&
		target.WalletVersion >= 1 &&
		ok &&
		decoded == target.AddressCanonical &&
		tron.ValidPaymentAddress(target.Address)
}

type Head struct {
	Number                uint64
	Hash                  string
	Timestamp             time.Time
	NetworkIdentity       string
	NetworkResponseSHA256 [sha256.Size]byte
	HeadResponseSHA256    [sha256.Size]byte
}

func (head Head) Valid() bool {
	return validBlockIdentity(head.Number, head.Hash) &&
		validBlockTimestamp(head.Timestamp) &&
		head.NetworkIdentity == tron.MainnetCheckpointIdentity &&
		nonzeroDigest(head.NetworkResponseSHA256) &&
		nonzeroDigest(head.HeadResponseSHA256)
}

type Transfer struct {
	TransactionID   string
	EventIndex      uint32
	Contract        string
	ContractPayload [tron.MainnetPayloadLength]byte
	From            string
	FromPayload     [tron.MainnetPayloadLength]byte
	To              string
	ToPayload       [tron.MainnetPayloadLength]byte
	AmountAtomic    string
	AmountDecimal   string
}

func (transfer Transfer) valid() bool {
	transactionID, err := tron.ParseTransactionID(
		transfer.TransactionID,
	)
	if err != nil || !transactionID.Valid() ||
		transfer.EventIndex > math.MaxInt32 ||
		transfer.Contract != tron.OfficialUSDTContractAddress ||
		transfer.ContractPayload != tron.OfficialUSDTContractPayload() {
		return false
	}
	contractPayload, contractOK := tron.DecodeMainnetAddress(
		transfer.Contract,
	)
	fromPayload, fromOK := tron.DecodeMainnetAddress(transfer.From)
	toPayload, toOK := tron.DecodeMainnetAddress(transfer.To)
	if !contractOK || contractPayload != transfer.ContractPayload ||
		!fromOK || fromPayload != transfer.FromPayload ||
		!toOK || toPayload != transfer.ToPayload {
		return false
	}
	atomic, err := parsePositiveDecimalInteger(transfer.AmountAtomic)
	if err != nil {
		return false
	}
	amount, err := tron.ParseUSDTAtomicAmount(atomic)
	return err == nil &&
		amount.AtomicString() == transfer.AmountAtomic &&
		amount.DecimalString() == transfer.AmountDecimal
}

type Block struct {
	Number                         uint64
	Hash                           string
	ParentHash                     string
	Timestamp                      time.Time
	TransactionCount               uint32
	PageCount                      uint32
	Complete                       bool
	NetworkIdentity                string
	NetworkResponseSHA256          [sha256.Size]byte
	HeaderResponseSHA256           [sha256.Size]byte
	TransactionCountResponseSHA256 [sha256.Size]byte
	ReceiptsResponseSHA256         [sha256.Size]byte
	Transfers                      []Transfer
}

func (block Block) Valid() bool {
	if !validBlockIdentity(block.Number, block.Hash) ||
		!validCanonicalHash(block.ParentHash) ||
		!validBlockTimestamp(block.Timestamp) ||
		block.PageCount < 1 ||
		!block.Complete ||
		block.NetworkIdentity != tron.MainnetCheckpointIdentity ||
		!nonzeroDigest(block.NetworkResponseSHA256) ||
		!nonzeroDigest(block.HeaderResponseSHA256) ||
		!nonzeroDigest(block.TransactionCountResponseSHA256) ||
		!nonzeroDigest(block.ReceiptsResponseSHA256) ||
		len(block.Transfers) > maxTransfersPerBlock {
		return false
	}
	transferTransactions := make(map[string]struct{})
	for _, transfer := range block.Transfers {
		if !transfer.valid() {
			return false
		}
		transferTransactions[transfer.TransactionID] = struct{}{}
	}
	return uint64(len(transferTransactions)) <=
		uint64(block.TransactionCount)
}

func (block Block) clone() Block {
	result := block
	result.Transfers = append([]Transfer(nil), block.Transfers...)
	return result
}

type Batch struct {
	BatchID          string
	LatestHead       Head
	SolidifiedHead   Head
	ScanFromBlock    uint64
	ScanThroughBlock uint64
	Blocks           []Block
}

func (batch Batch) ValidateV1(claim Claim) error {
	if !validUUID(batch.BatchID) ||
		!batch.LatestHead.Valid() ||
		!batch.SolidifiedHead.Valid() ||
		batch.LatestHead.NetworkIdentity !=
			batch.SolidifiedHead.NetworkIdentity ||
		batch.SolidifiedHead.Number > batch.LatestHead.Number ||
		batch.SolidifiedHead.Number < batch.ScanThroughBlock ||
		batch.SolidifiedHead.Timestamp.After(
			batch.LatestHead.Timestamp,
		) ||
		batch.ScanFromBlock != claim.ScanFromBlock ||
		batch.ScanThroughBlock < batch.ScanFromBlock ||
		batch.ScanThroughBlock > claim.ScanThroughBlock ||
		batch.LatestHead.Number < batch.ScanThroughBlock ||
		batch.ScanThroughBlock-batch.ScanFromBlock+1 >
			maxCommitBlocks ||
		len(batch.Blocks) !=
			int(batch.ScanThroughBlock-batch.ScanFromBlock+1) {
		return ErrInvalidContract
	}
	var previous Block
	seenEvents := make(
		map[struct {
			transactionID string
			eventIndex    uint32
		}]struct{},
	)
	for index, block := range batch.Blocks {
		expected := batch.ScanFromBlock + uint64(index)
		if !block.Valid() ||
			block.Number != expected ||
			block.NetworkIdentity != batch.LatestHead.NetworkIdentity ||
			block.Timestamp.After(batch.LatestHead.Timestamp) ||
			block.Timestamp.After(batch.SolidifiedHead.Timestamp) {
			return ErrInvalidContract
		}
		if index > 0 {
			if block.Timestamp.Before(previous.Timestamp) {
				return ErrInvalidContract
			}
			if block.ParentHash != previous.Hash {
				return ErrDiscoveryConflict
			}
		}
		for _, transfer := range block.Transfers {
			key := struct {
				transactionID string
				eventIndex    uint32
			}{
				transactionID: transfer.TransactionID,
				eventIndex:    transfer.EventIndex,
			}
			if _, duplicate := seenEvents[key]; duplicate {
				return ErrInvalidContract
			}
			seenEvents[key] = struct{}{}
		}
		previous = block
	}
	return nil
}

func (batch Batch) clone() Batch {
	result := batch
	result.Blocks = make([]Block, len(batch.Blocks))
	for index := range batch.Blocks {
		result.Blocks[index] = batch.Blocks[index].clone()
	}
	return result
}

type CommitResult struct {
	Status                   string
	CursorID                 *string
	LeaseGeneration          *int64
	InsertedTransactionCount *int32
	ReplayedTransactionCount *int32
	InitializedProbeCount    *int32
	NextBlockNumber          *uint64
	BatchFingerprintSHA256   []byte
}

type Failure struct {
	Code       string
	RetryAfter time.Duration
}

func (failure Failure) valid() bool {
	return errorCodePattern.MatchString(failure.Code) &&
		failure.RetryAfter >= time.Second &&
		failure.RetryAfter <= time.Hour
}

type FailResult struct {
	Status              string
	CursorID            *string
	LeaseGeneration     *int64
	ConsecutiveFailures *int32
	NextClaimAt         *time.Time
}

type Repository interface {
	Claim(
		context.Context,
		string,
		string,
		int,
		int,
	) (*Claim, error)
	ListTargets(context.Context, string) ([]WalletTarget, error)
	Commit(context.Context, Claim, Batch) (CommitResult, error)
	Fail(context.Context, Claim, Failure) (FailResult, error)
}

// ClaimTargetRepository is implemented by V3 collectors whose target snapshot
// is fenced by the concrete leased window, not merely by chain asset.
type ClaimTargetRepository interface {
	ListTargetsForClaim(context.Context, Claim) ([]WalletTarget, error)
}

type Source interface {
	LatestHead(context.Context) (Head, error)
	SolidifiedHead(context.Context) (Head, error)
	ScanBlock(context.Context, uint64) (Block, error)
	CloseIdleConnections()
}

type SourceFactory interface {
	Open(Claim) (Source, error)
}

func SortAndFilterTransfers(
	blocks []Block,
	targets []WalletTarget,
) ([]Block, error) {
	if len(targets) > maxWalletTargets {
		return nil, ErrInvalidContract
	}
	targetSet := make(
		map[[tron.MainnetPayloadLength]byte]struct{},
		len(targets),
	)
	for _, target := range targets {
		if !target.valid() {
			return nil, ErrInvalidContract
		}
		if _, duplicate := targetSet[target.AddressCanonical]; duplicate {
			return nil, ErrInvalidContract
		}
		targetSet[target.AddressCanonical] = struct{}{}
	}

	result := make([]Block, len(blocks))
	seenEvents := make(
		map[struct {
			transactionID string
			eventIndex    uint32
		}]struct{},
	)
	for index, sourceBlock := range blocks {
		block := sourceBlock.clone()
		block.Transfers = block.Transfers[:0]
		for _, transfer := range sourceBlock.Transfers {
			if _, tracked := targetSet[transfer.ToPayload]; tracked {
				block.Transfers = append(block.Transfers, transfer)
			}
		}
		slices.SortFunc(block.Transfers, func(left, right Transfer) int {
			if comparison := strings.Compare(
				left.TransactionID,
				right.TransactionID,
			); comparison != 0 {
				return comparison
			}
			return int(left.EventIndex) - int(right.EventIndex)
		})
		for eventIndex := 1; eventIndex < len(block.Transfers); eventIndex++ {
			left := block.Transfers[eventIndex-1]
			right := block.Transfers[eventIndex]
			if left.TransactionID == right.TransactionID &&
				left.EventIndex == right.EventIndex {
				return nil, ErrInvalidContract
			}
		}
		for _, transfer := range block.Transfers {
			key := struct {
				transactionID string
				eventIndex    uint32
			}{
				transactionID: transfer.TransactionID,
				eventIndex:    transfer.EventIndex,
			}
			if _, duplicate := seenEvents[key]; duplicate {
				return nil, ErrInvalidContract
			}
			seenEvents[key] = struct{}{}
		}
		result[index] = block
	}
	return result, nil
}

func validUUID(value string) bool {
	return uuidPattern.MatchString(value)
}

func validScannerName(value string) bool {
	return len(value) > 0 &&
		len(value) <= maxScannerNameLength &&
		value == strings.ToUpper(value) &&
		errorCodePattern.MatchString(value)
}

func validDiscoveryEndpointURL(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil &&
		parsed.Scheme == "https" &&
		validPublicHostname(parsed.Hostname()) &&
		parsed.Port() == "" &&
		parsed.User == nil &&
		parsed.Opaque == "" &&
		(parsed.Path == "" || parsed.Path == "/") &&
		parsed.RawPath == "" &&
		parsed.RawQuery == "" &&
		!parsed.ForceQuery &&
		parsed.Fragment == "" &&
		parsed.RawFragment == ""
}

func validPublicHostname(hostname string) bool {
	if len(hostname) < 4 ||
		len(hostname) > 253 ||
		hostname != strings.ToLower(hostname) ||
		net.ParseIP(hostname) != nil ||
		!strings.Contains(hostname, ".") {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 ||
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
	last := strings.ToLower(strings.Split(hostname, ".")[len(strings.Split(hostname, "."))-1])
	return last != "local" &&
		last != "localhost" &&
		last != "internal" &&
		hostname != "metadata.google.internal" &&
		hostname != "instance-data.ec2.internal"
}

func validBlockIdentity(number uint64, hash string) bool {
	if number < 1 || number > math.MaxInt64 {
		return false
	}
	parsed, err := tron.ParseBlockHash(hash)
	return err == nil &&
		parsed.Valid() &&
		parsed.String() == hash &&
		parsed.Bytes()[0] == byte(number>>56) &&
		parsed.Bytes()[1] == byte(number>>48) &&
		parsed.Bytes()[2] == byte(number>>40) &&
		parsed.Bytes()[3] == byte(number>>32) &&
		parsed.Bytes()[4] == byte(number>>24) &&
		parsed.Bytes()[5] == byte(number>>16) &&
		parsed.Bytes()[6] == byte(number>>8) &&
		parsed.Bytes()[7] == byte(number)
}

func validCanonicalHash(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size &&
		hex.EncodeToString(decoded) == value
}

func validBlockTimestamp(value time.Time) bool {
	return !value.IsZero() &&
		!value.Before(tronDiscoveryEraStart) &&
		!value.After(tronDiscoveryTimestampCeiling) &&
		value.Nanosecond()%int(time.Millisecond) == 0
}

// validProviderTimeline binds otherwise well-formed provider timestamps to the
// runner clock and to the heads that make the scanned range commit-eligible.
// It is intentionally evaluated before the database contract boundary so a
// dishonest or malformed provider response is retried/failover-classified as
// provider evidence, rather than terminating the scanner as a local contract
// defect.
func validProviderTimeline(
	now time.Time,
	latest Head,
	solidified Head,
	blocks []Block,
) bool {
	if now.IsZero() ||
		!latest.Valid() ||
		!solidified.Valid() ||
		solidified.Number > latest.Number ||
		solidified.Timestamp.After(latest.Timestamp) {
		return false
	}
	latestAllowed := now.Add(providerFutureClockSkew)
	if latestAllowed.After(tronDiscoveryTimestampCeiling) {
		latestAllowed = tronDiscoveryTimestampCeiling
	}
	if latest.Timestamp.After(latestAllowed) ||
		solidified.Timestamp.After(latestAllowed) {
		return false
	}

	var previousTimestamp time.Time
	for _, block := range blocks {
		if !block.Valid() ||
			block.Number > latest.Number ||
			block.Timestamp.After(latestAllowed) ||
			block.Timestamp.After(latest.Timestamp) ||
			block.Number <= solidified.Number &&
				block.Timestamp.After(solidified.Timestamp) ||
			!previousTimestamp.IsZero() &&
				block.Timestamp.Before(previousTimestamp) {
			return false
		}
		previousTimestamp = block.Timestamp
	}
	return true
}

func nonzeroDigest(value [sha256.Size]byte) bool {
	var combined byte
	for _, part := range value {
		combined |= part
	}
	return combined != 0
}

func parsePositiveDecimalInteger(value string) ([]byte, error) {
	if value == "" ||
		value[0] == '0' ||
		len(value) > 26 {
		return nil, ErrInvalidContract
	}
	for _, digit := range []byte(value) {
		if digit < '0' || digit > '9' {
			return nil, ErrInvalidContract
		}
	}
	// Convert the decimal integer into the fixed uint256 byte form expected by
	// the protocol amount primitive, without ever passing through float.
	result := make([]byte, tron.Uint256Length)
	for _, digit := range []byte(value) {
		carry := int(digit - '0')
		for index := len(result) - 1; index >= 0; index-- {
			next := int(result[index])*10 + carry
			result[index] = byte(next)
			carry = next >> 8
		}
		if carry != 0 {
			return nil, ErrInvalidContract
		}
	}
	return result, nil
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

func decimalUint(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func digestHex(value [sha256.Size]byte) string {
	return hex.EncodeToString(value[:])
}
