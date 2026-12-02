package schema56projection

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	publicTransactionItemDomainV1 = "W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_ITEM_V1\x00"
	publicTransactionSetDomainV1  = "W2CPAY_SCHEMA56_PUBLIC_TRANSACTION_SET_V1\x00"

	publicTransactionNetwork         = "TRON"
	publicTransactionChainID         = "mainnet"
	publicTransactionAsset           = "USDT"
	publicTransactionTokenStandard   = "TRC20"
	publicTransactionTokenContract   = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	publicTransactionAssetDecimals   = int16(6)
	publicTransactionStatus          = "SUCCESS"
	publicTransactionConfirmation    = "CONFIRMED"
	publicTransactionFinality        = "SATISFIED"
	publicTransactionFinalityPolicy  = "SOLIDIFIED"
	publicTransactionMaxSafeVersion  = int64(9_007_199_254_740_991)
	publicTRONAddressTextLength      = 34
	publicTRONAddressPayloadLength   = 21
	publicTRONBase58CheckLength      = 25
	publicTRONMainnetPrefix          = byte(0x41)
	publicTRONBase58Alphabet         = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	publicTransactionTimestampLayout = "2006-01-02T15:04:05.000000Z"
)

// PublicTRONAddress is the canonical 21-byte TRON Mainnet address payload:
// the 0x41 network prefix followed by the 20-byte account identifier.
type PublicTRONAddress [publicTRONAddressPayloadLength]byte

// PublicTransactionItem is the strongly typed input for the exact public
// transaction receipt. PaymentID, InvoiceNo and the two canonical address
// payloads are authority-binding inputs and are deliberately absent from the
// public JSON view.
type PublicTransactionItem struct {
	PaymentID                      string
	InvoiceNo                      string
	Network                        string
	ChainID                        string
	Asset                          string
	TokenStandard                  string
	TokenContract                  string
	TokenContractCanonical         PublicTRONAddress
	AssetDecimals                  int16
	ToAddress                      string
	ToAddressCanonical             PublicTRONAddress
	TransactionStatus              string
	ConfirmationStatus             string
	FinalityStatus                 string
	FinalityPolicy                 string
	IndependentFinalitySourceCount int16
	TxID                           string
	EventIndex                     int32
	Amount                         string
	AmountAtomic                   string
	BlockNumber                    int64
	BlockHash                      string
	BlockTimestamp                 time.Time
	ConfirmedAt                    time.Time
	MatchContractVersion           int16
	AllocationSequence             OptionalInt64
	EligibilityClass               OptionalText
}

// PublicTransactionJSONView is the exact 23-key public representation. The
// nullable fields intentionally have no omitempty tag: V1 must emit JSON null.
type PublicTransactionJSONView struct {
	Network                        string  `json:"network"`
	ChainID                        string  `json:"chain_id"`
	Asset                          string  `json:"asset"`
	TokenStandard                  string  `json:"token_standard"`
	TokenContract                  string  `json:"token_contract"`
	AssetDecimals                  int16   `json:"asset_decimals"`
	ToAddress                      string  `json:"to_address"`
	TransactionStatus              string  `json:"transaction_status"`
	ConfirmationStatus             string  `json:"confirmation_status"`
	FinalityStatus                 string  `json:"finality_status"`
	FinalityPolicy                 string  `json:"finality_policy"`
	IndependentFinalitySourceCount int16   `json:"independent_finality_source_count"`
	TxID                           string  `json:"txid"`
	EventIndex                     int32   `json:"event_index"`
	Amount                         string  `json:"amount"`
	AmountAtomic                   string  `json:"amount_atomic"`
	BlockNumber                    string  `json:"block_number"`
	BlockHash                      string  `json:"block_hash"`
	BlockTimestamp                 string  `json:"block_timestamp"`
	ConfirmedAt                    string  `json:"confirmed_at"`
	MatchContractVersion           int16   `json:"match_contract_version"`
	AllocationSequence             *string `json:"allocation_sequence"`
	EligibilityClass               *string `json:"eligibility_class"`
}

type PublicTransactionItemEncoding struct {
	Preimage []byte
	Digest   Digest
	view     PublicTransactionJSONView
}

// JSONView returns a detached exact public view. Callers cannot mutate the
// nullable values retained by the encoding.
func (encoded PublicTransactionItemEncoding) JSONView() PublicTransactionJSONView {
	return clonePublicTransactionJSONView(encoded.view)
}

type PublicTransactionSetScope string

const (
	PublicTransactionScopeComplete PublicTransactionSetScope = "COMPLETE"
	PublicTransactionScopeDelta    PublicTransactionSetScope = "DELTA"
)

// PublicTransactionSet binds all leaf receipts to one immutable payment and
// Invoice version. DELTA is required to be nonempty; an empty COMPLETE set is
// valid and has its own deterministic root.
type PublicTransactionSet struct {
	PaymentID      string
	InvoiceNo      string
	InvoiceVersion int64
	Scope          PublicTransactionSetScope
	Items          []PublicTransactionItem
}

type PublicTransactionSetEncoding struct {
	SortedItems   []PublicTransactionItem
	ItemPreimages [][]byte
	ItemDigests   []Digest
	Preimage      []byte
	Digest        Digest
	views         []PublicTransactionJSONView
}

// JSONViews returns detached public views in canonical set order.
func (encoded PublicTransactionSetEncoding) JSONViews() []PublicTransactionJSONView {
	views := make([]PublicTransactionJSONView, len(encoded.views))
	for index, view := range encoded.views {
		views[index] = clonePublicTransactionJSONView(view)
	}
	return views
}

type normalizedPublicTransaction struct {
	item      PublicTransactionItem
	txID      [32]byte
	blockHash [32]byte
	amount    *big.Int
	view      PublicTransactionJSONView
}

// EncodePublicTransactionItem validates and encodes one exact public receipt.
// It does not perform the authoritative owner joins required by Freeze J and
// therefore cannot by itself authorize a payment, Webhook or persistence.
func EncodePublicTransactionItem(item PublicTransactionItem) (PublicTransactionItemEncoding, error) {
	normalized, err := normalizePublicTransaction(item)
	if err != nil {
		return PublicTransactionItemEncoding{}, err
	}
	preimage := encodePublicTransactionItem(normalized)
	return PublicTransactionItemEncoding{
		Preimage: preimage,
		Digest:   Digest(sha256.Sum256(preimage)),
		view:     clonePublicTransactionJSONView(normalized.view),
	}, nil
}

// EncodePublicTransactionSet validates, de-duplicates and canonically sorts
// the complete or delta membership before binding its leaf digests to the
// payment, Invoice, Invoice version and set scope.
func EncodePublicTransactionSet(set PublicTransactionSet) (PublicTransactionSetEncoding, error) {
	if !validCanonicalPrefixedULID(set.PaymentID, "pi_") ||
		!validCanonicalPrefixedULID(set.InvoiceNo, "inv_") ||
		set.InvoiceVersion < 1 || set.InvoiceVersion > publicTransactionMaxSafeVersion ||
		(set.Scope != PublicTransactionScopeComplete && set.Scope != PublicTransactionScopeDelta) ||
		(set.Scope == PublicTransactionScopeDelta && len(set.Items) == 0) ||
		len(set.Items) > math.MaxInt32 {
		return PublicTransactionSetEncoding{}, ErrInvalidProjection
	}

	type eventIdentity struct {
		network    string
		txID       [32]byte
		eventIndex int32
	}
	normalized := make([]normalizedPublicTransaction, len(set.Items))
	events := make(map[eventIdentity]struct{}, len(set.Items))
	for index, item := range set.Items {
		if item.PaymentID != set.PaymentID || item.InvoiceNo != set.InvoiceNo {
			return PublicTransactionSetEncoding{}, ErrInvalidProjection
		}
		value, err := normalizePublicTransaction(item)
		if err != nil {
			return PublicTransactionSetEncoding{}, err
		}
		identity := eventIdentity{
			network:    value.item.Network,
			txID:       value.txID,
			eventIndex: value.item.EventIndex,
		}
		if _, duplicate := events[identity]; duplicate {
			return PublicTransactionSetEncoding{}, ErrInvalidProjection
		}
		events[identity] = struct{}{}
		normalized[index] = value
	}

	sort.Slice(normalized, func(left, right int) bool {
		if normalized[left].item.Network != normalized[right].item.Network {
			return normalized[left].item.Network < normalized[right].item.Network
		}
		if comparison := bytes.Compare(normalized[left].txID[:], normalized[right].txID[:]); comparison != 0 {
			return comparison < 0
		}
		return normalized[left].item.EventIndex < normalized[right].item.EventIndex
	})

	sortedItems := make([]PublicTransactionItem, len(normalized))
	itemPreimages := make([][]byte, len(normalized))
	itemDigests := make([]Digest, len(normalized))
	views := make([]PublicTransactionJSONView, len(normalized))
	for index, value := range normalized {
		preimage := encodePublicTransactionItem(value)
		sortedItems[index] = value.item
		itemPreimages[index] = preimage
		itemDigests[index] = Digest(sha256.Sum256(preimage))
		views[index] = clonePublicTransactionJSONView(value.view)
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(publicTransactionSetDomainV1))
	writeField(&preimage, []byte(set.PaymentID))
	writeField(&preimage, []byte(set.InvoiceNo))
	writeInt64Field(&preimage, set.InvoiceVersion)
	writeField(&preimage, []byte(set.Scope))
	writeInt32Field(&preimage, int32(len(itemDigests)))
	for _, digest := range itemDigests {
		writeField(&preimage, digest[:])
	}
	setPreimage := append([]byte(nil), preimage.Bytes()...)
	return PublicTransactionSetEncoding{
		SortedItems:   sortedItems,
		ItemPreimages: itemPreimages,
		ItemDigests:   itemDigests,
		Preimage:      setPreimage,
		Digest:        Digest(sha256.Sum256(setPreimage)),
		views:         views,
	}, nil
}

func normalizePublicTransaction(item PublicTransactionItem) (normalizedPublicTransaction, error) {
	officialContract := officialPublicUSDTContractRaw()
	if !validCanonicalPrefixedULID(item.PaymentID, "pi_") ||
		!validCanonicalPrefixedULID(item.InvoiceNo, "inv_") ||
		item.Network != publicTransactionNetwork ||
		item.ChainID != publicTransactionChainID ||
		item.Asset != publicTransactionAsset ||
		item.TokenStandard != publicTransactionTokenStandard ||
		item.TokenContract != publicTransactionTokenContract ||
		item.TokenContractCanonical != officialContract ||
		item.AssetDecimals != publicTransactionAssetDecimals ||
		!validPublicTRONTextRaw(item.TokenContract, item.TokenContractCanonical) ||
		!validPublicPaymentAddress(item.ToAddress, item.ToAddressCanonical, officialContract) ||
		item.TransactionStatus != publicTransactionStatus ||
		item.ConfirmationStatus != publicTransactionConfirmation ||
		item.FinalityStatus != publicTransactionFinality ||
		item.FinalityPolicy != publicTransactionFinalityPolicy ||
		item.IndependentFinalitySourceCount < 2 || item.IndependentFinalitySourceCount > 5 ||
		!isLowerHex(item.TxID, 64) || item.EventIndex < 0 ||
		!isLowerHex(item.BlockHash, 64) || item.BlockNumber <= 0 ||
		!validPublicBlockTimestamp(item.BlockTimestamp) ||
		!validPublicConfirmedAt(item.ConfirmedAt) ||
		item.ConfirmedAt.Before(item.BlockTimestamp) ||
		!canonicalOptionalInt64(item.AllocationSequence) ||
		!canonicalOptionalText(item.EligibilityClass) {
		return normalizedPublicTransaction{}, ErrInvalidProjection
	}

	amount, validAmount := parseAtomicAmount(item.AmountAtomic)
	if !validAmount || amount.BitLen() > 256 || item.Amount != renderPublicUSDTAmount(amount) {
		return normalizedPublicTransaction{}, ErrInvalidProjection
	}

	switch item.MatchContractVersion {
	case 1:
		if item.AllocationSequence.Valid || item.EligibilityClass.Valid {
			return normalizedPublicTransaction{}, ErrInvalidProjection
		}
	case 2:
		if !item.AllocationSequence.Valid || item.AllocationSequence.Value < 1 ||
			!validEligibility(item.EligibilityClass) {
			return normalizedPublicTransaction{}, ErrInvalidProjection
		}
	default:
		return normalizedPublicTransaction{}, ErrInvalidProjection
	}

	var txID [32]byte
	if _, err := hex.Decode(txID[:], []byte(item.TxID)); err != nil || txID == ([32]byte{}) {
		return normalizedPublicTransaction{}, ErrInvalidProjection
	}
	var blockHash [32]byte
	if _, err := hex.Decode(blockHash[:], []byte(item.BlockHash)); err != nil ||
		binary.BigEndian.Uint64(blockHash[:8]) != uint64(item.BlockNumber) {
		return normalizedPublicTransaction{}, ErrInvalidProjection
	}

	item.BlockTimestamp = item.BlockTimestamp.UTC()
	item.ConfirmedAt = item.ConfirmedAt.UTC()
	return normalizedPublicTransaction{
		item:      item,
		txID:      txID,
		blockHash: blockHash,
		amount:    amount,
		view:      publicTransactionJSONView(item),
	}, nil
}

func encodePublicTransactionItem(value normalizedPublicTransaction) []byte {
	item := value.item
	var preimage bytes.Buffer
	writeField(&preimage, []byte(publicTransactionItemDomainV1))
	writeField(&preimage, []byte(item.PaymentID))
	writeField(&preimage, []byte(item.InvoiceNo))
	writeField(&preimage, []byte(item.Network))
	writeField(&preimage, []byte(item.ChainID))
	writeField(&preimage, []byte(item.Asset))
	writeField(&preimage, []byte(item.TokenStandard))
	writeInt16Field(&preimage, item.AssetDecimals)
	writeField(&preimage, []byte(item.TokenContract))
	writeField(&preimage, item.TokenContractCanonical[:])
	writeField(&preimage, []byte(item.ToAddress))
	writeField(&preimage, item.ToAddressCanonical[:])
	writeField(&preimage, []byte(item.TransactionStatus))
	writeField(&preimage, []byte(item.ConfirmationStatus))
	writeField(&preimage, []byte(item.FinalityStatus))
	writeField(&preimage, []byte(item.FinalityPolicy))
	writeInt16Field(&preimage, item.IndependentFinalitySourceCount)
	writeField(&preimage, value.txID[:])
	writeInt32Field(&preimage, item.EventIndex)
	writeField(&preimage, []byte(item.Amount))
	writeField(&preimage, []byte(item.AmountAtomic))
	writeInt64Field(&preimage, item.BlockNumber)
	writeField(&preimage, value.blockHash[:])
	writeInt64Field(&preimage, item.BlockTimestamp.UnixMicro())
	writeInt64Field(&preimage, item.ConfirmedAt.UnixMicro())
	writeInt16Field(&preimage, item.MatchContractVersion)
	writeOptionalInt64(&preimage, item.AllocationSequence)
	writeOptionalText(&preimage, item.EligibilityClass)
	return append([]byte(nil), preimage.Bytes()...)
}

func publicTransactionJSONView(item PublicTransactionItem) PublicTransactionJSONView {
	var sequence *string
	if item.AllocationSequence.Valid {
		value := strconv.FormatInt(item.AllocationSequence.Value, 10)
		sequence = &value
	}
	var eligibility *string
	if item.EligibilityClass.Valid {
		value := item.EligibilityClass.Value
		eligibility = &value
	}
	return PublicTransactionJSONView{
		Network:                        item.Network,
		ChainID:                        item.ChainID,
		Asset:                          item.Asset,
		TokenStandard:                  item.TokenStandard,
		TokenContract:                  item.TokenContract,
		AssetDecimals:                  item.AssetDecimals,
		ToAddress:                      item.ToAddress,
		TransactionStatus:              item.TransactionStatus,
		ConfirmationStatus:             item.ConfirmationStatus,
		FinalityStatus:                 item.FinalityStatus,
		FinalityPolicy:                 item.FinalityPolicy,
		IndependentFinalitySourceCount: item.IndependentFinalitySourceCount,
		TxID:                           item.TxID,
		EventIndex:                     item.EventIndex,
		Amount:                         item.Amount,
		AmountAtomic:                   item.AmountAtomic,
		BlockNumber:                    strconv.FormatInt(item.BlockNumber, 10),
		BlockHash:                      item.BlockHash,
		BlockTimestamp:                 item.BlockTimestamp.Format(publicTransactionTimestampLayout),
		ConfirmedAt:                    item.ConfirmedAt.Format(publicTransactionTimestampLayout),
		MatchContractVersion:           item.MatchContractVersion,
		AllocationSequence:             sequence,
		EligibilityClass:               eligibility,
	}
}

func clonePublicTransactionJSONView(view PublicTransactionJSONView) PublicTransactionJSONView {
	cloned := view
	if view.AllocationSequence != nil {
		value := *view.AllocationSequence
		cloned.AllocationSequence = &value
	}
	if view.EligibilityClass != nil {
		value := *view.EligibilityClass
		cloned.EligibilityClass = &value
	}
	return cloned
}

func renderPublicUSDTAmount(amount *big.Int) string {
	divisor := big.NewInt(1_000_000)
	whole, remainder := new(big.Int), new(big.Int)
	whole.QuoRem(amount, divisor, remainder)
	if remainder.Sign() == 0 {
		return whole.String()
	}
	fraction := strconv.FormatInt(remainder.Int64(), 10)
	fraction = strings.Repeat("0", 6-len(fraction)) + fraction
	return whole.String() + "." + strings.TrimRight(fraction, "0")
}

func validCanonicalPrefixedULID(value, prefix string) bool {
	if len(value) != len(prefix)+26 || !strings.HasPrefix(value, prefix) {
		return false
	}
	first := value[len(prefix)]
	if first < '0' || first > '7' {
		return false
	}
	for index := len(prefix); index < len(value); index++ {
		if !isCrockfordUpper(value[index]) {
			return false
		}
	}
	return true
}

func validPublicBlockTimestamp(value time.Time) bool {
	utc := value.UTC()
	return !value.IsZero() && utc.Year() >= 1970 && utc.Year() <= 9999 &&
		utc.After(time.Unix(0, 0)) && utc.Nanosecond()%1_000_000 == 0
}

func validPublicConfirmedAt(value time.Time) bool {
	utc := value.UTC()
	return !value.IsZero() && utc.Year() >= 1970 && utc.Year() <= 9999 &&
		utc.After(time.Unix(0, 0)) && utc.Nanosecond()%1_000 == 0
}

func officialPublicUSDTContractRaw() PublicTRONAddress {
	return PublicTRONAddress{
		0x41, 0xa6, 0x14, 0xf8, 0x03, 0xb6, 0xfd,
		0x78, 0x09, 0x86, 0xa4, 0x2c, 0x78, 0xec,
		0x9c, 0x7f, 0x77, 0xe6, 0xde, 0xd1, 0x3c,
	}
}

func validPublicPaymentAddress(text string, raw PublicTRONAddress, official PublicTRONAddress) bool {
	if !validPublicTRONTextRaw(text, raw) || raw == official {
		return false
	}
	var accountBytes byte
	for _, value := range raw[1:] {
		accountBytes |= value
	}
	return accountBytes != 0
}

func validPublicTRONTextRaw(text string, raw PublicTRONAddress) bool {
	decoded, ok := decodePublicTRONAddress(text)
	if !ok || decoded != raw {
		return false
	}
	encoded, ok := encodePublicTRONAddress(raw)
	return ok && encoded == text
}

func decodePublicTRONAddress(address string) (PublicTRONAddress, bool) {
	var payload PublicTRONAddress
	if len(address) != publicTRONAddressTextLength {
		return payload, false
	}

	var decoded [publicTRONBase58CheckLength]byte
	for index := 0; index < len(address); index++ {
		digit := strings.IndexByte(publicTRONBase58Alphabet, address[index])
		if digit < 0 {
			return payload, false
		}
		carry := digit
		for output := len(decoded) - 1; output >= 0; output-- {
			carry += int(decoded[output]) * 58
			decoded[output] = byte(carry)
			carry >>= 8
		}
		if carry != 0 {
			wipePublicBytes(decoded[:])
			return payload, false
		}
	}
	if decoded[0] != publicTRONMainnetPrefix {
		wipePublicBytes(decoded[:])
		return payload, false
	}

	first := sha256.Sum256(decoded[:publicTRONAddressPayloadLength])
	second := sha256.Sum256(first[:])
	checksumValid := subtle.ConstantTimeCompare(
		decoded[publicTRONAddressPayloadLength:],
		second[:publicTRONBase58CheckLength-publicTRONAddressPayloadLength],
	) == 1
	wipePublicBytes(first[:])
	wipePublicBytes(second[:])
	if !checksumValid {
		wipePublicBytes(decoded[:])
		return payload, false
	}
	copy(payload[:], decoded[:publicTRONAddressPayloadLength])
	wipePublicBytes(decoded[:])
	return payload, true
}

func encodePublicTRONAddress(payload PublicTRONAddress) (string, bool) {
	if payload[0] != publicTRONMainnetPrefix {
		return "", false
	}

	var checked [publicTRONBase58CheckLength]byte
	copy(checked[:publicTRONAddressPayloadLength], payload[:])
	first := sha256.Sum256(payload[:])
	second := sha256.Sum256(first[:])
	copy(
		checked[publicTRONAddressPayloadLength:],
		second[:publicTRONBase58CheckLength-publicTRONAddressPayloadLength],
	)
	wipePublicBytes(first[:])
	wipePublicBytes(second[:])

	var reversed [publicTRONAddressTextLength + 1]byte
	reversedLength := 0
	firstNonzero := 0
	for firstNonzero < len(checked) {
		remainder := 0
		for index := firstNonzero; index < len(checked); index++ {
			accumulator := remainder*256 + int(checked[index])
			checked[index] = byte(accumulator / 58)
			remainder = accumulator % 58
		}
		if reversedLength >= len(reversed) {
			wipePublicBytes(checked[:])
			wipePublicBytes(reversed[:])
			return "", false
		}
		reversed[reversedLength] = publicTRONBase58Alphabet[remainder]
		reversedLength++
		for firstNonzero < len(checked) && checked[firstNonzero] == 0 {
			firstNonzero++
		}
	}
	wipePublicBytes(checked[:])

	if reversedLength != publicTRONAddressTextLength {
		wipePublicBytes(reversed[:])
		return "", false
	}
	var encoded [publicTRONAddressTextLength]byte
	for index := range encoded {
		encoded[index] = reversed[reversedLength-1-index]
	}
	wipePublicBytes(reversed[:])
	result := string(encoded[:])
	decoded, ok := decodePublicTRONAddress(result)
	if !ok || decoded != payload {
		wipePublicBytes(encoded[:])
		return "", false
	}
	wipePublicBytes(encoded[:])
	return result, true
}

func wipePublicBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
