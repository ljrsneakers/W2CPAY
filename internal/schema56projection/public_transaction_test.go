package schema56projection

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	publicFixturePaymentID = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	publicFixtureInvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	publicFixtureAddress   = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
)

func TestPublicTransactionJSONViewExactContract(t *testing.T) {
	typeOfView := reflect.TypeOf(PublicTransactionJSONView{})
	expectedKeys := []string{
		"network",
		"chain_id",
		"asset",
		"token_standard",
		"token_contract",
		"asset_decimals",
		"to_address",
		"transaction_status",
		"confirmation_status",
		"finality_status",
		"finality_policy",
		"independent_finality_source_count",
		"txid",
		"event_index",
		"amount",
		"amount_atomic",
		"block_number",
		"block_hash",
		"block_timestamp",
		"confirmed_at",
		"match_contract_version",
		"allocation_sequence",
		"eligibility_class",
	}
	if typeOfView.NumField() != len(expectedKeys) {
		t.Fatalf("PublicTransactionJSONView field count = %d, want %d", typeOfView.NumField(), len(expectedKeys))
	}
	for index, expected := range expectedKeys {
		if got := typeOfView.Field(index).Tag.Get("json"); got != expected {
			t.Fatalf("field %d JSON tag = %q, want %q", index, got, expected)
		}
	}

	encoded, err := EncodePublicTransactionItem(validPublicTransactionFixture())
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(valid) error = %v", err)
	}
	view := encoded.JSONView()
	if view.BlockNumber != "12345678" || view.Amount != "130.0007" ||
		view.AmountAtomic != "130000700" || view.BlockTimestamp != "2026-07-28T15:19:40.123000Z" ||
		view.ConfirmedAt != "2026-07-28T15:19:40.456789Z" ||
		view.AllocationSequence == nil || *view.AllocationSequence != "7" ||
		view.EligibilityClass == nil || *view.EligibilityClass != "IN_WINDOW" {
		t.Fatalf("unexpected V2 JSON view: %+v", view)
	}

	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("json.Marshal(view) error = %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("json.Unmarshal(view) error = %v", err)
	}
	if len(keys) != 23 {
		t.Fatalf("serialized key count = %d, want 23: %s", len(keys), raw)
	}
	for _, key := range expectedKeys {
		if _, exists := keys[key]; !exists {
			t.Fatalf("serialized view missing key %q: %s", key, raw)
		}
	}
	for _, numberKey := range []string{
		"asset_decimals", "independent_finality_source_count", "event_index", "match_contract_version",
	} {
		if bytes.HasPrefix(keys[numberKey], []byte{'"'}) {
			t.Fatalf("%s serialized as a JSON string: %s", numberKey, keys[numberKey])
		}
	}
	for _, stringKey := range []string{"amount", "amount_atomic", "block_number", "allocation_sequence"} {
		if !bytes.HasPrefix(keys[stringKey], []byte{'"'}) {
			t.Fatalf("%s did not serialize as a JSON string: %s", stringKey, keys[stringKey])
		}
	}

	// JSONView must not leak the encoding's retained pointers.
	*view.AllocationSequence = "999"
	*view.EligibilityClass = "LATE"
	second := encoded.JSONView()
	if *second.AllocationSequence != "7" || *second.EligibilityClass != "IN_WINDOW" {
		t.Fatalf("JSONView returned aliased pointers: %+v", second)
	}

	v1 := validPublicTransactionFixture()
	v1.MatchContractVersion = 1
	v1.AllocationSequence = OptionalInt64{}
	v1.EligibilityClass = OptionalText{}
	v1Encoding, err := EncodePublicTransactionItem(v1)
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(V1) error = %v", err)
	}
	v1View := v1Encoding.JSONView()
	if v1View.AllocationSequence != nil || v1View.EligibilityClass != nil {
		t.Fatalf("V1 nullable topology = %+v", v1View)
	}
	v1JSON, err := json.Marshal(v1View)
	if err != nil {
		t.Fatalf("json.Marshal(V1 view) error = %v", err)
	}
	if !bytes.Contains(v1JSON, []byte(`"allocation_sequence":null`)) ||
		!bytes.Contains(v1JSON, []byte(`"eligibility_class":null`)) {
		t.Fatalf("V1 null keys absent: %s", v1JSON)
	}
}

func TestPublicTransactionItemExactPreimageAndGolden(t *testing.T) {
	item := validPublicTransactionFixture()
	encoded, err := EncodePublicTransactionItem(item)
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(valid) error = %v", err)
	}
	fields := splitPublicLengthPrefixedFields(t, encoded.Preimage)
	if len(fields) != 28 {
		t.Fatalf("preimage field count = %d, want 28", len(fields))
	}
	assertPublicField(t, fields, 0, []byte(publicTransactionItemDomainV1))
	assertPublicField(t, fields, 1, []byte(item.PaymentID))
	assertPublicField(t, fields, 2, []byte(item.InvoiceNo))
	assertPublicField(t, fields, 7, publicInt16(item.AssetDecimals))
	assertPublicField(t, fields, 9, item.TokenContractCanonical[:])
	assertPublicField(t, fields, 11, item.ToAddressCanonical[:])
	assertPublicField(t, fields, 16, publicInt16(item.IndependentFinalitySourceCount))
	assertPublicField(t, fields, 17, mustPublicHex(t, item.TxID))
	assertPublicField(t, fields, 18, publicInt32(item.EventIndex))
	assertPublicField(t, fields, 19, []byte(item.Amount))
	assertPublicField(t, fields, 20, []byte(item.AmountAtomic))
	assertPublicField(t, fields, 21, publicInt64(item.BlockNumber))
	assertPublicField(t, fields, 22, mustPublicHex(t, item.BlockHash))
	assertPublicField(t, fields, 23, publicInt64(item.BlockTimestamp.UnixMicro()))
	assertPublicField(t, fields, 24, publicInt64(item.ConfirmedAt.UnixMicro()))
	assertPublicField(t, fields, 25, publicInt16(item.MatchContractVersion))
	assertPublicField(t, fields, 26, publicInt64(item.AllocationSequence.Value))
	assertPublicField(t, fields, 27, []byte(item.EligibilityClass.Value))

	const expectedLength = 511
	const expectedSHA256 = "93e877254f0d3b3aba48736eeca7d9f6ccad657890aa779d3ea2e36b41c13e7f"
	if len(encoded.Preimage) != expectedLength || hex.EncodeToString(encoded.Digest[:]) != expectedSHA256 {
		t.Fatalf(
			"item golden: len=%d sha256=%s",
			len(encoded.Preimage),
			hex.EncodeToString(encoded.Digest[:]),
		)
	}
}

func TestPublicTransactionItemRejectsTransplantAndInvalidIDs(t *testing.T) {
	base := validPublicTransactionFixture()
	baseEncoding, err := EncodePublicTransactionItem(base)
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(base) error = %v", err)
	}

	paymentTransplant := base
	paymentTransplant.PaymentID = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAX"
	paymentEncoding, err := EncodePublicTransactionItem(paymentTransplant)
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(payment transplant) error = %v", err)
	}
	if paymentEncoding.Digest == baseEncoding.Digest {
		t.Fatal("payment_id transplant did not change the item digest")
	}

	invoiceTransplant := base
	invoiceTransplant.InvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAY"
	invoiceEncoding, err := EncodePublicTransactionItem(invoiceTransplant)
	if err != nil {
		t.Fatalf("EncodePublicTransactionItem(invoice transplant) error = %v", err)
	}
	if invoiceEncoding.Digest == baseEncoding.Digest {
		t.Fatal("invoice_no transplant did not change the item digest")
	}

	invalidIDs := []string{
		"pi_81ARZ3NDEKTSV4RRFFQ69G5FAV", // first ULID character exceeds 128-bit range
		"pi_01ARZ3NDEKTSV4RRFFQ69G5FAI", // I is not Crockford Base32
		"pi_01arz3ndektsv4rrffq69g5fav", // lowercase is not canonical
		"pi_01ARZ3NDEKTSV4RRFFQ69G5FA",  // short
	}
	for _, value := range invalidIDs {
		candidate := base
		candidate.PaymentID = value
		requireInvalidPublicItem(t, candidate, "invalid payment ID "+value)
	}
	candidate := base
	candidate.InvoiceNo = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	requireInvalidPublicItem(t, candidate, "wrong Invoice prefix")
}

func TestPublicTransactionTRONAddressValidation(t *testing.T) {
	official := officialPublicUSDTContractRaw()
	if got := hex.EncodeToString(official[:]); got != "41a614f803b6fd780986a42c78ec9c7f77e6ded13c" {
		t.Fatalf("official raw21 = %s", got)
	}
	decodedOfficial, ok := decodePublicTRONAddress(publicTransactionTokenContract)
	if !ok || decodedOfficial != official {
		t.Fatalf("official contract decode = %x, %v", decodedOfficial, ok)
	}
	encodedOfficial, ok := encodePublicTRONAddress(official)
	if !ok || encodedOfficial != publicTransactionTokenContract {
		t.Fatalf("official contract encode = %q, %v", encodedOfficial, ok)
	}

	destination, ok := decodePublicTRONAddress(publicFixtureAddress)
	if !ok {
		t.Fatal("fixture destination did not decode")
	}
	if got := hex.EncodeToString(destination[:]); got != "4174472e7d35395a6b5add427eecb7f4b62ad2b071" {
		t.Fatalf("destination raw21 = %s", got)
	}
	encodedDestination, ok := encodePublicTRONAddress(destination)
	if !ok || encodedDestination != publicFixtureAddress {
		t.Fatalf("destination round trip = %q, %v", encodedDestination, ok)
	}

	base := validPublicTransactionFixture()
	tests := map[string]func(*PublicTransactionItem){
		"destination bad checksum": func(value *PublicTransactionItem) {
			value.ToAddress = value.ToAddress[:len(value.ToAddress)-1] + "u"
		},
		"destination raw mismatch": func(value *PublicTransactionItem) {
			value.ToAddressCanonical[20] ^= 1
		},
		"contract text mutation": func(value *PublicTransactionItem) {
			value.TokenContract = publicFixtureAddress
		},
		"contract raw mutation": func(value *PublicTransactionItem) {
			value.TokenContractCanonical[20] ^= 1
		},
		"wrong raw network": func(value *PublicTransactionItem) {
			value.ToAddressCanonical[0] = 0
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			requireInvalidPublicItem(t, candidate, name)
		})
	}

	zeroAddress := base
	zeroAddress.ToAddress = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
	zeroAddress.ToAddressCanonical = mustPublicAddress(t, zeroAddress.ToAddress)
	requireInvalidPublicItem(t, zeroAddress, "zero account destination")

	contractDestination := base
	contractDestination.ToAddress = publicTransactionTokenContract
	contractDestination.ToAddressCanonical = official
	requireInvalidPublicItem(t, contractDestination, "contract destination")
}

func TestPublicTransactionAtomicAmountBoundariesAndUniqueDisplay(t *testing.T) {
	validAmounts := map[string]string{
		"1":         "0.000001",
		"1000000":   "1",
		"130000700": "130.0007",
		"115792089237316195423570985008687907853269984665640564039457584007913129639935": "115792089237316195423570985008687907853269984665640564039457584007913129.639935",
	}
	for atomic, display := range validAmounts {
		t.Run(atomic, func(t *testing.T) {
			candidate := validPublicTransactionFixture()
			candidate.AmountAtomic = atomic
			candidate.Amount = display
			if _, err := EncodePublicTransactionItem(candidate); err != nil {
				t.Fatalf("EncodePublicTransactionItem(%s -> %s) error = %v", atomic, display, err)
			}
		})
	}

	invalid := []struct {
		atomic  string
		display string
	}{
		{"115792089237316195423570985008687907853269984665640564039457584007913129639936",
			"115792089237316195423570985008687907853269984665640564039457584007913129.639936"},
		{"0", "0"},
		{"0130000700", "130.0007"},
		{"+130000700", "130.0007"},
		{"130000700.0", "130.0007"},
		{"130000700", "130.000700"},
		{"130000700", "0130.0007"},
		{"130000700", "130.00070"},
		{"1000000", "1.0"},
	}
	for _, test := range invalid {
		name := test.atomic + "_as_" + test.display
		t.Run(name, func(t *testing.T) {
			candidate := validPublicTransactionFixture()
			candidate.AmountAtomic = test.atomic
			candidate.Amount = test.display
			requireInvalidPublicItem(t, candidate, name)
		})
	}
}

func TestPublicTransactionBlockAndTimeBoundaries(t *testing.T) {
	base := validPublicTransactionFixture()

	mismatch := base
	mismatch.BlockNumber++
	requireInvalidPublicItem(t, mismatch, "block number/hash mismatch")

	uppercaseHash := base
	uppercaseHash.BlockHash = strings.ToUpper(uppercaseHash.BlockHash)
	requireInvalidPublicItem(t, uppercaseHash, "uppercase block hash")

	zeroTxID := base
	zeroTxID.TxID = strings.Repeat("0", 64)
	requireInvalidPublicItem(t, zeroTxID, "zero txid")

	uppercaseTxID := base
	uppercaseTxID.TxID = strings.ToUpper(uppercaseTxID.TxID)
	requireInvalidPublicItem(t, uppercaseTxID, "uppercase txid")

	epochBlock := base
	epochBlock.BlockTimestamp = time.Unix(0, 0).UTC()
	epochBlock.ConfirmedAt = time.Unix(0, 1_000).UTC()
	requireInvalidPublicItem(t, epochBlock, "epoch block time")

	nonMillisecondBlock := base
	nonMillisecondBlock.BlockTimestamp = base.BlockTimestamp.Add(time.Microsecond)
	requireInvalidPublicItem(t, nonMillisecondBlock, "non-millisecond block time")

	nonMicrosecondConfirmation := base
	nonMicrosecondConfirmation.ConfirmedAt = base.ConfirmedAt.Add(time.Nanosecond)
	requireInvalidPublicItem(t, nonMicrosecondConfirmation, "non-microsecond confirmed_at")

	beforeBlock := base
	beforeBlock.ConfirmedAt = base.BlockTimestamp.Add(-time.Microsecond)
	requireInvalidPublicItem(t, beforeBlock, "confirmed_at before block time")

	boundary := base
	boundary.BlockTimestamp = time.Unix(0, int64(time.Millisecond)).UTC()
	boundary.ConfirmedAt = boundary.BlockTimestamp
	if _, err := EncodePublicTransactionItem(boundary); err != nil {
		t.Fatalf("first post-epoch millisecond rejected: %v", err)
	}

	// Non-UTC inputs are normalized to the exact UTC wire representation.
	zone := time.FixedZone("fixture", 8*60*60)
	nonUTC := base
	nonUTC.BlockTimestamp = time.Date(2026, 7, 28, 23, 19, 40, 123_000_000, zone)
	nonUTC.ConfirmedAt = time.Date(2026, 7, 28, 23, 19, 40, 456_789_000, zone)
	encoded, err := EncodePublicTransactionItem(nonUTC)
	if err != nil {
		t.Fatalf("non-UTC equivalent timestamps rejected: %v", err)
	}
	view := encoded.JSONView()
	if view.BlockTimestamp != "2026-07-28T15:19:40.123000Z" ||
		view.ConfirmedAt != "2026-07-28T15:19:40.456789Z" {
		t.Fatalf("timestamps were not normalized to UTC: %+v", view)
	}

	beyondUTCYear := base
	negativeOffset := time.FixedZone("edge", -14*60*60)
	beyondUTCYear.BlockTimestamp = time.Date(9999, 12, 31, 23, 0, 0, 0, negativeOffset)
	beyondUTCYear.ConfirmedAt = beyondUTCYear.BlockTimestamp
	requireInvalidPublicItem(t, beyondUTCYear, "local year 9999 normalizing to UTC year 10000")
}

func TestPublicTransactionFixedTopologyRejectsMutations(t *testing.T) {
	base := validPublicTransactionFixture()
	tests := map[string]func(*PublicTransactionItem){
		"network":                 func(value *PublicTransactionItem) { value.Network = "ETHEREUM" },
		"chain":                   func(value *PublicTransactionItem) { value.ChainID = "nile" },
		"asset":                   func(value *PublicTransactionItem) { value.Asset = "USDC" },
		"standard":                func(value *PublicTransactionItem) { value.TokenStandard = "ERC20" },
		"decimals":                func(value *PublicTransactionItem) { value.AssetDecimals = 18 },
		"transaction status":      func(value *PublicTransactionItem) { value.TransactionStatus = "FAILED" },
		"confirmation status":     func(value *PublicTransactionItem) { value.ConfirmationStatus = "SOLIDIFIED" },
		"finality status":         func(value *PublicTransactionItem) { value.FinalityStatus = "PENDING" },
		"finality policy":         func(value *PublicTransactionItem) { value.FinalityPolicy = "CONFIRMATIONS" },
		"one independent source":  func(value *PublicTransactionItem) { value.IndependentFinalitySourceCount = 1 },
		"six independent sources": func(value *PublicTransactionItem) { value.IndependentFinalitySourceCount = 6 },
		"negative event":          func(value *PublicTransactionItem) { value.EventIndex = -1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			requireInvalidPublicItem(t, candidate, name)
		})
	}

	maximumEvent := base
	maximumEvent.EventIndex = int32(2_147_483_647)
	if _, err := EncodePublicTransactionItem(maximumEvent); err != nil {
		t.Fatalf("maximum event_index rejected: %v", err)
	}
}

func TestPublicTransactionV1V2NullableTopology(t *testing.T) {
	base := validPublicTransactionFixture()
	for _, eligibility := range []string{"IN_WINDOW", "LATE", "POST_PAID", "POST_CANCELLED"} {
		t.Run("V2_"+eligibility, func(t *testing.T) {
			candidate := base
			candidate.EligibilityClass.Value = eligibility
			if _, err := EncodePublicTransactionItem(candidate); err != nil {
				t.Fatalf("valid V2 eligibility rejected: %v", err)
			}
		})
	}

	invalidV2 := []PublicTransactionItem{base, base, base, base}
	invalidV2[0].AllocationSequence = OptionalInt64{}
	invalidV2[1].AllocationSequence.Value = 0
	invalidV2[2].EligibilityClass = OptionalText{}
	invalidV2[3].EligibilityClass.Value = "UNKNOWN"
	for index, candidate := range invalidV2 {
		requireInvalidPublicItem(t, candidate, "invalid V2 topology "+string(rune('0'+index)))
	}

	v1 := base
	v1.MatchContractVersion = 1
	v1.AllocationSequence = OptionalInt64{}
	v1.EligibilityClass = OptionalText{}
	if _, err := EncodePublicTransactionItem(v1); err != nil {
		t.Fatalf("valid V1 topology rejected: %v", err)
	}

	v1Sequence := v1
	v1Sequence.AllocationSequence = OptionalInt64{Value: 1, Valid: true}
	requireInvalidPublicItem(t, v1Sequence, "V1 sequence")
	v1Eligibility := v1
	v1Eligibility.EligibilityClass = OptionalText{Value: "IN_WINDOW", Valid: true}
	requireInvalidPublicItem(t, v1Eligibility, "V1 eligibility")
	v1HiddenSequence := v1
	v1HiddenSequence.AllocationSequence.Value = 1
	requireInvalidPublicItem(t, v1HiddenSequence, "V1 hidden sequence")
	v1HiddenEligibility := v1
	v1HiddenEligibility.EligibilityClass.Value = "IN_WINDOW"
	requireInvalidPublicItem(t, v1HiddenEligibility, "V1 hidden eligibility")

	unknownVersion := base
	unknownVersion.MatchContractVersion = 3
	requireInvalidPublicItem(t, unknownVersion, "unknown match version")
}

func TestPublicTransactionSetCanonicalSortDuplicateAndTransplant(t *testing.T) {
	itemA := validPublicTransactionFixture()
	itemA.TxID = strings.Repeat("22", 32)
	itemA.EventIndex = 1
	itemB := validPublicTransactionFixture()
	itemB.TxID = strings.Repeat("11", 32)
	itemB.EventIndex = 2
	itemC := validPublicTransactionFixture()
	itemC.TxID = strings.Repeat("11", 32)
	itemC.EventIndex = 1

	input := []PublicTransactionItem{itemA, itemB, itemC}
	before := append([]PublicTransactionItem(nil), input...)
	set := PublicTransactionSet{
		PaymentID:      publicFixturePaymentID,
		InvoiceNo:      publicFixtureInvoiceNo,
		InvoiceVersion: 42,
		Scope:          PublicTransactionScopeComplete,
		Items:          input,
	}
	encoded, err := EncodePublicTransactionSet(set)
	if err != nil {
		t.Fatalf("EncodePublicTransactionSet(valid) error = %v", err)
	}
	if !reflect.DeepEqual(input, before) {
		t.Fatal("EncodePublicTransactionSet mutated the caller's item order")
	}
	if got := []int32{
		encoded.SortedItems[0].EventIndex,
		encoded.SortedItems[1].EventIndex,
		encoded.SortedItems[2].EventIndex,
	}; !reflect.DeepEqual(got, []int32{1, 2, 1}) ||
		encoded.SortedItems[0].TxID != itemC.TxID ||
		encoded.SortedItems[1].TxID != itemB.TxID ||
		encoded.SortedItems[2].TxID != itemA.TxID {
		t.Fatalf("unexpected canonical order: %+v", encoded.SortedItems)
	}

	permuted := set
	permuted.Items = []PublicTransactionItem{itemB, itemC, itemA}
	permutedEncoding, err := EncodePublicTransactionSet(permuted)
	if err != nil {
		t.Fatalf("EncodePublicTransactionSet(permuted) error = %v", err)
	}
	if permutedEncoding.Digest != encoded.Digest || !bytes.Equal(permutedEncoding.Preimage, encoded.Preimage) {
		t.Fatal("set root changed when input membership order changed")
	}

	delta := set
	delta.Scope = PublicTransactionScopeDelta
	deltaEncoding, err := EncodePublicTransactionSet(delta)
	if err != nil {
		t.Fatalf("EncodePublicTransactionSet(delta) error = %v", err)
	}
	if deltaEncoding.Digest == encoded.Digest {
		t.Fatal("COMPLETE and DELTA roots were substitutable")
	}

	duplicate := set
	duplicate.Items = []PublicTransactionItem{itemA, itemA}
	requireInvalidPublicSet(t, duplicate, "duplicate canonical event")

	differentEventIndex := itemA
	differentEventIndex.EventIndex++
	distinctEvents := set
	distinctEvents.Items = []PublicTransactionItem{itemA, differentEventIndex}
	if _, err := EncodePublicTransactionSet(distinctEvents); err != nil {
		t.Fatalf("same txid with different event_index rejected: %v", err)
	}

	transplant := set
	transplant.Items = append([]PublicTransactionItem(nil), set.Items...)
	transplant.Items[0].InvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAX"
	requireInvalidPublicSet(t, transplant, "cross-Invoice item transplant")
	transplant = set
	transplant.Items = append([]PublicTransactionItem(nil), set.Items...)
	transplant.Items[0].PaymentID = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAX"
	requireInvalidPublicSet(t, transplant, "cross-payment item transplant")
}

func TestPublicTransactionSetBoundsNullTopologyAndGolden(t *testing.T) {
	item := validPublicTransactionFixture()
	set := PublicTransactionSet{
		PaymentID:      publicFixturePaymentID,
		InvoiceNo:      publicFixtureInvoiceNo,
		InvoiceVersion: publicTransactionMaxSafeVersion,
		Scope:          PublicTransactionScopeDelta,
		Items:          []PublicTransactionItem{item},
	}
	encoded, err := EncodePublicTransactionSet(set)
	if err != nil {
		t.Fatalf("maximum safe Invoice version rejected: %v", err)
	}
	fields := splitPublicLengthPrefixedFields(t, encoded.Preimage)
	if len(fields) != 7 {
		t.Fatalf("set preimage field count = %d, want 7", len(fields))
	}
	assertPublicField(t, fields, 0, []byte(publicTransactionSetDomainV1))
	assertPublicField(t, fields, 1, []byte(set.PaymentID))
	assertPublicField(t, fields, 2, []byte(set.InvoiceNo))
	assertPublicField(t, fields, 3, publicInt64(set.InvoiceVersion))
	assertPublicField(t, fields, 4, []byte(PublicTransactionScopeDelta))
	assertPublicField(t, fields, 5, publicInt32(1))
	assertPublicField(t, fields, 6, encoded.ItemDigests[0][:])

	const expectedLength = 178
	const expectedSHA256 = "6204317dffd2a62120b939975a632715376fb73cf6766a83912208fdcc6d463d"
	if len(encoded.Preimage) != expectedLength || hex.EncodeToString(encoded.Digest[:]) != expectedSHA256 {
		t.Fatalf(
			"set golden: len=%d sha256=%s",
			len(encoded.Preimage),
			hex.EncodeToString(encoded.Digest[:]),
		)
	}

	views := encoded.JSONViews()
	if len(views) != 1 || views[0].AllocationSequence == nil {
		t.Fatalf("set JSON views = %+v", views)
	}
	*views[0].AllocationSequence = "999"
	if next := encoded.JSONViews(); *next[0].AllocationSequence != "7" {
		t.Fatalf("JSONViews returned aliased pointers: %+v", next)
	}

	overSafe := set
	overSafe.InvoiceVersion = publicTransactionMaxSafeVersion + 1
	requireInvalidPublicSet(t, overSafe, "Invoice version above JSON-safe maximum")
	zeroVersion := set
	zeroVersion.InvoiceVersion = 0
	requireInvalidPublicSet(t, zeroVersion, "zero Invoice version")
	badScope := set
	badScope.Scope = PublicTransactionSetScope("complete")
	requireInvalidPublicSet(t, badScope, "non-canonical scope")

	emptyDelta := set
	emptyDelta.Items = nil
	requireInvalidPublicSet(t, emptyDelta, "empty DELTA")
	emptyComplete := emptyDelta
	emptyComplete.Scope = PublicTransactionScopeComplete
	emptyEncoding, err := EncodePublicTransactionSet(emptyComplete)
	if err != nil {
		t.Fatalf("empty COMPLETE rejected: %v", err)
	}
	if len(emptyEncoding.SortedItems) != 0 || len(emptyEncoding.ItemDigests) != 0 ||
		len(emptyEncoding.JSONViews()) != 0 {
		t.Fatalf("empty COMPLETE retained members: %+v", emptyEncoding)
	}
}

func validPublicTransactionFixture() PublicTransactionItem {
	const blockNumber = int64(12_345_678)
	var blockHash [32]byte
	binary.BigEndian.PutUint64(blockHash[:8], uint64(blockNumber))
	for index := 8; index < len(blockHash); index++ {
		blockHash[index] = byte(index)
	}
	return PublicTransactionItem{
		PaymentID:                      publicFixturePaymentID,
		InvoiceNo:                      publicFixtureInvoiceNo,
		Network:                        publicTransactionNetwork,
		ChainID:                        publicTransactionChainID,
		Asset:                          publicTransactionAsset,
		TokenStandard:                  publicTransactionTokenStandard,
		TokenContract:                  publicTransactionTokenContract,
		TokenContractCanonical:         officialPublicUSDTContractRaw(),
		AssetDecimals:                  publicTransactionAssetDecimals,
		ToAddress:                      publicFixtureAddress,
		ToAddressCanonical:             mustPublicAddressValue(publicFixtureAddress),
		TransactionStatus:              publicTransactionStatus,
		ConfirmationStatus:             publicTransactionConfirmation,
		FinalityStatus:                 publicTransactionFinality,
		FinalityPolicy:                 publicTransactionFinalityPolicy,
		IndependentFinalitySourceCount: 2,
		TxID:                           strings.Repeat("ab", 32),
		EventIndex:                     3,
		Amount:                         "130.0007",
		AmountAtomic:                   "130000700",
		BlockNumber:                    blockNumber,
		BlockHash:                      hex.EncodeToString(blockHash[:]),
		BlockTimestamp:                 time.Date(2026, 7, 28, 15, 19, 40, 123_000_000, time.UTC),
		ConfirmedAt:                    time.Date(2026, 7, 28, 15, 19, 40, 456_789_000, time.UTC),
		MatchContractVersion:           2,
		AllocationSequence:             OptionalInt64{Value: 7, Valid: true},
		EligibilityClass:               OptionalText{Value: "IN_WINDOW", Valid: true},
	}
}

func mustPublicAddressValue(text string) PublicTRONAddress {
	value, ok := decodePublicTRONAddress(text)
	if !ok {
		panic("invalid fixed public TRON fixture")
	}
	return value
}

func mustPublicAddress(t *testing.T, text string) PublicTRONAddress {
	t.Helper()
	value, ok := decodePublicTRONAddress(text)
	if !ok {
		t.Fatalf("decodePublicTRONAddress(%q) failed", text)
	}
	return value
}

func requireInvalidPublicItem(t *testing.T, item PublicTransactionItem, context string) {
	t.Helper()
	if _, err := EncodePublicTransactionItem(item); err != ErrInvalidProjection {
		t.Fatalf("%s: error = %v, want ErrInvalidProjection", context, err)
	}
}

func requireInvalidPublicSet(t *testing.T, set PublicTransactionSet, context string) {
	t.Helper()
	if _, err := EncodePublicTransactionSet(set); err != ErrInvalidProjection {
		t.Fatalf("%s: error = %v, want ErrInvalidProjection", context, err)
	}
}

func splitPublicLengthPrefixedFields(t *testing.T, preimage []byte) [][]byte {
	t.Helper()
	var fields [][]byte
	for len(preimage) > 0 {
		if len(preimage) < 4 {
			t.Fatalf("truncated length prefix after %d fields", len(fields))
		}
		length := binary.BigEndian.Uint32(preimage[:4])
		preimage = preimage[4:]
		if length == mathMaxUint32ForPublicTest || uint64(length) > uint64(len(preimage)) {
			t.Fatalf("invalid field length %d after %d fields", length, len(fields))
		}
		fields = append(fields, append([]byte(nil), preimage[:length]...))
		preimage = preimage[length:]
	}
	return fields
}

const mathMaxUint32ForPublicTest = ^uint32(0)

func assertPublicField(t *testing.T, fields [][]byte, index int, expected []byte) {
	t.Helper()
	if !bytes.Equal(fields[index], expected) {
		t.Fatalf("field %d = %x, want %x", index+1, fields[index], expected)
	}
}

func publicInt16(value int16) []byte {
	encoded := make([]byte, 2)
	binary.BigEndian.PutUint16(encoded, uint16(value))
	return encoded
}

func publicInt32(value int32) []byte {
	encoded := make([]byte, 4)
	binary.BigEndian.PutUint32(encoded, uint32(value))
	return encoded
}

func publicInt64(value int64) []byte {
	encoded := make([]byte, 8)
	binary.BigEndian.PutUint64(encoded, uint64(value))
	return encoded
}

func mustPublicHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q) error = %v", value, err)
	}
	return decoded
}
