package chainscanner

import (
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

func TestClaimValidateV1FailsClosedOnProviderContractDrift(
	t *testing.T,
) {
	secretRef := "vault://must-not-be-accepted"
	tests := map[string]func(*Claim){
		"scanner": func(value *Claim) {
			value.ScannerName = "TRON_USDT_MAINNET_V2"
		},
		"cursor identity": func(value *Claim) {
			value.CursorID = "not-a-uuid"
		},
		"lease generation": func(value *Claim) {
			value.LeaseGeneration = 0
		},
		"lease expiry": func(value *Claim) {
			value.LeaseExpiresAt = time.Time{}
		},
		"reversed window": func(value *Claim) {
			value.ScanThroughBlock = value.ScanFromBlock - 1
		},
		"oversized leased window": func(value *Claim) {
			value.ScanThroughBlock =
				value.ScanFromBlock + maxCommitBlocks
		},
		"next before leased window": func(value *Claim) {
			value.NextBlockNumber = value.ScanFromBlock - 1
		},
		"next after leased window": func(value *Claim) {
			value.NextBlockNumber = value.ScanThroughBlock + 1
		},
		"provider version": func(value *Claim) {
			value.ProviderConfigVersion = 0
		},
		"insecure endpoint": func(value *Claim) {
			value.EndpointURL = "http://api.trongrid.io"
		},
		"private endpoint": func(value *Claim) {
			value.EndpointURL = "https://127.0.0.1"
		},
		"endpoint path": func(value *Claim) {
			value.EndpointURL = "https://api.trongrid.io/wallet"
		},
		"endpoint query": func(value *Claim) {
			value.EndpointURL = "https://api.trongrid.io?key=value"
		},
		"redirects": func(value *Claim) {
			value.MaxRedirects = 1
		},
		"auth": func(value *Claim) {
			value.AuthScheme = "BEARER"
		},
		"credential reference": func(value *Claim) {
			value.CredentialSecretRef = &secretRef
		},
		"credential fingerprint": func(value *Claim) {
			value.CredentialFingerprint = []byte{1}
		},
		"wrong network": func(value *Claim) {
			value.ExpectedNetworkIdentity = "nile"
		},
		"response ceiling": func(value *Claim) {
			value.MaxResponseBytes = 2 << 20
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			claim := validScannerClaim(3)
			mutate(&claim)
			processLimit := 1 << 20
			if !errors.Is(
				claim.ValidateV1(processLimit),
				ErrInvalidContract,
			) {
				t.Fatalf("ValidateV1() accepted mutated claim: %+v", claim)
			}
		})
	}

	claim := validScannerClaim(3)
	if err := claim.ValidateV1(1 << 20); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
}

func TestBatchValidateV1RequiresCompleteContiguousHashChain(
	t *testing.T,
) {
	claim := validScannerClaim(3)
	batch := validScannerBatch(t, claim)
	if err := batch.ValidateV1(claim); err != nil {
		t.Fatalf("valid batch rejected: %v", err)
	}

	tests := map[string]struct {
		mutate func(*Batch)
		want   error
	}{
		"missing block": {
			mutate: func(value *Batch) {
				value.Blocks = value.Blocks[:len(value.Blocks)-1]
			},
			want: ErrInvalidContract,
		},
		"non-contiguous height": {
			mutate: func(value *Batch) {
				value.Blocks[1].Number++
			},
			want: ErrInvalidContract,
		},
		"incomplete block": {
			mutate: func(value *Batch) {
				value.Blocks[1].Complete = false
			},
			want: ErrInvalidContract,
		},
		"missing transaction count evidence": {
			mutate: func(value *Batch) {
				value.Blocks[1].TransactionCountResponseSHA256 =
					[32]byte{}
			},
			want: ErrInvalidContract,
		},
		"parent hash conflict": {
			mutate: func(value *Batch) {
				value.Blocks[1].ParentHash =
					scannerBlockHash(value.Blocks[0].Number, 0xee)
			},
			want: ErrDiscoveryConflict,
		},
		"duplicate event key across blocks": {
			mutate: func(value *Batch) {
				value.Blocks[1].Transfers[0].TransactionID =
					value.Blocks[0].Transfers[0].TransactionID
				value.Blocks[1].Transfers[0].EventIndex =
					value.Blocks[0].Transfers[0].EventIndex
			},
			want: ErrInvalidContract,
		},
		"head below window": {
			mutate: func(value *Batch) {
				value.LatestHead = validScannerHead(
					value.ScanThroughBlock-1,
					0x71,
				)
			},
			want: ErrInvalidContract,
		},
		"solidified above latest": {
			mutate: func(value *Batch) {
				value.SolidifiedHead = validScannerHead(
					value.LatestHead.Number+1,
					0x72,
				)
			},
			want: ErrInvalidContract,
		},
		"solidified below window": {
			mutate: func(value *Batch) {
				value.SolidifiedHead = validScannerHead(
					value.ScanThroughBlock-1,
					0x73,
				)
			},
			want: ErrInvalidContract,
		},
		"solidified timestamp after latest": {
			mutate: func(value *Batch) {
				value.SolidifiedHead.Timestamp =
					value.LatestHead.Timestamp.Add(time.Millisecond)
			},
			want: ErrInvalidContract,
		},
		"descending block timestamps": {
			mutate: func(value *Batch) {
				value.Blocks[1].Timestamp =
					value.Blocks[0].Timestamp.Add(-time.Millisecond)
			},
			want: ErrInvalidContract,
		},
		"block timestamp after solidified head": {
			mutate: func(value *Batch) {
				value.Blocks[2].Timestamp =
					value.SolidifiedHead.Timestamp.Add(time.Millisecond)
			},
			want: ErrInvalidContract,
		},
		"wrong block network": {
			mutate: func(value *Batch) {
				value.Blocks[1].NetworkIdentity = "nile"
			},
			want: ErrInvalidContract,
		},
		"transfer exceeds transaction count": {
			mutate: func(value *Batch) {
				value.Blocks[1].TransactionCount = 0
			},
			want: ErrInvalidContract,
		},
		"non-canonical transfer amount": {
			mutate: func(value *Batch) {
				value.Blocks[1].Transfers[0].AmountAtomic = "01000000"
			},
			want: ErrInvalidContract,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			mutated := batch.clone()
			test.mutate(&mutated)
			if !errors.Is(mutated.ValidateV1(claim), test.want) {
				t.Fatalf(
					"ValidateV1() error = %v, want %v",
					mutated.ValidateV1(claim),
					test.want,
				)
			}
		})
	}
}

func TestHeadAndBlockTimestampsStayInsideDiscoveryEra(t *testing.T) {
	head := validScannerHead(100, 0x74)
	block := validScannerBlocks(t, 100, 1)[0]
	if !head.Valid() || !block.Valid() {
		t.Fatal("valid timestamp fixtures were rejected")
	}

	head.Timestamp = tronDiscoveryEraStart.Add(-time.Millisecond)
	if head.Valid() {
		t.Fatal("head before the anchored TRON discovery era was accepted")
	}
	head = validScannerHead(100, 0x75)
	head.Timestamp = head.Timestamp.Add(time.Nanosecond)
	if head.Valid() {
		t.Fatal("sub-millisecond head timestamp was accepted")
	}

	block.Timestamp = tronDiscoveryTimestampCeiling.Add(time.Millisecond)
	if block.Valid() {
		t.Fatal("block beyond the serializable timestamp ceiling was accepted")
	}
}

func TestSortAndFilterTransfersTracksDestinationAndCanonicalOrder(
	t *testing.T,
) {
	tracked := validScannerTarget(t, 0x01, 10)
	untracked := validScannerTarget(t, 0x02, 11)
	blocks := validScannerBlocks(t, 100, 1)
	blocks[0].Transfers = []Transfer{
		validScannerTransfer(t, 3, 2, 0x01, "3000000", "3.000000"),
		validScannerTransfer(t, 1, 7, 0x02, "9000000", "9.000000"),
		validScannerTransfer(t, 3, 1, 0x01, "2000000", "2.000000"),
		validScannerTransfer(t, 2, 9, 0x01, "1000000", "1.000000"),
	}
	original := append([]Transfer(nil), blocks[0].Transfers...)

	filtered, err := SortAndFilterTransfers(
		blocks,
		[]WalletTarget{tracked},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || len(filtered[0].Transfers) != 3 {
		t.Fatalf("unexpected filtered blocks: %+v", filtered)
	}
	got := filtered[0].Transfers
	if got[0].TransactionID != validScannerTransfer(
		t,
		2,
		9,
		0x01,
		"1000000",
		"1.000000",
	).TransactionID ||
		got[1].TransactionID != got[2].TransactionID ||
		got[1].EventIndex != 1 ||
		got[2].EventIndex != 2 {
		t.Fatalf("transfers are not in canonical txid/event order: %+v", got)
	}
	for _, transfer := range got {
		if transfer.ToPayload != tracked.AddressCanonical ||
			transfer.To == untracked.Address {
			t.Fatalf("untracked transfer survived filtering: %+v", transfer)
		}
	}
	if blocks[0].Transfers[0] != original[0] {
		t.Fatal("filtering mutated the source block")
	}

	duplicate := got[0]
	blocks[0].Transfers = []Transfer{duplicate, duplicate}
	if _, err := SortAndFilterTransfers(
		blocks,
		[]WalletTarget{tracked},
	); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("duplicate event error = %v", err)
	}

	wrongContract := duplicate
	wrongContract.ContractPayload = tron.OfficialUSDTContractPayload()
	wrongContract.ContractPayload[1] ^= 1
	blocks[0].Transfers = []Transfer{wrongContract}
	if _, err := SortAndFilterTransfers(
		blocks,
		[]WalletTarget{tracked},
	); err != nil {
		// Filtering is intentionally destination-only. Strict transfer
		// validity is enforced when the complete Batch is validated.
		t.Fatalf("destination filtering unexpectedly parsed transfer: %v", err)
	}
}

func TestSortAndFilterTransfersRejectsCrossBlockEventReplay(
	t *testing.T,
) {
	tracked := validScannerTarget(t, 0x01, 10)
	blocks := validScannerBlocks(t, 100, 2)
	replayed := validScannerTransfer(
		t,
		1,
		7,
		0x01,
		"1000000",
		"1.000000",
	)
	blocks[0].Transfers = []Transfer{replayed}
	blocks[1].Transfers = []Transfer{replayed}

	if _, err := SortAndFilterTransfers(
		blocks,
		[]WalletTarget{tracked},
	); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("cross-block replay error = %v", err)
	}
}
