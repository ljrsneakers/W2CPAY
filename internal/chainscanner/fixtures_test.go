package chainscanner

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

var scannerFixtureNow = time.Date(
	2026,
	time.July,
	31,
	2,
	30,
	0,
	0,
	time.UTC,
)

type scannerRepositoryStub struct {
	mu sync.Mutex

	claim       *Claim
	claimErr    error
	targets     []WalletTarget
	targetsErr  error
	commit      CommitResult
	commitErr   error
	fail        FailResult
	failErr     error
	claimCalls  int
	targetCalls int
	commitCalls int
	failCalls   int
	commits     []Batch
	failures    []Failure
}

func (stub *scannerRepositoryStub) Claim(
	context.Context,
	string,
	string,
	int,
	int,
) (*Claim, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.claimCalls++
	if stub.claim == nil {
		return nil, stub.claimErr
	}
	result := *stub.claim
	result.CredentialFingerprint = append(
		[]byte(nil),
		stub.claim.CredentialFingerprint...,
	)
	return &result, stub.claimErr
}

func (stub *scannerRepositoryStub) ListTargets(
	context.Context,
	string,
) ([]WalletTarget, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.targetCalls++
	return append([]WalletTarget(nil), stub.targets...), stub.targetsErr
}

func (stub *scannerRepositoryStub) Commit(
	_ context.Context,
	_ Claim,
	batch Batch,
) (CommitResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.commitCalls++
	stub.commits = append(stub.commits, batch.clone())
	return stub.commit, stub.commitErr
}

func (stub *scannerRepositoryStub) Fail(
	_ context.Context,
	_ Claim,
	failure Failure,
) (FailResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.failCalls++
	stub.failures = append(stub.failures, failure)
	return stub.fail, stub.failErr
}

func (stub *scannerRepositoryStub) callCounts() (
	claim int,
	target int,
	commit int,
	fail int,
) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return stub.claimCalls,
		stub.targetCalls,
		stub.commitCalls,
		stub.failCalls
}

type scannerSourceStub struct {
	latest        Head
	latestErr     error
	solidified    Head
	solidifiedErr error
	blocks        map[uint64]Block
	scan          func(context.Context, uint64) (Block, error)

	mu         sync.Mutex
	scanCalls  []uint64
	closeCalls int
}

func (stub *scannerSourceStub) LatestHead(
	context.Context,
) (Head, error) {
	return stub.latest, stub.latestErr
}

func (stub *scannerSourceStub) SolidifiedHead(
	context.Context,
) (Head, error) {
	return stub.solidified, stub.solidifiedErr
}

func (stub *scannerSourceStub) ScanBlock(
	ctx context.Context,
	number uint64,
) (Block, error) {
	stub.mu.Lock()
	stub.scanCalls = append(stub.scanCalls, number)
	stub.mu.Unlock()
	if stub.scan != nil {
		return stub.scan(ctx, number)
	}
	block, ok := stub.blocks[number]
	if !ok {
		return Block{}, tron.ErrRPCBlockNotFound
	}
	return block.clone(), nil
}

func (stub *scannerSourceStub) CloseIdleConnections() {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.closeCalls++
}

type scannerSourceFactoryStub struct {
	source Source
	err    error

	mu        sync.Mutex
	openCalls int
}

func (stub *scannerSourceFactoryStub) Open(Claim) (Source, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.openCalls++
	return stub.source, stub.err
}

func validScannerClaim(blockCount uint64) Claim {
	const from = uint64(100)
	return Claim{
		ScannerName:                ScannerNameTRONUSDTMainnet,
		CursorID:                   "00000000-0000-4000-8000-000000000001",
		ChainAssetID:               "00000000-0000-4000-8000-000000000002",
		LeaseOwner:                 "00000000-0000-4000-8000-000000000003",
		LeaseGeneration:            7,
		LeaseExpiresAt:             scannerFixtureNow.Add(20 * time.Second),
		ScanFromBlock:              from,
		ScanThroughBlock:           from + blockCount - 1,
		NextBlockNumber:            from,
		ProviderGroupID:            "00000000-0000-4000-8000-000000000004",
		ProviderGroupConfigVersion: 3,
		ProviderID:                 "00000000-0000-4000-8000-000000000005",
		ProviderConfigVersion:      4,
		EndpointID:                 "00000000-0000-4000-8000-000000000006",
		EndpointConfigVersion:      5,
		EndpointURL:                "https://api.trongrid.io",
		ConnectTimeout:             500 * time.Millisecond,
		RequestTimeout:             2 * time.Second,
		MaxResponseBytes:           1 << 20,
		MaxRedirects:               0,
		AuthScheme:                 "NONE",
		ExpectedNetworkIdentity:    tron.MainnetCheckpointIdentity,
	}
}

func validScannerHead(number uint64, fill byte) Head {
	return Head{
		Number:                number,
		Hash:                  scannerBlockHash(number, fill),
		Timestamp:             scannerFixtureNow,
		NetworkIdentity:       tron.MainnetCheckpointIdentity,
		NetworkResponseSHA256: scannerDigest(fill + 1),
		HeadResponseSHA256:    scannerDigest(fill + 2),
	}
}

func validScannerBlocks(
	t *testing.T,
	from uint64,
	count int,
) []Block {
	t.Helper()
	result := make([]Block, count)
	parent := scannerBlockHash(from-1, 0x10)
	firstTimestamp := scannerFixtureNow.Add(
		-time.Duration(count) * 3 * time.Second,
	)
	for index := range result {
		number := from + uint64(index)
		hash := scannerBlockHash(number, byte(0x20+index))
		result[index] = Block{
			Number:     number,
			Hash:       hash,
			ParentHash: parent,
			Timestamp: firstTimestamp.Add(
				time.Duration(index) * 3 * time.Second,
			),
			TransactionCount:      1,
			PageCount:             1,
			Complete:              true,
			NetworkIdentity:       tron.MainnetCheckpointIdentity,
			NetworkResponseSHA256: scannerDigest(byte(0x30 + index)),
			HeaderResponseSHA256:  scannerDigest(byte(0x40 + index)),
			TransactionCountResponseSHA256: scannerDigest(
				byte(0x45 + index),
			),
			ReceiptsResponseSHA256: scannerDigest(byte(0x50 + index)),
			Transfers: []Transfer{
				validScannerTransfer(
					t,
					uint64(index+1),
					0,
					0x01,
					"1000000",
					"1.000000",
				),
			},
		}
		parent = hash
	}
	return result
}

func validScannerBatch(
	t *testing.T,
	claim Claim,
) Batch {
	t.Helper()
	count := int(claim.ScanThroughBlock - claim.ScanFromBlock + 1)
	return Batch{
		BatchID: "00000000-0000-4000-8000-000000000007",
		LatestHead: validScannerHead(
			claim.ScanThroughBlock+10,
			0x61,
		),
		SolidifiedHead: validScannerHead(
			claim.ScanThroughBlock+8,
			0x62,
		),
		ScanFromBlock:    claim.ScanFromBlock,
		ScanThroughBlock: claim.ScanThroughBlock,
		Blocks: validScannerBlocks(
			t,
			claim.ScanFromBlock,
			count,
		),
	}
}

func validScannerTransfer(
	t *testing.T,
	transactionNumber uint64,
	eventIndex uint32,
	toSeed byte,
	atomic string,
	decimal string,
) Transfer {
	t.Helper()
	fromAddress, fromPayload := scannerAddress(t, 0x77)
	toAddress, toPayload := scannerAddress(t, toSeed)
	return Transfer{
		TransactionID:   fmt.Sprintf("%064x", transactionNumber),
		EventIndex:      eventIndex,
		Contract:        tron.OfficialUSDTContractAddress,
		ContractPayload: tron.OfficialUSDTContractPayload(),
		From:            fromAddress,
		FromPayload:     fromPayload,
		To:              toAddress,
		ToPayload:       toPayload,
		AmountAtomic:    atomic,
		AmountDecimal:   decimal,
	}
}

func validScannerTarget(
	t *testing.T,
	seed byte,
	suffix int,
) WalletTarget {
	t.Helper()
	address, canonical := scannerAddress(t, seed)
	return WalletTarget{
		WalletID: fmt.Sprintf(
			"00000000-0000-4000-8000-%012d",
			suffix,
		),
		Address:          address,
		AddressCanonical: canonical,
		WalletVersion:    1,
	}
}

func scannerAddress(
	t *testing.T,
	seed byte,
) (string, [tron.MainnetPayloadLength]byte) {
	t.Helper()
	var payload [tron.MainnetPayloadLength]byte
	payload[0] = 0x41
	for index := 1; index < len(payload); index++ {
		payload[index] = seed + byte(index)
	}
	address, ok := tron.EncodeMainnetAddress(payload)
	if !ok || !tron.ValidPaymentAddress(address) {
		t.Fatalf("failed to build valid payment address for seed %x", seed)
	}
	return address, payload
}

func scannerBlockHash(number uint64, fill byte) string {
	return fmt.Sprintf("%016x", number) +
		fmt.Sprintf("%048x", repeatedUint192(fill))
}

func repeatedUint192(fill byte) [24]byte {
	var result [24]byte
	for index := range result {
		result[index] = fill
	}
	return result
}

func scannerDigest(fill byte) [sha256.Size]byte {
	var result [sha256.Size]byte
	for index := range result {
		result[index] = fill
	}
	return result
}

func committedScannerResult(claim Claim, batch Batch) CommitResult {
	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	inserted := int32(len(batch.Blocks))
	replayed := int32(0)
	probes := inserted * 2
	next := batch.ScanThroughBlock + 1
	return CommitResult{
		Status:                   "COMMITTED",
		CursorID:                 &cursorID,
		LeaseGeneration:          &generation,
		InsertedTransactionCount: &inserted,
		ReplayedTransactionCount: &replayed,
		InitializedProbeCount:    &probes,
		NextBlockNumber:          &next,
		BatchFingerprintSHA256:   scannerDigestSlice(0xa1),
	}
}

func failedScannerResult(claim Claim) FailResult {
	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	failures := int32(1)
	next := scannerFixtureNow.Add(time.Minute)
	return FailResult{
		Status:              "FAILED",
		CursorID:            &cursorID,
		LeaseGeneration:     &generation,
		ConsecutiveFailures: &failures,
		NextClaimAt:         &next,
	}
}

func scannerDigestSlice(fill byte) []byte {
	value := scannerDigest(fill)
	return append([]byte(nil), value[:]...)
}

func scannerSourceForBatch(batch Batch) *scannerSourceStub {
	blocks := make(map[uint64]Block, len(batch.Blocks))
	for _, block := range batch.Blocks {
		blocks[block.Number] = block.clone()
	}
	return &scannerSourceStub{
		latest:     batch.LatestHead,
		solidified: batch.SolidifiedHead,
		blocks:     blocks,
	}
}

func newScannerRunner(
	t *testing.T,
	repository Repository,
	factory SourceFactory,
	blockWindow int,
	maxConcurrency int,
) *Runner {
	t.Helper()
	runner, err := NewRunner(
		repository,
		factory,
		RunnerOptions{
			Interval:         time.Second,
			RunTimeout:       3 * time.Second,
			BlockWindow:      blockWindow,
			MaxConcurrency:   maxConcurrency,
			MaxResponseBytes: 1 << 20,
			MaxCursorLag:     100,
			LeaseOwner:       validScannerClaim(1).LeaseOwner,
			Now:              func() time.Time { return scannerFixtureNow },
			Logger: slog.New(
				slog.NewTextHandler(io.Discard, nil),
			),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func waitScannerCondition(
	t *testing.T,
	condition func() bool,
) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("condition was not satisfied before deadline")
		case <-ticker.C:
		}
	}
}
