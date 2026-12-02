package chainscanner

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
	"time"
)

const (
	dualObservationFingerprintDomain = "w2cpay-tron-dual-observation-v1"

	maxDualUnionJSONBytes = 14 << 20
	maxDualTotalJSONBytes = 2*maxCommitManifestJSONBytes +
		2*maxCommitEventsJSONBytes +
		maxDualUnionJSONBytes
)

var ErrDualObservationBudgetExceeded = errors.New(
	"dual chain observation payload budget exceeded",
)

// SourceObservation binds one independently administered provider group to the
// complete evidence it returned for a claimed range.
type SourceObservation struct {
	Claim Claim
	Batch Batch
}

func (observation SourceObservation) clone() SourceObservation {
	result := observation
	result.Claim.CredentialFingerprint = append(
		[]byte(nil),
		observation.Claim.CredentialFingerprint...,
	)
	if observation.Claim.CredentialSecretRef != nil {
		secretRef := *observation.Claim.CredentialSecretRef
		result.Claim.CredentialSecretRef = &secretRef
	}
	result.Batch = observation.Batch.clone()
	return result
}

type DualComparisonStatus string

const (
	DualComparisonAgreed   DualComparisonStatus = "AGREED"
	DualComparisonDisputed DualComparisonStatus = "DISPUTED"
	DualComparisonConflict DualComparisonStatus = "CONFLICT"
)

// DualTransferStatus does not claim which source is truthful. SOURCE_ONLY is
// an omission/invention discrepancy for policy or a third source to resolve.
type DualTransferStatus string

const (
	DualTransferAgreed     DualTransferStatus = "AGREED"
	DualTransferSourceOnly DualTransferStatus = "SOURCE_ONLY"
)

type DualConflictKind string

const (
	DualConflictLatestHead     DualConflictKind = "LATEST_HEAD_MISMATCH"
	DualConflictSolidifiedHead DualConflictKind = "SOLIDIFIED_HEAD_MISMATCH"
	DualConflictBlockHeader    DualConflictKind = "BLOCK_HEADER_MISMATCH"
	DualConflictEventBlock     DualConflictKind = "EVENT_BLOCK_MISMATCH"
	DualConflictEventFact      DualConflictKind = "EVENT_FACT_MISMATCH"
)

type DualConflict struct {
	Kind          DualConflictKind
	BlockNumber   uint64
	TransactionID string
	EventIndex    uint32
}

func (conflict DualConflict) valid() bool {
	switch conflict.Kind {
	case DualConflictLatestHead, DualConflictSolidifiedHead:
		return conflict.BlockNumber == 0 &&
			conflict.TransactionID == "" &&
			conflict.EventIndex == 0
	case DualConflictBlockHeader:
		return conflict.BlockNumber >= 1 &&
			conflict.TransactionID == "" &&
			conflict.EventIndex == 0
	case DualConflictEventBlock, DualConflictEventFact:
		key := Transfer{
			TransactionID: conflict.TransactionID,
			EventIndex:    conflict.EventIndex,
		}
		_, err := parseDualEventKey(key)
		return conflict.BlockNumber >= 1 && err == nil
	default:
		return false
	}
}

type DualTransfer struct {
	Transfer              Transfer
	Status                DualTransferStatus
	SourceProviderGroupID string
}

type DualBlock struct {
	Number                 uint64
	Hash                   string
	ParentHash             string
	Timestamp              time.Time
	TransactionCount       uint32
	SourceTransactionCount [2]uint32
	Transfers              []DualTransfer
}

func (block DualBlock) clone() DualBlock {
	result := block
	result.Transfers = append([]DualTransfer(nil), block.Transfers...)
	return result
}

type DualObservationBudget struct {
	MaxBlocks                 int
	MaxEventsPerSource        int
	MaxUnionEvents            int
	MaxManifestBytesPerSource int
	MaxEventsBytesPerSource   int
	MaxUnionBytes             int
	MaxTotalBytes             int
}

func DefaultDualObservationBudget() DualObservationBudget {
	return DualObservationBudget{
		MaxBlocks:                 maxCommitBlocks,
		MaxEventsPerSource:        maxCommitEvents,
		MaxUnionEvents:            maxCommitEvents * 2,
		MaxManifestBytesPerSource: maxCommitManifestJSONBytes,
		MaxEventsBytesPerSource:   maxCommitEventsJSONBytes,
		MaxUnionBytes:             maxDualUnionJSONBytes,
		MaxTotalBytes:             maxDualTotalJSONBytes,
	}
}

func (budget DualObservationBudget) valid() bool {
	hard := DefaultDualObservationBudget()
	return budget.MaxBlocks >= 1 &&
		budget.MaxBlocks <= hard.MaxBlocks &&
		budget.MaxEventsPerSource >= 1 &&
		budget.MaxEventsPerSource <= hard.MaxEventsPerSource &&
		budget.MaxUnionEvents >= 1 &&
		budget.MaxUnionEvents <= hard.MaxUnionEvents &&
		budget.MaxManifestBytesPerSource >= 2 &&
		budget.MaxManifestBytesPerSource <=
			hard.MaxManifestBytesPerSource &&
		budget.MaxEventsBytesPerSource >= 2 &&
		budget.MaxEventsBytesPerSource <=
			hard.MaxEventsBytesPerSource &&
		budget.MaxUnionBytes >= 2 &&
		budget.MaxUnionBytes <= hard.MaxUnionBytes &&
		budget.MaxTotalBytes >= 6 &&
		budget.MaxTotalBytes <= hard.MaxTotalBytes
}

type DualObservationBudgetUsage struct {
	SourceManifestBytes [2]int
	SourceEventsBytes   [2]int
	SourceEventCount    [2]int
	UnionBytes          int
	UnionEventCount     int
	TotalBytes          int
}

type DualBatch struct {
	// Sources are always sorted by ProviderGroupID. The fixed-size collection
	// prevents an arbitrary provider count from masquerading as this exact
	// two-independent-group contract.
	Sources [2]SourceObservation

	NetworkIdentity  string
	ScanFromBlock    uint64
	ScanThroughBlock uint64
	ComparisonStatus DualComparisonStatus
	Conflict         *DualConflict
	Blocks           []DualBlock

	BudgetUsage       DualObservationBudgetUsage
	FingerprintSHA256 [sha256.Size]byte
}

func (batch DualBatch) clone() DualBatch {
	result := batch
	for index := range result.Sources {
		result.Sources[index] = batch.Sources[index].clone()
	}
	if batch.Conflict != nil {
		conflict := *batch.Conflict
		result.Conflict = &conflict
	}
	result.Blocks = make([]DualBlock, len(batch.Blocks))
	for index := range result.Blocks {
		result.Blocks[index] = batch.Blocks[index].clone()
	}
	return result
}

// CompareDualObservations requires the complete requested range to fit the
// hard budget. A cross-source conflict intentionally returns both a non-empty
// immutable witness and ErrDiscoveryConflict; callers must persist the witness
// as a non-advancing conflict record. A malformed individual source returns an
// empty DualBatch.
func CompareDualObservations(
	now time.Time,
	first SourceObservation,
	second SourceObservation,
) (DualBatch, error) {
	result, err := FitDualObservationsToBudget(
		now,
		first,
		second,
		DefaultDualObservationBudget(),
	)
	if err != nil {
		return result, err
	}
	if result.ScanThroughBlock != first.Batch.ScanThroughBlock ||
		result.ScanThroughBlock != second.Batch.ScanThroughBlock {
		return DualBatch{}, ErrDualObservationBudgetExceeded
	}
	return result, nil
}

// FitDualObservationsToBudget returns the longest non-empty whole-block prefix
// that fits both source manifests/events plus the deterministic union. It never
// splits a block. Cross-source conflicts return a minimal complete witness
// through the conflicting block together with ErrDiscoveryConflict.
func FitDualObservationsToBudget(
	now time.Time,
	first SourceObservation,
	second SourceObservation,
	budget DualObservationBudget,
) (DualBatch, error) {
	if !budget.valid() {
		return DualBatch{}, ErrInvalidContract
	}
	sources, err := canonicalDualSources(now, first, second)
	if err != nil {
		return DualBatch{}, err
	}

	blockCount := eventBoundedDualPrefix(sources, budget)
	if blockCount == 0 {
		return DualBatch{}, ErrDualObservationBudgetExceeded
	}
	for sourceIndex := range sources {
		sources[sourceIndex] = prefixSourceObservation(
			sources[sourceIndex],
			blockCount,
		)
		if err := validateSourceObservation(
			now,
			sources[sourceIndex],
		); err != nil {
			return DualBatch{}, err
		}
	}

	result, err := compareValidatedDualSources(sources, budget)
	if err != nil {
		if errors.Is(err, ErrDiscoveryConflict) &&
			result.ComparisonStatus == DualComparisonConflict {
			result, finalizeErr := finalizeDualBatch(result)
			if finalizeErr != nil {
				return DualBatch{}, finalizeErr
			}
			if !dualUsageFits(result.BudgetUsage, budget) {
				return DualBatch{}, ErrDualObservationBudgetExceeded
			}
			return result.clone(), err
		}
		return DualBatch{}, err
	}

	result, err = finalizeDualBatch(result)
	if err != nil {
		return DualBatch{}, err
	}
	if dualUsageFits(result.BudgetUsage, budget) {
		return result.clone(), nil
	}

	firstBlock, err := sliceNormalDualBatch(result, 1)
	if err != nil {
		return DualBatch{}, err
	}
	if !dualUsageFits(firstBlock.BudgetUsage, budget) {
		return DualBatch{}, ErrDualObservationBudgetExceeded
	}

	lower := 1
	upper := len(result.Blocks)
	for lower+1 < upper {
		middle := lower + (upper-lower)/2
		candidate, candidateErr := sliceNormalDualBatch(
			result,
			middle,
		)
		if candidateErr != nil {
			return DualBatch{}, candidateErr
		}
		if dualUsageFits(candidate.BudgetUsage, budget) {
			lower = middle
		} else {
			upper = middle
		}
	}
	fitted, err := sliceNormalDualBatch(result, lower)
	if err != nil {
		return DualBatch{}, err
	}
	return fitted.clone(), nil
}

func canonicalDualSources(
	now time.Time,
	first SourceObservation,
	second SourceObservation,
) ([2]SourceObservation, error) {
	var result [2]SourceObservation
	if err := validateSourceObservationEnvelope(now, first); err != nil {
		return result, err
	}
	if err := validateSourceObservationEnvelope(now, second); err != nil {
		return result, err
	}
	if first.Claim.ProviderGroupID == second.Claim.ProviderGroupID ||
		first.Claim.ProviderID == second.Claim.ProviderID ||
		first.Claim.EndpointID == second.Claim.EndpointID {
		return result, ErrInvalidContract
	}
	if first.Claim.ScannerName != second.Claim.ScannerName ||
		first.Claim.CursorID != second.Claim.CursorID ||
		first.Claim.ChainAssetID != second.Claim.ChainAssetID ||
		first.Claim.LeaseOwner != second.Claim.LeaseOwner ||
		first.Claim.LeaseGeneration !=
			second.Claim.LeaseGeneration ||
		!first.Claim.LeaseExpiresAt.Equal(
			second.Claim.LeaseExpiresAt,
		) ||
		first.Claim.ScanThroughBlock !=
			second.Claim.ScanThroughBlock ||
		first.Claim.NextBlockNumber !=
			second.Claim.NextBlockNumber ||
		first.Claim.ExpectedNetworkIdentity !=
			second.Claim.ExpectedNetworkIdentity ||
		first.Batch.LatestHead.NetworkIdentity !=
			second.Batch.LatestHead.NetworkIdentity ||
		first.Batch.ScanFromBlock != second.Batch.ScanFromBlock ||
		first.Batch.ScanThroughBlock != second.Batch.ScanThroughBlock {
		return result, ErrInvalidContract
	}

	result = [2]SourceObservation{first.clone(), second.clone()}
	if strings.Compare(
		result[0].Claim.ProviderGroupID,
		result[1].Claim.ProviderGroupID,
	) > 0 {
		result[0], result[1] = result[1], result[0]
	}
	return result, nil
}

func validateSourceObservationEnvelope(
	now time.Time,
	observation SourceObservation,
) error {
	claim := observation.Claim
	batch := observation.Batch
	if claim.ValidateV1(4<<20) != nil &&
		claim.ValidateSourceV2(4<<20) != nil {
		return ErrInvalidContract
	}
	if !validUUID(batch.BatchID) ||
		!batch.LatestHead.Valid() ||
		!batch.SolidifiedHead.Valid() ||
		batch.LatestHead.NetworkIdentity !=
			batch.SolidifiedHead.NetworkIdentity ||
		batch.LatestHead.NetworkIdentity !=
			claim.ExpectedNetworkIdentity ||
		batch.SolidifiedHead.Number > batch.LatestHead.Number ||
		batch.SolidifiedHead.Number < batch.ScanThroughBlock ||
		batch.SolidifiedHead.Timestamp.After(batch.LatestHead.Timestamp) ||
		batch.ScanFromBlock != claim.ScanFromBlock ||
		batch.ScanThroughBlock < batch.ScanFromBlock ||
		batch.ScanThroughBlock > claim.ScanThroughBlock ||
		batch.LatestHead.Number < batch.ScanThroughBlock ||
		batch.ScanThroughBlock-batch.ScanFromBlock+1 > maxCommitBlocks ||
		len(batch.Blocks) !=
			int(batch.ScanThroughBlock-batch.ScanFromBlock+1) ||
		!validProviderTimeline(
			now,
			batch.LatestHead,
			batch.SolidifiedHead,
			nil,
		) {
		return ErrInvalidContract
	}
	return nil
}

func validateSourceObservation(
	now time.Time,
	observation SourceObservation,
) error {
	if err := observation.Batch.ValidateV1(
		observation.Claim,
	); err != nil {
		return err
	}
	if !validProviderTimeline(
		now,
		observation.Batch.LatestHead,
		observation.Batch.SolidifiedHead,
		observation.Batch.Blocks,
	) || !sourceHeadsBindObservedRange(observation.Batch) {
		return ErrInvalidContract
	}
	return nil
}

func eventBoundedDualPrefix(
	sources [2]SourceObservation,
	budget DualObservationBudget,
) int {
	limit := min(
		len(sources[0].Batch.Blocks),
		budget.MaxBlocks,
	)
	counts := [2]int{}
	result := 0
	for blockIndex := 0; blockIndex < limit; blockIndex++ {
		leftCount := len(
			sources[0].Batch.Blocks[blockIndex].Transfers,
		)
		rightCount := len(
			sources[1].Batch.Blocks[blockIndex].Transfers,
		)
		if leftCount > budget.MaxEventsPerSource-counts[0] ||
			rightCount > budget.MaxEventsPerSource-counts[1] {
			break
		}
		counts[0] += leftCount
		counts[1] += rightCount
		result = blockIndex + 1
	}
	return result
}

func compareValidatedDualSources(
	sources [2]SourceObservation,
	budget DualObservationBudget,
) (DualBatch, error) {
	// Latest heads may legitimately describe different, not-yet-solidified
	// forks. They remain part of each immutable source observation but do not
	// override agreement on the common solidified scan window.
	if conflictingEqualHeightHead(
		sources[0].Batch.SolidifiedHead,
		sources[1].Batch.SolidifiedHead,
	) {
		return dualConflictWitness(
			sources,
			1,
			DualConflict{Kind: DualConflictSolidifiedHead},
		), ErrDiscoveryConflict
	}

	for blockIndex := range sources[0].Batch.Blocks {
		left := sources[0].Batch.Blocks[blockIndex]
		right := sources[1].Batch.Blocks[blockIndex]
		if left.Number != right.Number ||
			left.Hash != right.Hash ||
			left.ParentHash != right.ParentHash ||
			!left.Timestamp.Equal(right.Timestamp) {
			return dualConflictWitness(
				sources,
				blockIndex+1,
				DualConflict{
					Kind:        DualConflictBlockHeader,
					BlockNumber: max(left.Number, right.Number),
				},
			), ErrDiscoveryConflict
		}
	}

	indexes := [2]map[dualEventKey]dualEventOccurrence{}
	for sourceIndex := range sources {
		index, err := indexDualObservation(
			sources[sourceIndex].Batch,
		)
		if err != nil {
			return DualBatch{}, err
		}
		indexes[sourceIndex] = index
	}
	keys := sortedDualEventKeys(indexes[0], indexes[1])
	for _, key := range keys {
		left, inLeft := indexes[0][key]
		right, inRight := indexes[1][key]
		if !inLeft || !inRight {
			continue
		}
		conflictBlock := max(left.blockNumber, right.blockNumber)
		blockCount := int(
			conflictBlock - sources[0].Batch.ScanFromBlock + 1,
		)
		if left.blockNumber != right.blockNumber {
			return dualConflictWitness(
				sources,
				blockCount,
				DualConflict{
					Kind:          DualConflictEventBlock,
					BlockNumber:   conflictBlock,
					TransactionID: key.transactionID,
					EventIndex:    key.eventIndex,
				},
			), ErrDiscoveryConflict
		}
		if left.transfer != right.transfer {
			return dualConflictWitness(
				sources,
				blockCount,
				DualConflict{
					Kind:          DualConflictEventFact,
					BlockNumber:   conflictBlock,
					TransactionID: key.transactionID,
					EventIndex:    key.eventIndex,
				},
			), ErrDiscoveryConflict
		}
	}

	result := DualBatch{
		Sources:         sources,
		NetworkIdentity: sources[0].Batch.LatestHead.NetworkIdentity,
		ScanFromBlock:   sources[0].Batch.ScanFromBlock,
		Blocks: make(
			[]DualBlock,
			0,
			len(sources[0].Batch.Blocks),
		),
	}
	unionEventCount := 0
	for blockIndex := range sources[0].Batch.Blocks {
		leftBlock := sources[0].Batch.Blocks[blockIndex]
		rightBlock := sources[1].Batch.Blocks[blockIndex]
		union := compareNonconflictingBlockEvents(
			sources,
			leftBlock,
			rightBlock,
		)
		if len(union) >
			budget.MaxUnionEvents-unionEventCount {
			break
		}
		unionEventCount += len(union)
		result.Blocks = append(result.Blocks, DualBlock{
			Number:     leftBlock.Number,
			Hash:       leftBlock.Hash,
			ParentHash: leftBlock.ParentHash,
			Timestamp:  leftBlock.Timestamp,
			// TransactionCount is provider evidence, not block identity.
			// Preserve a deterministic conservative union projection while
			// retaining both exact source counts in Sources.
			TransactionCount: max(
				leftBlock.TransactionCount,
				rightBlock.TransactionCount,
			),
			SourceTransactionCount: [2]uint32{
				leftBlock.TransactionCount,
				rightBlock.TransactionCount,
			},
			Transfers: union,
		})
	}
	if len(result.Blocks) == 0 {
		return DualBatch{}, ErrDualObservationBudgetExceeded
	}
	result.ScanThroughBlock =
		result.Blocks[len(result.Blocks)-1].Number
	if len(result.Blocks) != len(sources[0].Batch.Blocks) {
		for sourceIndex := range result.Sources {
			result.Sources[sourceIndex] = prefixSourceObservation(
				result.Sources[sourceIndex],
				len(result.Blocks),
			)
		}
	}
	result.ComparisonStatus = deriveDualComparisonStatus(result.Blocks)
	return result, nil
}

func conflictingEqualHeightHead(left Head, right Head) bool {
	return left.Number == right.Number &&
		(left.Hash != right.Hash ||
			!left.Timestamp.Equal(right.Timestamp) ||
			left.NetworkIdentity != right.NetworkIdentity)
}

type dualEventKey struct {
	transactionID string
	eventIndex    uint32
}

type dualEventOccurrence struct {
	blockNumber uint64
	transfer    Transfer
}

func parseDualEventKey(transfer Transfer) (dualEventKey, error) {
	if len(transfer.TransactionID) != sha256.Size*2 ||
		transfer.TransactionID !=
			strings.ToLower(transfer.TransactionID) {
		return dualEventKey{}, ErrInvalidContract
	}
	decoded, err := hex.DecodeString(transfer.TransactionID)
	if err != nil || len(decoded) != sha256.Size {
		return dualEventKey{}, ErrInvalidContract
	}
	return dualEventKey{
		transactionID: transfer.TransactionID,
		eventIndex:    transfer.EventIndex,
	}, nil
}

func indexDualObservation(
	batch Batch,
) (map[dualEventKey]dualEventOccurrence, error) {
	eventCount := 0
	for _, block := range batch.Blocks {
		eventCount += len(block.Transfers)
	}
	result := make(
		map[dualEventKey]dualEventOccurrence,
		eventCount,
	)
	for _, block := range batch.Blocks {
		for _, transfer := range block.Transfers {
			key, err := parseDualEventKey(transfer)
			if err != nil {
				return nil, err
			}
			if _, duplicate := result[key]; duplicate {
				return nil, ErrInvalidContract
			}
			result[key] = dualEventOccurrence{
				blockNumber: block.Number,
				transfer:    transfer,
			}
		}
	}
	return result, nil
}

func sortedDualEventKeys(
	left map[dualEventKey]dualEventOccurrence,
	right map[dualEventKey]dualEventOccurrence,
) []dualEventKey {
	keys := make([]dualEventKey, 0, len(left)+len(right))
	for key := range left {
		keys = append(keys, key)
	}
	for key := range right {
		if _, duplicate := left[key]; !duplicate {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(leftKey, rightKey dualEventKey) int {
		if comparison := strings.Compare(
			leftKey.transactionID,
			rightKey.transactionID,
		); comparison != 0 {
			return comparison
		}
		if leftKey.eventIndex < rightKey.eventIndex {
			return -1
		}
		if leftKey.eventIndex > rightKey.eventIndex {
			return 1
		}
		return 0
	})
	return keys
}

func compareNonconflictingBlockEvents(
	sources [2]SourceObservation,
	left Block,
	right Block,
) []DualTransfer {
	leftEvents := make(
		map[dualEventKey]Transfer,
		len(left.Transfers),
	)
	rightEvents := make(
		map[dualEventKey]Transfer,
		len(right.Transfers),
	)
	for _, transfer := range left.Transfers {
		key, _ := parseDualEventKey(transfer)
		leftEvents[key] = transfer
	}
	for _, transfer := range right.Transfers {
		key, _ := parseDualEventKey(transfer)
		rightEvents[key] = transfer
	}

	leftOccurrences := make(
		map[dualEventKey]dualEventOccurrence,
		len(leftEvents),
	)
	rightOccurrences := make(
		map[dualEventKey]dualEventOccurrence,
		len(rightEvents),
	)
	for key, transfer := range leftEvents {
		leftOccurrences[key] = dualEventOccurrence{
			blockNumber: left.Number,
			transfer:    transfer,
		}
	}
	for key, transfer := range rightEvents {
		rightOccurrences[key] = dualEventOccurrence{
			blockNumber: right.Number,
			transfer:    transfer,
		}
	}
	keys := sortedDualEventKeys(leftOccurrences, rightOccurrences)

	result := make([]DualTransfer, 0, len(keys))
	for _, key := range keys {
		leftTransfer, inLeft := leftEvents[key]
		rightTransfer, inRight := rightEvents[key]
		switch {
		case inLeft && inRight:
			result = append(result, DualTransfer{
				Transfer: leftTransfer,
				Status:   DualTransferAgreed,
			})
		case inLeft:
			result = append(result, DualTransfer{
				Transfer: leftTransfer,
				Status:   DualTransferSourceOnly,
				SourceProviderGroupID: sources[0].
					Claim.ProviderGroupID,
			})
		case inRight:
			result = append(result, DualTransfer{
				Transfer: rightTransfer,
				Status:   DualTransferSourceOnly,
				SourceProviderGroupID: sources[1].
					Claim.ProviderGroupID,
			})
		}
	}
	return result
}

func dualConflictWitness(
	sources [2]SourceObservation,
	blockCount int,
	conflict DualConflict,
) DualBatch {
	for sourceIndex := range sources {
		sources[sourceIndex] = prefixSourceObservation(
			sources[sourceIndex],
			blockCount,
		)
	}
	return DualBatch{
		Sources:          sources,
		NetworkIdentity:  sources[0].Batch.LatestHead.NetworkIdentity,
		ScanFromBlock:    sources[0].Batch.ScanFromBlock,
		ScanThroughBlock: sources[0].Batch.ScanThroughBlock,
		ComparisonStatus: DualComparisonConflict,
		Conflict:         &conflict,
	}
}

func deriveDualComparisonStatus(
	blocks []DualBlock,
) DualComparisonStatus {
	for _, block := range blocks {
		if block.SourceTransactionCount[0] !=
			block.SourceTransactionCount[1] {
			return DualComparisonDisputed
		}
		for _, transfer := range block.Transfers {
			if transfer.Status == DualTransferSourceOnly {
				return DualComparisonDisputed
			}
		}
	}
	return DualComparisonAgreed
}

func prefixSourceObservation(
	observation SourceObservation,
	blockCount int,
) SourceObservation {
	result := observation.clone()
	result.Batch.Blocks = result.Batch.Blocks[:blockCount]
	result.Batch.ScanThroughBlock =
		result.Batch.Blocks[blockCount-1].Number
	return result
}

func sourceHeadsBindObservedRange(batch Batch) bool {
	last := batch.Blocks[len(batch.Blocks)-1]
	for _, head := range [...]Head{
		batch.LatestHead,
		batch.SolidifiedHead,
	} {
		if head.Number == last.Number &&
			(head.Hash != last.Hash ||
				!head.Timestamp.Equal(last.Timestamp)) {
			return false
		}
	}
	return true
}

func finalizeDualBatch(batch DualBatch) (DualBatch, error) {
	if batch.ComparisonStatus == DualComparisonConflict {
		if batch.Conflict == nil || !batch.Conflict.valid() ||
			len(batch.Blocks) != 0 {
			return DualBatch{}, ErrInvalidContract
		}
	} else {
		if batch.Conflict != nil ||
			len(batch.Blocks) == 0 ||
			batch.ComparisonStatus !=
				deriveDualComparisonStatus(batch.Blocks) {
			return DualBatch{}, ErrInvalidContract
		}
	}
	usage, err := measureDualBatch(batch)
	if err != nil {
		return DualBatch{}, err
	}
	batch.BudgetUsage = usage
	batch.FingerprintSHA256 = fingerprintDualBatch(batch)
	if !nonzeroDigest(batch.FingerprintSHA256) {
		return DualBatch{}, ErrInvalidContract
	}
	return batch, nil
}

func sliceNormalDualBatch(
	batch DualBatch,
	blockCount int,
) (DualBatch, error) {
	if batch.ComparisonStatus == DualComparisonConflict ||
		blockCount < 1 ||
		blockCount > len(batch.Blocks) {
		return DualBatch{}, ErrInvalidContract
	}
	result := batch
	for sourceIndex := range result.Sources {
		result.Sources[sourceIndex] = prefixSourceObservation(
			batch.Sources[sourceIndex],
			blockCount,
		)
	}
	result.Blocks = make([]DualBlock, blockCount)
	for index := range result.Blocks {
		result.Blocks[index] = batch.Blocks[index].clone()
	}
	result.ScanThroughBlock = result.Blocks[blockCount-1].Number
	result.ComparisonStatus = deriveDualComparisonStatus(result.Blocks)
	result.Conflict = nil
	return finalizeDualBatch(result)
}

func dualUsageFits(
	usage DualObservationBudgetUsage,
	budget DualObservationBudget,
) bool {
	return usage.SourceManifestBytes[0] <=
		budget.MaxManifestBytesPerSource &&
		usage.SourceManifestBytes[1] <=
			budget.MaxManifestBytesPerSource &&
		usage.SourceEventsBytes[0] <=
			budget.MaxEventsBytesPerSource &&
		usage.SourceEventsBytes[1] <=
			budget.MaxEventsBytesPerSource &&
		usage.SourceEventCount[0] <= budget.MaxEventsPerSource &&
		usage.SourceEventCount[1] <= budget.MaxEventsPerSource &&
		usage.UnionBytes <= budget.MaxUnionBytes &&
		usage.UnionEventCount <= budget.MaxUnionEvents &&
		usage.TotalBytes <= budget.MaxTotalBytes
}

type dualUnionEventJSON struct {
	TransactionID         string `json:"txid"`
	EventIndex            string `json:"event_index"`
	TokenContract         string `json:"token_contract"`
	TokenContractPayload  string `json:"token_contract_payload"`
	FromAddress           string `json:"from_address"`
	FromAddressPayload    string `json:"from_address_payload"`
	ToAddress             string `json:"to_address"`
	ToAddressPayload      string `json:"to_address_payload"`
	AmountAtomic          string `json:"amount_atomic"`
	AmountDecimal         string `json:"amount_decimal"`
	Status                string `json:"status"`
	SourceProviderGroupID string `json:"source_provider_group_id,omitempty"`
}

type dualUnionBlockJSON struct {
	BlockNumber            string               `json:"block_number"`
	BlockHash              string               `json:"block_hash"`
	ParentHash             string               `json:"parent_hash"`
	BlockTimestamp         string               `json:"block_timestamp"`
	TransactionCount       string               `json:"transaction_count"`
	SourceTransactionCount [2]string            `json:"source_transaction_count"`
	Transfers              []dualUnionEventJSON `json:"transfers"`
}

func measureDualBatch(
	batch DualBatch,
) (DualObservationBudgetUsage, error) {
	var usage DualObservationBudgetUsage
	for sourceIndex := range batch.Sources {
		manifest, events, err := marshalBatchV2(
			batch.Sources[sourceIndex].Batch,
		)
		if err != nil {
			return usage, err
		}
		usage.SourceManifestBytes[sourceIndex] = len(manifest)
		usage.SourceEventsBytes[sourceIndex] = len(events)
		for _, block := range batch.Sources[sourceIndex].Batch.Blocks {
			usage.SourceEventCount[sourceIndex] += len(block.Transfers)
		}
	}

	unionBlocks := make([]dualUnionBlockJSON, len(batch.Blocks))
	for blockIndex, block := range batch.Blocks {
		events := make([]dualUnionEventJSON, len(block.Transfers))
		for eventIndex, event := range block.Transfers {
			events[eventIndex] = dualUnionEventJSON{
				TransactionID: event.Transfer.TransactionID,
				EventIndex: decimalUint(
					uint64(event.Transfer.EventIndex),
				),
				TokenContract: event.Transfer.Contract,
				TokenContractPayload: hex.EncodeToString(
					event.Transfer.ContractPayload[:],
				),
				FromAddress: event.Transfer.From,
				FromAddressPayload: hex.EncodeToString(
					event.Transfer.FromPayload[:],
				),
				ToAddress: event.Transfer.To,
				ToAddressPayload: hex.EncodeToString(
					event.Transfer.ToPayload[:],
				),
				AmountAtomic:  event.Transfer.AmountAtomic,
				AmountDecimal: event.Transfer.AmountDecimal,
				Status:        string(event.Status),
				SourceProviderGroupID: event.
					SourceProviderGroupID,
			}
		}
		unionBlocks[blockIndex] = dualUnionBlockJSON{
			BlockNumber:    decimalUint(block.Number),
			BlockHash:      block.Hash,
			ParentHash:     block.ParentHash,
			BlockTimestamp: formatMilliseconds(block.Timestamp),
			TransactionCount: decimalUint(
				uint64(block.TransactionCount),
			),
			SourceTransactionCount: [2]string{
				decimalUint(
					uint64(block.SourceTransactionCount[0]),
				),
				decimalUint(
					uint64(block.SourceTransactionCount[1]),
				),
			},
			Transfers: events,
		}
		usage.UnionEventCount += len(block.Transfers)
	}
	unionJSON, err := json.Marshal(unionBlocks)
	if err != nil {
		return usage, err
	}
	usage.UnionBytes = len(unionJSON)
	usage.TotalBytes =
		usage.SourceManifestBytes[0] +
			usage.SourceManifestBytes[1] +
			usage.SourceEventsBytes[0] +
			usage.SourceEventsBytes[1] +
			usage.UnionBytes
	return usage, nil
}

func fingerprintDualBatch(batch DualBatch) [sha256.Size]byte {
	hasher := sha256.New()
	writeDualString(
		hasher,
		"domain",
		dualObservationFingerprintDomain,
	)
	writeDualString(hasher, "network", batch.NetworkIdentity)
	writeDualUint64(hasher, "scan_from", batch.ScanFromBlock)
	writeDualUint64(hasher, "scan_through", batch.ScanThroughBlock)
	writeDualString(
		hasher,
		"comparison_status",
		string(batch.ComparisonStatus),
	)
	if batch.Conflict != nil {
		writeDualString(
			hasher,
			"conflict.kind",
			string(batch.Conflict.Kind),
		)
		writeDualUint64(
			hasher,
			"conflict.block_number",
			batch.Conflict.BlockNumber,
		)
		writeDualString(
			hasher,
			"conflict.transaction_id",
			batch.Conflict.TransactionID,
		)
		writeDualUint64(
			hasher,
			"conflict.event_index",
			uint64(batch.Conflict.EventIndex),
		)
	}

	for sourceIndex, source := range batch.Sources {
		prefix := fmt.Sprintf("source.%d.", sourceIndex)
		writeDualString(
			hasher,
			prefix+"provider_group_id",
			source.Claim.ProviderGroupID,
		)
		writeDualUint64(
			hasher,
			prefix+"provider_group_config_version",
			uint64(source.Claim.ProviderGroupConfigVersion),
		)
		writeDualString(
			hasher,
			prefix+"provider_id",
			source.Claim.ProviderID,
		)
		writeDualUint64(
			hasher,
			prefix+"provider_config_version",
			uint64(source.Claim.ProviderConfigVersion),
		)
		writeDualString(
			hasher,
			prefix+"endpoint_id",
			source.Claim.EndpointID,
		)
		writeDualUint64(
			hasher,
			prefix+"endpoint_config_version",
			uint64(source.Claim.EndpointConfigVersion),
		)
		writeDualHead(hasher, prefix+"latest.", source.Batch.LatestHead)
		writeDualHead(
			hasher,
			prefix+"solidified.",
			source.Batch.SolidifiedHead,
		)
		for blockIndex, block := range source.Batch.Blocks {
			writeDualSourceBlock(
				hasher,
				fmt.Sprintf("%sblock.%d.", prefix, blockIndex),
				block,
			)
		}
	}

	for blockIndex, block := range batch.Blocks {
		prefix := fmt.Sprintf("union.block.%d.", blockIndex)
		writeDualUint64(hasher, prefix+"number", block.Number)
		writeDualString(hasher, prefix+"hash", block.Hash)
		writeDualString(hasher, prefix+"parent_hash", block.ParentHash)
		writeDualTime(hasher, prefix+"timestamp", block.Timestamp)
		writeDualUint64(
			hasher,
			prefix+"transaction_count",
			uint64(block.TransactionCount),
		)
		for sourceIndex, transactionCount := range block.SourceTransactionCount {
			writeDualUint64(
				hasher,
				fmt.Sprintf(
					"%ssource_transaction_count.%d",
					prefix,
					sourceIndex,
				),
				uint64(transactionCount),
			)
		}
		for eventIndex, event := range block.Transfers {
			eventPrefix := fmt.Sprintf(
				"%sevent.%d.",
				prefix,
				eventIndex,
			)
			writeDualTransfer(
				hasher,
				eventPrefix,
				event.Transfer,
			)
			writeDualString(
				hasher,
				eventPrefix+"status",
				string(event.Status),
			)
			writeDualString(
				hasher,
				eventPrefix+"source_provider_group_id",
				event.SourceProviderGroupID,
			)
		}
	}

	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result
}

func writeDualHead(destination hash.Hash, prefix string, head Head) {
	writeDualUint64(destination, prefix+"number", head.Number)
	writeDualString(destination, prefix+"hash", head.Hash)
	writeDualTime(destination, prefix+"timestamp", head.Timestamp)
	writeDualString(
		destination,
		prefix+"network_identity",
		head.NetworkIdentity,
	)
	writeDualBytes(
		destination,
		prefix+"network_response_sha256",
		head.NetworkResponseSHA256[:],
	)
	writeDualBytes(
		destination,
		prefix+"head_response_sha256",
		head.HeadResponseSHA256[:],
	)
}

func writeDualSourceBlock(
	destination hash.Hash,
	prefix string,
	block Block,
) {
	writeDualUint64(destination, prefix+"number", block.Number)
	writeDualString(destination, prefix+"hash", block.Hash)
	writeDualString(destination, prefix+"parent_hash", block.ParentHash)
	writeDualTime(destination, prefix+"timestamp", block.Timestamp)
	writeDualUint64(
		destination,
		prefix+"transaction_count",
		uint64(block.TransactionCount),
	)
	writeDualUint64(
		destination,
		prefix+"page_count",
		uint64(block.PageCount),
	)
	writeDualBytes(
		destination,
		prefix+"network_response_sha256",
		block.NetworkResponseSHA256[:],
	)
	writeDualBytes(
		destination,
		prefix+"header_response_sha256",
		block.HeaderResponseSHA256[:],
	)
	writeDualBytes(
		destination,
		prefix+"transaction_count_response_sha256",
		block.TransactionCountResponseSHA256[:],
	)
	writeDualBytes(
		destination,
		prefix+"receipts_response_sha256",
		block.ReceiptsResponseSHA256[:],
	)

	transfers := append([]Transfer(nil), block.Transfers...)
	slices.SortFunc(transfers, func(left, right Transfer) int {
		if comparison := strings.Compare(
			left.TransactionID,
			right.TransactionID,
		); comparison != 0 {
			return comparison
		}
		if left.EventIndex < right.EventIndex {
			return -1
		}
		if left.EventIndex > right.EventIndex {
			return 1
		}
		return 0
	})
	for eventIndex, transfer := range transfers {
		writeDualTransfer(
			destination,
			fmt.Sprintf("%sevent.%d.", prefix, eventIndex),
			transfer,
		)
	}
}

func writeDualTransfer(
	destination hash.Hash,
	prefix string,
	transfer Transfer,
) {
	writeDualString(
		destination,
		prefix+"transaction_id",
		transfer.TransactionID,
	)
	writeDualUint64(
		destination,
		prefix+"event_index",
		uint64(transfer.EventIndex),
	)
	writeDualString(destination, prefix+"contract", transfer.Contract)
	writeDualBytes(
		destination,
		prefix+"contract_payload",
		transfer.ContractPayload[:],
	)
	writeDualString(destination, prefix+"from", transfer.From)
	writeDualBytes(
		destination,
		prefix+"from_payload",
		transfer.FromPayload[:],
	)
	writeDualString(destination, prefix+"to", transfer.To)
	writeDualBytes(
		destination,
		prefix+"to_payload",
		transfer.ToPayload[:],
	)
	writeDualString(
		destination,
		prefix+"amount_atomic",
		transfer.AmountAtomic,
	)
	writeDualString(
		destination,
		prefix+"amount_decimal",
		transfer.AmountDecimal,
	)
}

func writeDualTime(
	destination hash.Hash,
	label string,
	value time.Time,
) {
	writeDualUint64(destination, label, uint64(value.UTC().UnixMilli()))
}

func writeDualUint64(
	destination hash.Hash,
	label string,
	value uint64,
) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	writeDualBytes(destination, label, encoded[:])
}

func writeDualString(
	destination hash.Hash,
	label string,
	value string,
) {
	writeDualBytes(destination, label, []byte(value))
}

func writeDualBytes(
	destination hash.Hash,
	label string,
	value []byte,
) {
	writeDigestField(destination, []byte(label))
	writeDigestField(destination, value)
}
