package chainscanner

import "errors"

const (
	maxCommitEvents            = 10_000
	maxCommitManifestJSONBytes = 768 << 10
	maxCommitEventsJSONBytes   = 7 << 20
)

var ErrCommitBudgetExceeded = errors.New(
	"chain discovery commit payload budget exceeded",
)

// fitBatchToCommitBudget returns the longest non-empty, whole-block prefix
// accepted by the database commit contract. A block is never split because
// doing so would make the block manifest claim completeness for partial event
// evidence.
func fitBatchToCommitBudget(batch Batch, claim Claim) (Batch, error) {
	if err := claim.ValidateV1(4 << 20); err != nil {
		return Batch{}, err
	}
	if err := batch.ValidateV1(claim); err != nil {
		return Batch{}, err
	}

	prefixLimit := min(len(batch.Blocks), maxCommitBlocks)
	eventCount := 0
	eventLimitedPrefix := 0
	for index := 0; index < prefixLimit; index++ {
		blockEvents := len(batch.Blocks[index].Transfers)
		if blockEvents > maxCommitEvents-eventCount {
			break
		}
		eventCount += blockEvents
		eventLimitedPrefix = index + 1
	}
	if eventLimitedPrefix == 0 {
		return Batch{}, ErrCommitBudgetExceeded
	}

	firstFits, err := commitPrefixFitsByteBudget(batch, 1)
	if err != nil {
		return Batch{}, err
	}
	if !firstFits {
		return Batch{}, ErrCommitBudgetExceeded
	}

	longest := 1
	if eventLimitedPrefix > 1 {
		allFit, err := commitPrefixFitsByteBudget(
			batch,
			eventLimitedPrefix,
		)
		if err != nil {
			return Batch{}, err
		}
		if allFit {
			longest = eventLimitedPrefix
		} else {
			// Prefix byte sizes are monotonic: appending a block only adds a
			// manifest item and zero or more event items. Keep lower as the
			// greatest known fitting prefix and upper as a known failure.
			lower := 1
			upper := eventLimitedPrefix
			for lower+1 < upper {
				middle := lower + (upper-lower)/2
				fits, err := commitPrefixFitsByteBudget(
					batch,
					middle,
				)
				if err != nil {
					return Batch{}, err
				}
				if fits {
					lower = middle
				} else {
					upper = middle
				}
			}
			longest = lower
		}
	}

	result := batch
	result.Blocks = make([]Block, longest)
	for index := range result.Blocks {
		result.Blocks[index] = batch.Blocks[index].clone()
	}
	result.ScanThroughBlock = result.Blocks[longest-1].Number
	if err := result.ValidateV1(claim); err != nil {
		return Batch{}, err
	}
	return result, nil
}

func commitPrefixFitsByteBudget(
	batch Batch,
	blockCount int,
) (bool, error) {
	candidate := batch
	candidate.Blocks = batch.Blocks[:blockCount]
	candidate.ScanThroughBlock = candidate.Blocks[blockCount-1].Number
	manifest, events, err := marshalBatch(candidate)
	if err != nil {
		return false, err
	}
	return len(manifest) <= maxCommitManifestJSONBytes &&
		len(events) <= maxCommitEventsJSONBytes, nil
}
