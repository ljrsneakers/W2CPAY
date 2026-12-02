package schema56projection

import "crypto/sha256"

// EncodeLegacyV28ExactPaidAllocationV1 reuses the frozen Freeze-C legacy row
// bytes for the one exact-paid V28 allocation. It narrows the generic legacy
// projection to the TRON contract-1 branch and the single post-lock owner
// timestamp used by the exact-paid generation. The result is a receipt
// constituent, not standalone discovery or writer authority.
func EncodeLegacyV28ExactPaidAllocationV1(value Allocation) (RowEncoding, error) {
	if !value.InvoiceID.Valid() || value.Network != "TRON" ||
		value.MatchContractVersion != 1 || value.MatchMethod != "EXACT_AMOUNT" ||
		!value.ConfirmedAt.Equal(value.CreatedAt) {
		return RowEncoding{}, ErrInvalidProjection
	}
	normalized, err := normalizeAllocation(value.InvoiceID, value)
	if err != nil {
		return RowEncoding{}, err
	}
	preimage := encodeAllocationRow(normalized)
	return RowEncoding{
		Preimage: preimage,
		Digest:   Digest(sha256.Sum256(preimage)),
	}, nil
}
