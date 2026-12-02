package chainscanner

import (
	"crypto/sha256"
	"regexp"
	"strings"
	"time"
)

const (
	ScannerNameTRONUSDTDualMainnet = "TRON_USDT_DUAL_RECEIPTS_V2"

	maxDiscoveryIndependenceValidity = 180 * 24 * time.Hour
)

var operatorKeyPattern = regexp.MustCompile(
	`^[a-z0-9][a-z0-9_.:-]{1,79}$`,
)

// DualSourceClaim is one slot of an owner-approved discovery cohort. The
// operator and trust-domain values are evidence snapshots, not proof of
// real-world independence.
type DualSourceClaim struct {
	Claim
	OperatorKey string
	TrustDomain string
}

// DualClaim is the database-authoritative lease for exactly two fixed provider
// groups. Sources[0] is cohort source A and Sources[1] is source B; PostgreSQL
// requires A's provider-group UUID to sort before B's.
type DualClaim struct {
	ScannerName     string
	CursorID        string
	ChainAssetID    string
	LeaseOwner      string
	LeaseGeneration int64
	LeaseExpiresAt  time.Time

	ScanFromBlock    uint64
	ScanThroughBlock uint64
	NextBlockNumber  uint64

	HasCommittedHistory    bool
	LastCommittedThrough   uint64
	LastCommittedBlockHash string

	DiscoveryCohortID            string
	DiscoveryCohortConfigVersion int32
	IndependenceEvidenceSHA256   [sha256.Size]byte
	IndependenceCheckedAt        time.Time
	IndependenceValidUntil       time.Time

	Sources [2]DualSourceClaim

	ExpectedNetworkIdentity string
	TargetCount             int64
	TargetFingerprintSHA256 [sha256.Size]byte
}

func (claim DualClaim) ValidateV2(
	processMaxResponseBytes int,
) error {
	if processMaxResponseBytes < 64<<10 ||
		processMaxResponseBytes > 4<<20 ||
		claim.ScannerName != ScannerNameTRONUSDTDualMainnet ||
		len(claim.ScannerName) > maxScannerNameLength ||
		!validUUID(claim.CursorID) ||
		!validUUID(claim.ChainAssetID) ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		claim.LeaseExpiresAt.IsZero() ||
		claim.ScanFromBlock < 1 ||
		claim.ScanThroughBlock < claim.ScanFromBlock ||
		claim.ScanThroughBlock-claim.ScanFromBlock+1 >
			maxCommitBlocks ||
		claim.NextBlockNumber < claim.ScanFromBlock ||
		claim.NextBlockNumber > claim.ScanThroughBlock ||
		!validDualCommittedBaseline(claim) ||
		!validUUID(claim.DiscoveryCohortID) ||
		claim.DiscoveryCohortConfigVersion < 1 ||
		!nonzeroDigest(claim.IndependenceEvidenceSHA256) ||
		claim.IndependenceCheckedAt.IsZero() ||
		claim.IndependenceValidUntil.IsZero() ||
		!claim.IndependenceValidUntil.After(
			claim.IndependenceCheckedAt,
		) ||
		claim.IndependenceValidUntil.Sub(
			claim.IndependenceCheckedAt,
		) > maxDiscoveryIndependenceValidity ||
		claim.LeaseExpiresAt.After(
			claim.IndependenceValidUntil,
		) ||
		!claim.LeaseExpiresAt.After(
			claim.IndependenceCheckedAt,
		) ||
		claim.TargetCount < 0 ||
		claim.TargetCount > maxWalletTargets ||
		!nonzeroDigest(claim.TargetFingerprintSHA256) ||
		claim.ExpectedNetworkIdentity == "" {
		return ErrInvalidContract
	}

	for sourceIndex := range claim.Sources {
		source := claim.Sources[sourceIndex]
		if err := source.Claim.validateForScanner(
			ScannerNameTRONUSDTDualMainnet,
			processMaxResponseBytes,
		); err != nil ||
			!operatorKeyPattern.MatchString(source.OperatorKey) ||
			source.OperatorKey != strings.ToLower(source.OperatorKey) ||
			!validPublicHostname(source.TrustDomain) ||
			!dualSourceSharesLease(claim, source.Claim) {
			return ErrInvalidContract
		}
	}

	left := claim.Sources[0]
	right := claim.Sources[1]
	if strings.Compare(
		left.ProviderGroupID,
		right.ProviderGroupID,
	) >= 0 ||
		left.ProviderID == right.ProviderID ||
		left.EndpointID == right.EndpointID ||
		left.OperatorKey == right.OperatorKey ||
		left.TrustDomain == right.TrustDomain {
		return ErrInvalidContract
	}
	return nil
}

func validDualCommittedBaseline(claim DualClaim) bool {
	if !claim.HasCommittedHistory {
		return claim.LastCommittedThrough == 0 &&
			claim.LastCommittedBlockHash == ""
	}
	return claim.LastCommittedThrough >= 1 &&
		claim.LastCommittedThrough ==
			claim.NextBlockNumber-1 &&
		validBlockIdentity(
			claim.LastCommittedThrough,
			claim.LastCommittedBlockHash,
		)
}

func dualSourceSharesLease(
	dual DualClaim,
	source Claim,
) bool {
	return source.ScannerName == dual.ScannerName &&
		source.CursorID == dual.CursorID &&
		source.ChainAssetID == dual.ChainAssetID &&
		source.LeaseOwner == dual.LeaseOwner &&
		source.LeaseGeneration == dual.LeaseGeneration &&
		source.LeaseExpiresAt.Equal(dual.LeaseExpiresAt) &&
		source.ScanFromBlock == dual.ScanFromBlock &&
		source.ScanThroughBlock == dual.ScanThroughBlock &&
		source.NextBlockNumber == dual.NextBlockNumber &&
		source.ExpectedNetworkIdentity ==
			dual.ExpectedNetworkIdentity
}
