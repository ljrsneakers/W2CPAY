// Package discoveryrecovery exposes the fail-closed operator contract used to
// recover a canonical discovery promotion which stopped in BLOCKED state.
// It deliberately has no "skip", "latest", or direct payment mutation input.
package discoveryrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	dbPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

type Digest [sha256.Size]byte

// Scope identifies one exact blocked generation. Anchors and ReplayRoot bind
// recovery to reviewed chain evidence rather than whichever incident is latest.
type Scope struct {
	IncidentID, PromotionID, AggregationID string
	Generation                             int64
	OldAnchorBlock, NewAnchorBlock         int64
	OldAnchorHash, NewAnchorHash           Digest
	ReplayRoot                             Digest
}

func (s Scope) Validate() error {
	if !uuidPattern.MatchString(s.IncidentID) || !uuidPattern.MatchString(s.PromotionID) || !uuidPattern.MatchString(s.AggregationID) ||
		s.Generation < 1 || s.OldAnchorBlock < 0 || s.NewAnchorBlock < s.OldAnchorBlock ||
		s.OldAnchorHash == (Digest{}) || s.NewAnchorHash == (Digest{}) || s.ReplayRoot == (Digest{}) {
		return errors.New("invalid discovery recovery scope")
	}
	return nil
}

func ParseDigest(value string) (Digest, error) {
	var out Digest
	if len(value) != 64 || value != strings.ToLower(value) {
		return out, errors.New("invalid SHA-256")
	}
	b, err := hex.DecodeString(value)
	if err != nil {
		return out, errors.New("invalid SHA-256")
	}
	copy(out[:], b)
	if out == (Digest{}) {
		return Digest{}, errors.New("invalid SHA-256")
	}
	return out, nil
}

func ParseUUID(value string) (string, error) {
	if !uuidPattern.MatchString(value) {
		return "", errors.New("invalid UUID")
	}
	return value, nil
}

func ParseDatabase(value string) (string, error) {
	if !dbPattern.MatchString(value) {
		return "", errors.New("invalid expected database")
	}
	return value, nil
}

func ParseReason(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) < 16 || len(value) > 512 {
		return "", errors.New("invalid recovery reason")
	}
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return "", errors.New("invalid recovery reason")
		}
	}
	return value, nil
}

// MutationEnvelope is included in every mutating command result. Those facts
// are fixed by the command contract and cannot be supplied by an operator.
type MutationEnvelope struct {
	PaymentsChanged    bool `json:"payments_changed"`
	FulfillmentChanged bool `json:"fulfillment_changed"`
}

func NoMoneyMutation() MutationEnvelope { return MutationEnvelope{} }
