package v3funding

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"time"
)

const DigestDomain = "W2CPAY/M55/V3-FUNDING-EVIDENCE\x00"

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type DigestFields struct {
	Invoice, Intent, Reservation, Wallet, Compliance, Transaction, Provenance string
	Aggregation, Promotion, Activation, Finality, Policy                      string
	Expected, PriorReceived, Allocated                                        string
	Sequence                                                                  string
	EligibilityClass, AssertionClock                                          string
}

func Digest(f DigestFields) (string, error) {
	v := []string{f.Invoice, f.Intent, f.Reservation, f.Wallet, f.Compliance, f.Transaction, f.Provenance, f.Aggregation, f.Promotion, f.Activation, f.Finality, f.Policy, f.Expected, f.PriorReceived, f.Allocated, f.Sequence, f.EligibilityClass, f.AssertionClock}
	for _, x := range v[:12] {
		if !canonicalUUID.MatchString(x) {
			return "", errors.New("non-canonical evidence identifier")
		}
	}
	for _, x := range v[12:15] {
		if _, e := ParseAtomic(x); e != nil {
			return "", e
		}
	}
	n, e := strconv.ParseUint(f.Sequence, 10, 64)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != f.Sequence {
		return "", errors.New("non-canonical sequence")
	}
	if !validEligibility(f.EligibilityClass) {
		return "", errors.New("invalid eligibility class")
	}
	c, e := time.Parse(time.RFC3339Nano, f.AssertionClock)
	if e != nil || c.Location() != time.UTC || c.Format(time.RFC3339Nano) != f.AssertionClock {
		return "", errors.New("non-canonical UTC assertion clock")
	}
	h := sha256.New()
	h.Write([]byte(DigestDomain))
	var b [8]byte
	for _, x := range v {
		binary.BigEndian.PutUint64(b[:], uint64(len(x)))
		h.Write(b[:])
		h.Write([]byte(x))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
