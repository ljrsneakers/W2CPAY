// Package rates provides provider-neutral trusted market-rate acquisition.
//
// It deliberately contains no HTTP credentials, database persistence, or
// payment pricing policy. Those remain at composition and persistence
// boundaries.
package rates

import "errors"

var (
	ErrInvalidConfiguration = errors.New(
		"invalid rate provider configuration",
	)
	ErrDuplicateProvider   = errors.New("duplicate rate provider")
	ErrInvalidPair         = errors.New("invalid rate pair")
	ErrInvalidDecimal      = errors.New("invalid decimal")
	ErrInvalidDirection    = errors.New("invalid rate direction")
	ErrInvalidRounding     = errors.New("invalid decimal rounding mode")
	ErrInvalidEvidence     = errors.New("invalid rate evidence")
	ErrInvalidSample       = errors.New("invalid rate sample")
	ErrInvalidObservation  = errors.New("invalid rate observation")
	ErrObservationConflict = errors.New(
		"conflicting rate observation",
	)
	ErrNoProvider  = errors.New("no rate provider supports the pair")
	ErrUnavailable = errors.New("trusted rate is unavailable")
)
