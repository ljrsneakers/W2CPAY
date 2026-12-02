// Package rateproviders adapts explicitly trusted public market-data products
// to the provider-neutral rates contract.
package rateproviders

import "errors"

var (
	ErrInvalidConfiguration = errors.New(
		"invalid trusted rate provider configuration",
	)
	ErrRequestFailed   = errors.New("trusted rate provider request failed")
	ErrInvalidResponse = errors.New(
		"invalid trusted rate provider response",
	)
	ErrHTTPStatus = errors.New(
		"trusted rate provider returned an unsuccessful status",
	)
)

// HTTPStatusError exposes only a numeric status. Provider response bodies,
// headers, and dependency errors are deliberately excluded.
type HTTPStatusError struct {
	StatusCode int
}

func (status *HTTPStatusError) Error() string {
	return ErrHTTPStatus.Error()
}

func (status *HTTPStatusError) Unwrap() error {
	return ErrHTTPStatus
}

func StatusCode(err error) (int, bool) {
	var status *HTTPStatusError
	if !errors.As(err, &status) ||
		status == nil ||
		status.StatusCode < 100 ||
		status.StatusCode > 599 {
		return 0, false
	}
	return status.StatusCode, true
}
