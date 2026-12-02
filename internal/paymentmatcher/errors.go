package paymentmatcher

import (
	"context"
	"errors"
)

func fatalError(err error) bool {
	return errors.Is(err, ErrInvalidConfiguration) ||
		errors.Is(err, ErrInvalidContract)
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, ErrInvalidConfiguration):
		return "configuration"
	case errors.Is(err, ErrInvalidContract):
		return "contract"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrDatabaseUnavailable):
		return "database"
	default:
		return "dependency"
	}
}
