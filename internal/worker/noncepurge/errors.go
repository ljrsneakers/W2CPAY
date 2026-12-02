package noncepurge

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrContractViolation marks an impossible database result or incompatible
// deployed schema. Retrying such an error forever would hide a broken security
// boundary, so the Worker fails fast.
var ErrContractViolation = errors.New(
	"runtime evidence maintenance contract violation",
)

func newContractError(message string) error {
	return fmt.Errorf("%w: %s", ErrContractViolation, message)
}

func isFatalError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrContractViolation) {
		return true
	}

	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) {
		return false
	}

	// SQLSTATE class 42 covers undefined functions/relations and insufficient
	// privilege. 3F000 is an invalid schema; 22023 is the function's invalid
	// configuration contract. All require deployment correction, not retry.
	return strings.HasPrefix(postgresError.Code, "42") ||
		postgresError.Code == "3F000" ||
		postgresError.Code == "22023"
}

func postgresSQLState(err error) string {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		return postgresError.Code
	}
	return ""
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, ErrContractViolation):
		return "contract"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case postgresSQLState(err) != "":
		return "postgres"
	default:
		return "dependency"
	}
}
