package auth

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

var (
	ErrAdminAlreadyInitialized = errors.New("a super administrator already exists")
	ErrSuperAdminRoleMissing   = errors.New("the system super administrator role is unavailable")
	usernamePattern            = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)
)

type InitialAdmin struct {
	Username string
	Email    string
	Password []byte
}

func (input InitialAdmin) Validate() error {
	if !usernamePattern.MatchString(strings.TrimSpace(input.Username)) {
		return errors.New("username must be 3-64 characters using letters, digits, dot, underscore, or hyphen")
	}
	address, err := mail.ParseAddress(strings.TrimSpace(input.Email))
	if err != nil || !strings.EqualFold(address.Address, strings.TrimSpace(input.Email)) {
		return errors.New("email is invalid")
	}
	return validatePassword(input.Password)
}

// CreateInitialAdmin creates exactly one platform super administrator. The
// password is hashed before opening the transaction. A narrowly privileged
// database function atomically creates the user, platform role binding, and
// audit record; the API database role cannot write those tables directly.
func CreateInitialAdmin(
	ctx context.Context,
	pool *pgxpool.Pool,
	input InitialAdmin,
) (createdAdminID string, returnErr error) {
	if pool == nil {
		return "", errors.New("database pool is required")
	}
	if err := input.Validate(); err != nil {
		return "", err
	}
	passwordHash, err := HashPassword(input.Password)
	if err != nil {
		return "", err
	}
	adminID, err := id.NewUUIDv7()
	if err != nil {
		return "", err
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("begin init-admin transaction: %w", err)
	}
	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rollbackErr := tx.Rollback(rollbackCtx); rollbackErr != nil &&
			!errors.Is(rollbackErr, pgx.ErrTxClosed) {
			returnErr = errors.Join(
				returnErr,
				fmt.Errorf("rollback init-admin transaction: %w", rollbackErr),
			)
		}
	}()

	var databaseAdminID string
	if err := tx.QueryRow(ctx, `
		SELECT auth.bootstrap_initial_super_admin(
			$1::uuid,
			$2::text,
			$3::text,
			$4::text
		)
	`,
		adminID,
		strings.ToLower(strings.TrimSpace(input.Username)),
		strings.ToLower(strings.TrimSpace(input.Email)),
		passwordHash,
	).Scan(&databaseAdminID); err != nil {
		return "", mapBootstrapDatabaseError(err)
	}
	if databaseAdminID != adminID {
		return "", errors.New("database returned an unexpected initial administrator ID")
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit initial administrator: %w", err)
	}
	return adminID, nil
}

func mapBootstrapDatabaseError(err error) error {
	var databaseError *pgconn.PgError
	if errors.As(err, &databaseError) {
		switch {
		case databaseError.Code == "23505" &&
			databaseError.ConstraintName == "uq_initial_super_admin":
			return ErrAdminAlreadyInitialized
		case databaseError.Code == "55000" &&
			databaseError.ConstraintName == "ck_initial_super_admin_role":
			return ErrSuperAdminRoleMissing
		}
	}
	return fmt.Errorf("bootstrap initial administrator: %w", err)
}
