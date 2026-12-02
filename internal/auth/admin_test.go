package auth

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestInitialAdminValidation(t *testing.T) {
	valid := InitialAdmin{
		Username: "platform-admin",
		Email:    "admin@example.com",
		Password: []byte("strong-password-for-bootstrap"),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}

	cases := []InitialAdmin{
		{Username: "../bad", Email: valid.Email, Password: valid.Password},
		{Username: valid.Username, Email: "not-an-email", Password: valid.Password},
		{Username: valid.Username, Email: valid.Email, Password: []byte("short")},
	}
	for _, input := range cases {
		if err := input.Validate(); err == nil {
			t.Errorf("invalid input accepted: %+v", input)
		}
	}
}

func TestMapBootstrapDatabaseError(t *testing.T) {
	t.Run("already initialized", func(t *testing.T) {
		err := mapBootstrapDatabaseError(&pgconn.PgError{
			Code:           "23505",
			ConstraintName: "uq_initial_super_admin",
		})
		if !errors.Is(err, ErrAdminAlreadyInitialized) {
			t.Fatalf("expected ErrAdminAlreadyInitialized, got %v", err)
		}
	})

	t.Run("system role missing", func(t *testing.T) {
		err := mapBootstrapDatabaseError(&pgconn.PgError{
			Code:           "55000",
			ConstraintName: "ck_initial_super_admin_role",
		})
		if !errors.Is(err, ErrSuperAdminRoleMissing) {
			t.Fatalf("expected ErrSuperAdminRoleMissing, got %v", err)
		}
	})

	t.Run("unrelated unique violation remains wrapped", func(t *testing.T) {
		source := &pgconn.PgError{
			Code:           "23505",
			ConstraintName: "uq_users_email",
		}
		err := mapBootstrapDatabaseError(source)
		if errors.Is(err, ErrAdminAlreadyInitialized) {
			t.Fatalf("unrelated unique violation was misclassified: %v", err)
		}
		if !errors.Is(err, source) {
			t.Fatalf("database error was not retained: %v", err)
		}
	})
}
