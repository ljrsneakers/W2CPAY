package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidAdminAuthorizationResolverConfig = errors.New("invalid administrator authorization resolver configuration")
	ErrInvalidAdminAuthorizationRequest        = errors.New("invalid administrator authorization request")
	ErrAdminAuthorizationUnavailable           = errors.New("administrator authorization unavailable")
	ErrAdminAuthorizationPrincipalNotActive    = errors.New("administrator authorization principal is not active")
)

const (
	maxAdminAuthorizationJSONBytes = 1 << 20
	maxAdminPermissionCatalogItems = 512
	maxAdminRoleAssignments        = 256
	maxAdminPermissionGrants       = 4096
)

const resolveAdminAuthorizationSQL = `
	SELECT
		u.id::text,
		u.username::text,
		u.email::text,
		COALESCE(
			(
				SELECT jsonb_agg(
					bounded_permission.code
					ORDER BY bounded_permission.code
				)
				FROM (
					SELECT p.code
					FROM auth.permissions AS p
					ORDER BY p.code
					LIMIT $2
				) AS bounded_permission
			),
			'[]'::jsonb
		),
		COALESCE(
			(
				SELECT jsonb_agg(
					jsonb_build_object(
						'code', assigned_role.code,
						'scope', assigned_role.scope,
						'merchant_id', assigned_role.merchant_id
					)
					ORDER BY
						assigned_role.code,
						assigned_role.scope,
						assigned_role.merchant_id
				)
				FROM (
					SELECT DISTINCT
						r.code,
						r.scope_type AS scope,
						COALESCE(urb.merchant_id::text, '') AS merchant_id
					FROM auth.user_role_bindings AS urb
					JOIN auth.roles AS r
					  ON r.id = urb.role_id
					LEFT JOIN merchant.merchants AS m
					  ON m.id = urb.merchant_id
					WHERE urb.user_id = u.id
					  AND urb.scope = '{}'::jsonb
					  AND (
						  (
							  r.scope_type = 'PLATFORM'
							  AND urb.merchant_id IS NULL
						  )
						  OR (
							  r.scope_type = 'MERCHANT'
							  AND urb.merchant_id IS NOT NULL
							  AND m.status = 'ACTIVE'
						  )
					  )
					ORDER BY
						r.code,
						r.scope_type,
						COALESCE(urb.merchant_id::text, '')
					LIMIT $3
				) AS assigned_role
			),
			'[]'::jsonb
		),
		COALESCE(
			(
				SELECT jsonb_agg(
					jsonb_build_object(
						'permission', g.permission,
						'scope', g.scope,
						'merchant_id', g.merchant_id
					)
					ORDER BY g.permission, g.scope, g.merchant_id
				)
				FROM (
					SELECT DISTINCT
						p.code AS permission,
						r.scope_type AS scope,
						COALESCE(urb.merchant_id::text, '') AS merchant_id
					FROM auth.user_role_bindings AS urb
					JOIN auth.roles AS r
					  ON r.id = urb.role_id
					JOIN auth.role_permissions AS rp
					  ON rp.role_id = r.id
					JOIN auth.permissions AS p
					  ON p.id = rp.permission_id
					LEFT JOIN merchant.merchants AS m
					  ON m.id = urb.merchant_id
					WHERE urb.user_id = u.id
					  AND urb.scope = '{}'::jsonb
					  AND (
						  (
							  r.scope_type = 'PLATFORM'
							  AND urb.merchant_id IS NULL
						  )
						  OR (
							  r.scope_type = 'MERCHANT'
							  AND urb.merchant_id IS NOT NULL
							  AND m.status = 'ACTIVE'
						  )
					  )
					ORDER BY
						p.code,
						r.scope_type,
						COALESCE(urb.merchant_id::text, '')
					LIMIT $4
				) AS g
			),
			'[]'::jsonb
		)
	FROM auth.users AS u
	WHERE u.id = $1::uuid
	  AND u.status = 'ACTIVE'
	  AND u.two_factor_enabled
	  AND (
		  u.locked_until IS NULL
		  OR u.locked_until <= statement_timestamp()
	  )
`

type adminAuthorizationRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// AdminAuthorizationPrincipal contains only live database identity data and a
// permission snapshot resolved for the current request. Role names and access
// token claims never become authorization authority.
type AdminAuthorizationPrincipal struct {
	UserID        string
	Username      string
	Email         string
	Roles         []AdminRoleAssignment
	Authorization *Authorization
}

// AdminRoleAssignment is a live role binding resolved from PostgreSQL. It is
// informational only: authorization decisions continue to use the immutable
// effective permission snapshot, never a role code supplied by a token or
// request.
type AdminRoleAssignment struct {
	Code       string               `json:"code"`
	Scope      PermissionGrantScope `json:"scope"`
	MerchantID string               `json:"merchant_id"`
}

// PostgresAdminAuthorizationResolver resolves the current RBAC catalog and
// role bindings through one PostgreSQL statement. Callers own the context
// deadline; the resolver never substitutes a background context or extends it.
type PostgresAdminAuthorizationResolver struct {
	queryer adminAuthorizationRowQuerier
}

type resolvedPermissionGrant struct {
	Permission string               `json:"permission"`
	Scope      PermissionGrantScope `json:"scope"`
	MerchantID string               `json:"merchant_id"`
}

func NewPostgresAdminAuthorizationResolver(
	pool *pgxpool.Pool,
) (*PostgresAdminAuthorizationResolver, error) {
	if pool == nil {
		return nil, ErrInvalidAdminAuthorizationResolverConfig
	}
	return newPostgresAdminAuthorizationResolver(pool)
}

func newPostgresAdminAuthorizationResolver(
	queryer adminAuthorizationRowQuerier,
) (*PostgresAdminAuthorizationResolver, error) {
	if queryer == nil {
		return nil, ErrInvalidAdminAuthorizationResolverConfig
	}
	return &PostgresAdminAuthorizationResolver{queryer: queryer}, nil
}

// Resolve loads a live administrator and effective Platform/Merchant
// permissions from PostgreSQL for one request.
//
// A deleted, disabled, locked, or MFA-disabled user is not an active
// principal. Missing bindings and bindings whose referenced merchant is not
// ACTIVE contribute no grants. Non-empty binding scope is also denied until a
// narrower scope evaluator exists, so an unimplemented Store restriction can
// never be widened into Merchant authority.
func (resolver *PostgresAdminAuthorizationResolver) Resolve(
	ctx context.Context,
	userID string,
) (AdminAuthorizationPrincipal, error) {
	if resolver == nil || resolver.queryer == nil {
		return AdminAuthorizationPrincipal{}, ErrAdminAuthorizationUnavailable
	}
	if ctx == nil {
		return AdminAuthorizationPrincipal{}, ErrInvalidAdminAuthorizationRequest
	}
	if err := ctx.Err(); err != nil {
		return AdminAuthorizationPrincipal{}, err
	}
	if !isCanonicalUUIDv7(userID) {
		return AdminAuthorizationPrincipal{}, ErrInvalidAdminAuthorizationRequest
	}

	var (
		principal      AdminAuthorizationPrincipal
		permissionJSON []byte
		roleJSON       []byte
		grantJSON      []byte
	)
	err := resolver.queryer.QueryRow(
		ctx,
		resolveAdminAuthorizationSQL,
		userID,
		maxAdminPermissionCatalogItems+1,
		maxAdminRoleAssignments+1,
		maxAdminPermissionGrants+1,
	).Scan(
		&principal.UserID,
		&principal.Username,
		&principal.Email,
		&permissionJSON,
		&roleJSON,
		&grantJSON,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminAuthorizationPrincipal{},
			ErrAdminAuthorizationPrincipalNotActive
	}
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return AdminAuthorizationPrincipal{}, contextErr
		}
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: resolve live grants",
			ErrAdminAuthorizationUnavailable,
		)
	}
	if principal.UserID != userID ||
		!isCanonicalUUIDv7(principal.UserID) ||
		!validResolvedAdminIdentity(principal.Username, principal.Email) {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid live principal result",
			ErrAdminAuthorizationUnavailable,
		)
	}

	var knownPermissions []string
	if err := decodeAdminAuthorizationJSON(permissionJSON, &knownPermissions); err != nil {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid permission catalog result",
			ErrAdminAuthorizationUnavailable,
		)
	}
	if len(knownPermissions) > maxAdminPermissionCatalogItems {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: permission catalog exceeds limit",
			ErrAdminAuthorizationUnavailable,
		)
	}
	var resolvedRoles []AdminRoleAssignment
	if err := decodeAdminAuthorizationJSON(roleJSON, &resolvedRoles); err != nil {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid role assignment result",
			ErrAdminAuthorizationUnavailable,
		)
	}
	if len(resolvedRoles) > maxAdminRoleAssignments {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: role assignments exceed limit",
			ErrAdminAuthorizationUnavailable,
		)
	}
	principal.Roles, err = normalizeAdminRoleAssignments(resolvedRoles)
	if err != nil {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid resolved role assignments",
			ErrAdminAuthorizationUnavailable,
		)
	}
	var resolvedGrants []resolvedPermissionGrant
	if err := decodeAdminAuthorizationJSON(grantJSON, &resolvedGrants); err != nil {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid permission grant result",
			ErrAdminAuthorizationUnavailable,
		)
	}
	if len(resolvedGrants) > maxAdminPermissionGrants {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: permission grants exceed limit",
			ErrAdminAuthorizationUnavailable,
		)
	}
	grants := make([]PermissionGrant, 0, len(resolvedGrants))
	for _, grant := range resolvedGrants {
		grants = append(grants, PermissionGrant{
			Permission: grant.Permission,
			Scope:      grant.Scope,
			MerchantID: grant.MerchantID,
		})
	}

	authorization, err := NewAuthorization(knownPermissions, grants)
	if err != nil {
		return AdminAuthorizationPrincipal{}, fmt.Errorf(
			"%w: invalid resolved authorization",
			ErrAdminAuthorizationUnavailable,
		)
	}
	principal.Authorization = authorization
	return principal, nil
}

func normalizeAdminRoleAssignments(
	assignments []AdminRoleAssignment,
) ([]AdminRoleAssignment, error) {
	if len(assignments) == 0 {
		return nil, nil
	}

	normalized := make([]AdminRoleAssignment, len(assignments))
	seen := make(map[AdminRoleAssignment]struct{}, len(assignments))
	for index, assignment := range assignments {
		if !isValidAdminRoleCode(assignment.Code) {
			return nil, ErrAdminAuthorizationUnavailable
		}
		switch assignment.Scope {
		case PermissionGrantScopePlatform:
			if assignment.MerchantID != "" {
				return nil, ErrAdminAuthorizationUnavailable
			}
		case PermissionGrantScopeMerchant:
			if !isCanonicalRFCUUID(assignment.MerchantID) {
				return nil, ErrAdminAuthorizationUnavailable
			}
		default:
			return nil, ErrAdminAuthorizationUnavailable
		}
		if _, duplicate := seen[assignment]; duplicate {
			return nil, ErrAdminAuthorizationUnavailable
		}
		seen[assignment] = struct{}{}
		normalized[index] = assignment
	}
	sort.Slice(normalized, func(left, right int) bool {
		first := normalized[left]
		second := normalized[right]
		if first.Code != second.Code {
			return first.Code < second.Code
		}
		if first.Scope != second.Scope {
			return permissionScopeRank(first.Scope) <
				permissionScopeRank(second.Scope)
		}
		return first.MerchantID < second.MerchantID
	})
	return normalized, nil
}

func isValidAdminRoleCode(code string) bool {
	if len(code) < 3 || len(code) > 64 ||
		code[0] < 'A' || code[0] > 'Z' ||
		code[len(code)-1] == '_' {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(code) {
		switch {
		case character >= 'A' && character <= 'Z':
			previousUnderscore = false
		case character >= '0' && character <= '9':
			previousUnderscore = false
		case character == '_' && !previousUnderscore:
			previousUnderscore = true
		default:
			return false
		}
	}
	return true
}

func validResolvedAdminIdentity(username string, email string) bool {
	usernameLength := utf8.RuneCountInString(username)
	emailLength := utf8.RuneCountInString(email)
	return utf8.ValidString(username) &&
		utf8.ValidString(email) &&
		usernameLength >= 3 &&
		usernameLength <= 64 &&
		emailLength >= 3 &&
		emailLength <= 254 &&
		strings.TrimSpace(username) == username &&
		strings.TrimSpace(email) == email
}

func decodeAdminAuthorizationJSON(encoded []byte, target any) error {
	if len(encoded) > maxAdminAuthorizationJSONBytes {
		return errors.New("authorization JSON exceeds limit")
	}
	trimmed := bytes.TrimSpace(encoded)
	if len(trimmed) < 2 ||
		trimmed[0] != '[' ||
		trimmed[len(trimmed)-1] != ']' ||
		target == nil {
		return errors.New("empty authorization JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("multiple authorization JSON values")
	}
	return nil
}
