package auth

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	maxPermissionComponentLength = 64
	maxPermissionCodeLength      = maxPermissionComponentLength*2 + 1
)

var (
	ErrInvalidPermissionCode       = errors.New("invalid permission code")
	ErrUnknownPermission           = errors.New("unknown permission")
	ErrInvalidPermissionGrant      = errors.New("invalid permission grant")
	ErrInvalidPermissionGrantScope = errors.New("invalid permission grant scope")
)

// PermissionGrantScope identifies the resource boundary at which a trusted
// role resolver assigned a permission.
type PermissionGrantScope string

const (
	PermissionGrantScopePlatform PermissionGrantScope = "PLATFORM"
	PermissionGrantScopeMerchant PermissionGrantScope = "MERCHANT"
)

// PermissionGrant is an already-resolved permission assignment. Role names
// and untrusted token claims are deliberately not part of this model.
type PermissionGrant struct {
	Permission string
	Scope      PermissionGrantScope
	MerchantID string
}

// Authorization is an immutable, request-safe snapshot of known permissions
// and trusted effective grants.
//
// The zero value and a nil *Authorization both deny every request.
type Authorization struct {
	knownPermissions     map[string]struct{}
	platformPermissions  map[string]struct{}
	merchantPermissions  map[string]map[string]struct{}
	effectivePermissions []PermissionGrant
}

// NewAuthorization builds a fail-closed authorization snapshot. The caller
// must resolve roles through a trusted source before constructing grants; this
// function never accepts role strings from an access token as authority.
func NewAuthorization(
	knownPermissions []string,
	grants []PermissionGrant,
) (*Authorization, error) {
	authorization := &Authorization{
		knownPermissions:    make(map[string]struct{}, len(knownPermissions)),
		platformPermissions: make(map[string]struct{}),
		merchantPermissions: make(map[string]map[string]struct{}),
	}

	for _, permission := range knownPermissions {
		if !isValidPermissionCode(permission) {
			return nil, fmt.Errorf(
				"%w: catalog contains %q",
				ErrInvalidPermissionCode,
				permission,
			)
		}
		authorization.knownPermissions[permission] = struct{}{}
	}

	uniqueGrants := make(map[PermissionGrant]struct{}, len(grants))
	for _, grant := range grants {
		if !isValidPermissionCode(grant.Permission) {
			return nil, fmt.Errorf(
				"%w: grant contains %q",
				ErrInvalidPermissionCode,
				grant.Permission,
			)
		}
		if _, known := authorization.knownPermissions[grant.Permission]; !known {
			return nil, fmt.Errorf("%w: %s", ErrUnknownPermission, grant.Permission)
		}
		switch grant.Scope {
		case PermissionGrantScopePlatform:
			if grant.MerchantID != "" {
				return nil, fmt.Errorf(
					"%w: platform grant must not contain a merchant ID",
					ErrInvalidPermissionGrant,
				)
			}
			authorization.platformPermissions[grant.Permission] = struct{}{}
		case PermissionGrantScopeMerchant:
			if !isCanonicalRFCUUID(grant.MerchantID) {
				return nil, fmt.Errorf(
					"%w: merchant grant requires a canonical RFC UUID",
					ErrInvalidPermissionGrant,
				)
			}
			permissions := authorization.merchantPermissions[grant.MerchantID]
			if permissions == nil {
				permissions = make(map[string]struct{})
				authorization.merchantPermissions[grant.MerchantID] = permissions
			}
			permissions[grant.Permission] = struct{}{}
		default:
			return nil, fmt.Errorf(
				"%w: %q",
				ErrInvalidPermissionGrantScope,
				grant.Scope,
			)
		}
		uniqueGrants[grant] = struct{}{}
	}

	authorization.effectivePermissions = make([]PermissionGrant, 0, len(uniqueGrants))
	for grant := range uniqueGrants {
		authorization.effectivePermissions = append(authorization.effectivePermissions, grant)
	}
	sort.Slice(authorization.effectivePermissions, func(left, right int) bool {
		first := authorization.effectivePermissions[left]
		second := authorization.effectivePermissions[right]
		if first.Permission != second.Permission {
			return first.Permission < second.Permission
		}
		if first.Scope != second.Scope {
			return permissionScopeRank(first.Scope) < permissionScopeRank(second.Scope)
		}
		return first.MerchantID < second.MerchantID
	})

	return authorization, nil
}

// Allows determines whether permission applies to the requested resource.
//
// A nil merchantID denotes a platform resource. A non-nil merchantID must be a
// lowercase canonical RFC UUID and denotes exactly that merchant. Platform
// grants apply to both resource kinds; merchant grants never apply to platform
// resources or to a different merchant.
func (authorization *Authorization) Allows(permission string, merchantID *string) bool {
	if authorization == nil || !isValidPermissionCode(permission) {
		return false
	}
	if _, known := authorization.knownPermissions[permission]; !known {
		return false
	}
	if _, allowed := authorization.platformPermissions[permission]; allowed {
		if merchantID == nil || isCanonicalRFCUUID(*merchantID) {
			return true
		}
		return false
	}
	if merchantID == nil || !isCanonicalRFCUUID(*merchantID) {
		return false
	}
	permissions := authorization.merchantPermissions[*merchantID]
	if permissions == nil {
		return false
	}
	_, allowed := permissions[permission]
	return allowed
}

// EffectivePermissions returns a defensive copy in deterministic order:
// permission code, platform before merchant scope, then merchant UUID.
func (authorization *Authorization) EffectivePermissions() []PermissionGrant {
	if authorization == nil || len(authorization.effectivePermissions) == 0 {
		return nil
	}
	result := make([]PermissionGrant, len(authorization.effectivePermissions))
	copy(result, authorization.effectivePermissions)
	return result
}

func permissionScopeRank(scope PermissionGrantScope) int {
	if scope == PermissionGrantScopePlatform {
		return 0
	}
	return 1
}

func isValidPermissionCode(permission string) bool {
	if len(permission) < 3 || len(permission) > maxPermissionCodeLength ||
		strings.Count(permission, ".") != 1 {
		return false
	}
	separator := strings.IndexByte(permission, '.')
	return isValidPermissionComponent(permission[:separator]) &&
		isValidPermissionComponent(permission[separator+1:])
}

func isValidPermissionComponent(component string) bool {
	if len(component) == 0 || len(component) > maxPermissionComponentLength ||
		component[0] < 'a' || component[0] > 'z' ||
		component[len(component)-1] == '_' {
		return false
	}
	previousUnderscore := false
	for _, character := range []byte(component) {
		switch {
		case character >= 'a' && character <= 'z':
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
