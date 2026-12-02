package main

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	// DefaultAdminAccessOperationTimeout bounds the access-token, live-session,
	// and live-RBAC checks as one operation. The derived timeout context is
	// never propagated to downstream handlers.
	DefaultAdminAccessOperationTimeout = 5 * time.Second
	minAdminAccessOperationTimeout     = 100 * time.Millisecond
	maxAdminAccessOperationTimeout     = 15 * time.Second
)

var (
	ErrInvalidAdminAccessMiddleware            = errors.New("invalid administrator access middleware configuration")
	ErrInvalidAdminAccessPolicy                = errors.New("invalid administrator access policy")
	ErrAdminMerchantScopeDenied                = errors.New("administrator merchant scope denied")
	ErrAdminAuthorizedMerchantScopeUnavailable = errors.New("authorized administrator merchant scope unavailable")
)

// AdminAccessRequestAuthenticator is implemented by
// auth.AdminAccessAuthenticator. Keeping this narrow boundary permits
// transport tests without weakening the production authenticator.
type AdminAccessRequestAuthenticator interface {
	AuthenticateRequest(*http.Request) (auth.AdminPrincipal, error)
}

// AdminAuthorizationRequestResolver is implemented by
// auth.PostgresAdminAuthorizationResolver. Every protected request resolves a
// fresh database authorization snapshot; access-token claims are never RBAC
// authority.
type AdminAuthorizationRequestResolver interface {
	Resolve(context.Context, string) (auth.AdminAuthorizationPrincipal, error)
}

// AdminMerchantScopeResolver resolves the Merchant scope of the actual
// requested resource. Implementations must derive it from the resource used by
// the downstream data operation, not from an unrelated caller-supplied
// merchant field.
type AdminMerchantScopeResolver interface {
	ResolveAdminMerchantScope(context.Context, *http.Request) (string, error)
}

var (
	_ AdminAccessRequestAuthenticator    = (*auth.AdminAccessAuthenticator)(nil)
	_ AdminAuthorizationRequestResolver  = (*auth.PostgresAdminAuthorizationResolver)(nil)
	_ auth.AdminRequestPrincipalProvider = AdminRequestPrincipalContextResolver{}
)

type AdminAccessMiddlewareOptions struct {
	OperationTimeout time.Duration
}

// AdminAccessMiddleware authenticates an administrator and resolves live RBAC
// state before exposing a deliberately sanitized principal through a private
// typed request-context value.
type AdminAccessMiddleware struct {
	authenticator    AdminAccessRequestAuthenticator
	authorization    AdminAuthorizationRequestResolver
	operationTimeout time.Duration
}

type adminRequestPrincipalContextKey struct{}

type adminRequestPrincipalContextValue struct {
	principal        auth.AdminRequestPrincipal
	merchantID       string
	hasMerchantScope bool
}

type adminPermissionPolicy struct {
	permission    string
	merchantScope AdminMerchantScopeResolver
}

// AdminRequestPrincipalContextResolver is the only production bridge from the
// private transport context to net/http handlers. It never inspects headers,
// cookies, RemoteAddr, or Gin string-key storage.
type AdminRequestPrincipalContextResolver struct{}

// AdminAuthorizedMerchantScopeContextResolver exposes only the exact Merchant
// scope already used by RequireMerchantPermission. Downstream data access must
// use this value rather than independently reparsing a path or request body.
type AdminAuthorizedMerchantScopeContextResolver struct{}

func NewAdminAccessMiddleware(
	authenticator AdminAccessRequestAuthenticator,
	authorization AdminAuthorizationRequestResolver,
) (*AdminAccessMiddleware, error) {
	return NewAdminAccessMiddlewareWithOptions(
		authenticator,
		authorization,
		AdminAccessMiddlewareOptions{
			OperationTimeout: DefaultAdminAccessOperationTimeout,
		},
	)
}

func NewAdminAccessMiddlewareWithOptions(
	authenticator AdminAccessRequestAuthenticator,
	authorization AdminAuthorizationRequestResolver,
	options AdminAccessMiddlewareOptions,
) (*AdminAccessMiddleware, error) {
	if isNilAdminAccessDependency(authenticator) ||
		isNilAdminAccessDependency(authorization) {
		return nil, ErrInvalidAdminAccessMiddleware
	}
	if options.OperationTimeout == 0 {
		options.OperationTimeout = DefaultAdminAccessOperationTimeout
	}
	if options.OperationTimeout < minAdminAccessOperationTimeout ||
		options.OperationTimeout > maxAdminAccessOperationTimeout ||
		options.OperationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminAccessMiddleware
	}
	return &AdminAccessMiddleware{
		authenticator:    authenticator,
		authorization:    authorization,
		operationTimeout: options.OperationTimeout,
	}, nil
}

// Authenticate returns one complete authentication plus live-authorization
// middleware. Applying this middleware more than once to the same request is a
// configuration error and fails closed with HTTP 503.
func (middleware *AdminAccessMiddleware) Authenticate() (gin.HandlerFunc, error) {
	return middleware.build(nil)
}

// RequirePermission authenticates the request and evaluates a permission for
// a Platform resource.
func (middleware *AdminAccessMiddleware) RequirePermission(
	permission string,
) (gin.HandlerFunc, error) {
	policy, err := newAdminPermissionPolicy(permission, nil)
	if err != nil {
		return nil, err
	}
	return middleware.build(policy)
}

// RequireMerchantPermission authenticates the request and evaluates a
// permission against the Merchant scope resolved for this exact request. The
// same scope becomes available through
// AdminAuthorizedMerchantScopeContextResolver for downstream data access.
func (middleware *AdminAccessMiddleware) RequireMerchantPermission(
	permission string,
	merchantScope AdminMerchantScopeResolver,
) (gin.HandlerFunc, error) {
	if isNilAdminAccessDependency(merchantScope) {
		return nil, ErrInvalidAdminAccessPolicy
	}
	policy, err := newAdminPermissionPolicy(permission, merchantScope)
	if err != nil {
		return nil, err
	}
	return middleware.build(policy)
}

func (middleware *AdminAccessMiddleware) build(
	policy *adminPermissionPolicy,
) (gin.HandlerFunc, error) {
	if middleware == nil ||
		isNilAdminAccessDependency(middleware.authenticator) ||
		isNilAdminAccessDependency(middleware.authorization) ||
		middleware.operationTimeout < minAdminAccessOperationTimeout ||
		middleware.operationTimeout > maxAdminAccessOperationTimeout ||
		middleware.operationTimeout%time.Millisecond != 0 {
		return nil, ErrInvalidAdminAccessMiddleware
	}

	return func(ginContext *gin.Context) {
		if ginContext == nil || ginContext.Request == nil {
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}

		request := ginContext.Request
		originalContext := request.Context()
		if originalContext == nil ||
			originalContext.Value(adminRequestPrincipalContextKey{}) != nil {
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}

		operationContext, cancel := context.WithTimeout(
			originalContext,
			middleware.operationTimeout,
		)
		operationRequest := request.WithContext(operationContext)
		accessPrincipal, err := middleware.authenticator.AuthenticateRequest(
			operationRequest,
		)
		if err != nil {
			operationErr := operationContext.Err()
			cancel()
			if operationErr != nil || originalContext.Err() != nil {
				rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			if errors.Is(err, auth.ErrAdminAccessDenied) {
				rejectAdminAccess(ginContext, http.StatusUnauthorized, "unauthorized")
				return
			}
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}

		authorizationPrincipal, err := middleware.authorization.Resolve(
			operationContext,
			accessPrincipal.UserID,
		)
		if err != nil {
			operationErr := operationContext.Err()
			cancel()
			if operationErr != nil || originalContext.Err() != nil {
				rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			if errors.Is(err, auth.ErrAdminAuthorizationPrincipalNotActive) {
				rejectAdminAccess(ginContext, http.StatusUnauthorized, "unauthorized")
				return
			}
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}
		if !validCombinedAdminRequestPrincipal(
			accessPrincipal,
			authorizationPrincipal,
		) {
			cancel()
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}

		var (
			merchantID       string
			hasMerchantScope bool
			merchantScope    *string
		)
		if policy != nil && policy.merchantScope != nil {
			merchantID, err = policy.merchantScope.ResolveAdminMerchantScope(
				operationContext,
				operationRequest,
			)
			if err != nil {
				operationErr := operationContext.Err()
				cancel()
				if operationErr != nil || originalContext.Err() != nil {
					rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
					return
				}
				if errors.Is(err, ErrAdminMerchantScopeDenied) {
					rejectAdminAccess(ginContext, http.StatusForbidden, "forbidden")
					return
				}
				rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			if !validAdminMerchantScope(policy.permission, merchantID) {
				cancel()
				rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
				return
			}
			hasMerchantScope = true
			merchantScope = &merchantID
		}
		operationErr := operationContext.Err()
		cancel()
		if operationErr != nil || originalContext.Err() != nil {
			rejectAdminAccess(ginContext, http.StatusServiceUnavailable, "service_unavailable")
			return
		}

		if policy != nil &&
			!authorizationPrincipal.Authorization.Allows(
				policy.permission,
				merchantScope,
			) {
			rejectAdminAccess(ginContext, http.StatusForbidden, "forbidden")
			return
		}

		principal := auth.AdminRequestPrincipal{
			UserID:        accessPrincipal.UserID,
			SessionID:     accessPrincipal.SessionID,
			Username:      authorizationPrincipal.Username,
			Email:         authorizationPrincipal.Email,
			Roles:         cloneAdminRoleAssignments(authorizationPrincipal.Roles),
			Authorization: authorizationPrincipal.Authorization,
		}
		requestContext := context.WithValue(
			originalContext,
			adminRequestPrincipalContextKey{},
			adminRequestPrincipalContextValue{
				principal:        principal,
				merchantID:       merchantID,
				hasMerchantScope: hasMerchantScope,
			},
		)
		ginContext.Request = request.WithContext(requestContext)
		ginContext.Next()
	}, nil
}

func (
	AdminRequestPrincipalContextResolver,
) ResolveAdminRequestPrincipal(
	request *http.Request,
) (auth.AdminRequestPrincipal, error) {
	if request == nil ||
		request.Context() == nil ||
		request.Context().Err() != nil {
		return auth.AdminRequestPrincipal{},
			auth.ErrAdminRequestPrincipalUnavailable
	}
	value, ok := request.Context().Value(
		adminRequestPrincipalContextKey{},
	).(adminRequestPrincipalContextValue)
	if !ok || !validAdminRequestPrincipal(value.principal) {
		return auth.AdminRequestPrincipal{},
			auth.ErrAdminRequestPrincipalUnavailable
	}

	principal := value.principal
	principal.Roles = cloneAdminRoleAssignments(principal.Roles)
	return principal, nil
}

func (
	AdminAuthorizedMerchantScopeContextResolver,
) ResolveAuthorizedAdminMerchantScope(
	request *http.Request,
) (string, error) {
	if request == nil ||
		request.Context() == nil ||
		request.Context().Err() != nil {
		return "", ErrAdminAuthorizedMerchantScopeUnavailable
	}
	value, ok := request.Context().Value(
		adminRequestPrincipalContextKey{},
	).(adminRequestPrincipalContextValue)
	if !ok ||
		!value.hasMerchantScope ||
		!validAdminMerchantScope("scope.read", value.merchantID) {
		return "", ErrAdminAuthorizedMerchantScopeUnavailable
	}
	return value.merchantID, nil
}

func newAdminPermissionPolicy(
	permission string,
	merchantScope AdminMerchantScopeResolver,
) (*adminPermissionPolicy, error) {
	if _, err := auth.NewAuthorization([]string{permission}, nil); err != nil {
		return nil, ErrInvalidAdminAccessPolicy
	}
	return &adminPermissionPolicy{
		permission:    permission,
		merchantScope: merchantScope,
	}, nil
}

func validAdminMerchantScope(permission string, merchantID string) bool {
	_, err := auth.NewAuthorization(
		[]string{permission},
		[]auth.PermissionGrant{{
			Permission: permission,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: merchantID,
		}},
	)
	return err == nil
}

func validCombinedAdminRequestPrincipal(
	access auth.AdminPrincipal,
	authorization auth.AdminAuthorizationPrincipal,
) bool {
	return access.UserID != "" &&
		access.SessionID != "" &&
		access.Session.FamilyID != "" &&
		access.UserID == access.Session.UserID &&
		access.SessionID == access.Session.SessionID &&
		authorization.UserID == access.UserID &&
		authorization.Username != "" &&
		authorization.Email != "" &&
		authorization.Authorization != nil
}

func validAdminRequestPrincipal(principal auth.AdminRequestPrincipal) bool {
	return principal.UserID != "" &&
		principal.SessionID != "" &&
		principal.Username != "" &&
		principal.Email != "" &&
		principal.Authorization != nil
}

func cloneAdminRoleAssignments(
	roles []auth.AdminRoleAssignment,
) []auth.AdminRoleAssignment {
	if len(roles) == 0 {
		return nil
	}
	cloned := make([]auth.AdminRoleAssignment, len(roles))
	copy(cloned, roles)
	return cloned
}

func rejectAdminAccess(
	ginContext *gin.Context,
	status int,
	code string,
) {
	if ginContext == nil {
		return
	}
	header := ginContext.Writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusUnauthorized {
		header.Set("WWW-Authenticate", "Bearer")
	}
	ginContext.AbortWithStatusJSON(status, gin.H{"error": code})
}

func isNilAdminAccessDependency(dependency any) bool {
	if dependency == nil {
		return true
	}
	value := reflect.ValueOf(dependency)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
