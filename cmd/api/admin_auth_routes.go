package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	AdminAuthCSRFPath    = "/api/admin/v1/auth/csrf"
	AdminAuthLoginPath   = "/api/admin/v1/auth/login"
	AdminAuthMFAPath     = "/api/admin/v1/auth/mfa/verify"
	AdminAuthRefreshPath = "/api/admin/v1/auth/refresh"
	AdminAuthLogoutPath  = "/api/admin/v1/auth/logout"
)

var (
	ErrInvalidAdminAuthRoutes      = errors.New("invalid administrator authentication route configuration")
	ErrAdminClientIPContextMissing = errors.New("trusted administrator client IP is unavailable")
	ErrInvalidTrustedAdminClientIP = errors.New("trusted administrator client IP is invalid")
)

// AdminAuthHTTPHandlers contains the transport handlers mounted by the API
// process. Construction of the authentication services remains independent of
// Gin so this boundary can be wired only after all dependencies are valid.
type AdminAuthHTTPHandlers struct {
	CSRF    http.Handler
	Login   http.Handler
	MFA     http.Handler
	Refresh http.Handler
	Logout  http.Handler
}

// AdminClientIPContextResolver implements the authentication and tenant-write
// client-IP boundaries without inspecting any request header or RemoteAddr.
// Only a Gin adapter in this package can populate its private context value
// after Gin applies its TrustedProxies configuration.
type AdminClientIPContextResolver struct{}

var _ auth.AdminClientIPResolver = AdminClientIPContextResolver{}

type adminClientIPContextKey struct{}

type adminClientIPContextValue struct {
	address netip.Addr
}

// ResolveAdminClientIP returns only a canonical address installed by
// RegisterAdminAuthRoutes. A raw net/http request therefore fails closed even
// if it carries apparently valid forwarding headers.
func (AdminClientIPContextResolver) ResolveAdminClientIP(
	request *http.Request,
) (netip.Addr, error) {
	return resolveTrustedAdminClientIP(request)
}

// ResolveAdminWriteClientIP shares the exact private context boundary with
// administrator authentication. It deliberately does not fall back to request
// headers or RemoteAddr.
func (AdminClientIPContextResolver) ResolveAdminWriteClientIP(
	request *http.Request,
) (netip.Addr, error) {
	return resolveTrustedAdminClientIP(request)
}

func resolveTrustedAdminClientIP(request *http.Request) (netip.Addr, error) {
	if request == nil {
		return netip.Addr{}, ErrAdminClientIPContextMissing
	}
	value, ok := request.Context().Value(adminClientIPContextKey{}).(adminClientIPContextValue)
	if !ok {
		return netip.Addr{}, ErrAdminClientIPContextMissing
	}
	address := value.address.Unmap()
	if !address.IsValid() || address.Zone() != "" {
		return netip.Addr{}, ErrInvalidTrustedAdminClientIP
	}
	return address, nil
}

// RegisterAdminAuthRoutes validates every handler before mutating the router,
// then mounts only the five exact administrator authentication endpoints.
func RegisterAdminAuthRoutes(
	router gin.IRoutes,
	handlers AdminAuthHTTPHandlers,
) error {
	if router == nil ||
		isNilHTTPHandler(handlers.CSRF) ||
		isNilHTTPHandler(handlers.Login) ||
		isNilHTTPHandler(handlers.MFA) ||
		isNilHTTPHandler(handlers.Refresh) ||
		isNilHTTPHandler(handlers.Logout) {
		return ErrInvalidAdminAuthRoutes
	}

	router.GET(AdminAuthCSRFPath, adaptAdminAuthHTTPHandler(handlers.CSRF))
	router.POST(AdminAuthLoginPath, adaptAdminAuthHTTPHandler(handlers.Login))
	router.POST(AdminAuthMFAPath, adaptAdminAuthHTTPHandler(handlers.MFA))
	router.POST(AdminAuthRefreshPath, adaptAdminAuthHTTPHandler(handlers.Refresh))
	router.POST(AdminAuthLogoutPath, adaptAdminAuthHTTPHandler(handlers.Logout))
	return nil
}

func adaptAdminAuthHTTPHandler(handler http.Handler) gin.HandlerFunc {
	return func(ginContext *gin.Context) {
		address, err := netip.ParseAddr(ginContext.ClientIP())
		if err != nil {
			rejectInvalidAdminAuthClientIP(ginContext)
			return
		}
		address = address.Unmap()
		if !address.IsValid() || address.Zone() != "" {
			rejectInvalidAdminAuthClientIP(ginContext)
			return
		}

		requestContext := context.WithValue(
			ginContext.Request.Context(),
			adminClientIPContextKey{},
			adminClientIPContextValue{address: address},
		)
		ginContext.Abort()
		handler.ServeHTTP(
			ginContext.Writer,
			ginContext.Request.WithContext(requestContext),
		)
	}
}

func rejectInvalidAdminAuthClientIP(ginContext *gin.Context) {
	header := ginContext.Writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	ginContext.AbortWithStatusJSON(
		http.StatusBadRequest,
		gin.H{"error": "invalid_request"},
	)
}

func isNilHTTPHandler(handler http.Handler) bool {
	if handler == nil {
		return true
	}
	value := reflect.ValueOf(handler)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
