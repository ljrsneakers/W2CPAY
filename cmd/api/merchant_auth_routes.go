package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

const MerchantAPIAuthProbePath = "/api/v1/auth/probe"

var ErrInvalidMerchantAuthRoutes = errors.New(
	"invalid merchant API authentication route configuration",
)

// MerchantAuthHTTPHandlers contains only Store API HMAC endpoints. These
// routes deliberately do not share administrator Bearer, browser, or CSRF
// middleware.
type MerchantAuthHTTPHandlers struct {
	Probe http.Handler
}

// ResolveMerchantClientIP returns only the canonical address installed by the
// Gin adapter after TrustedProxies processing. It never falls back to request
// headers or RemoteAddr.
func (AdminClientIPContextResolver) ResolveMerchantClientIP(
	request *http.Request,
) (netip.Addr, error) {
	return resolveTrustedAdminClientIP(request)
}

var _ merchantauth.ClientIPResolver = AdminClientIPContextResolver{}

func RegisterMerchantAuthRoutes(
	router gin.IRoutes,
	handlers MerchantAuthHTTPHandlers,
) error {
	if router == nil || isNilHTTPHandler(handlers.Probe) {
		return ErrInvalidMerchantAuthRoutes
	}
	router.POST(
		MerchantAPIAuthProbePath,
		adaptMerchantAuthHTTPHandler(handlers.Probe),
	)
	return nil
}

func adaptMerchantAuthHTTPHandler(handler http.Handler) gin.HandlerFunc {
	return func(ginContext *gin.Context) {
		address, err := netip.ParseAddr(ginContext.ClientIP())
		if err != nil {
			rejectInvalidMerchantAuthClientIP(ginContext)
			return
		}
		address = address.Unmap()
		if !address.IsValid() ||
			address.IsUnspecified() ||
			address.Zone() != "" {
			rejectInvalidMerchantAuthClientIP(ginContext)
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

func rejectInvalidMerchantAuthClientIP(ginContext *gin.Context) {
	header := ginContext.Writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	ginContext.AbortWithStatusJSON(
		http.StatusBadRequest,
		gin.H{
			"success": false,
			"error": gin.H{
				"code":    "INVALID_AUTH_REQUEST",
				"message": "invalid authentication request",
			},
		},
	)
}
