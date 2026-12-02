package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

var ErrInvalidPaymentIntentRoutes = errors.New(
	"invalid Payment Intent route configuration",
)

// RegisterPaymentIntentRoutes installs the business handler only after
// constructing its route-specific Merchant HMAC/Nonce boundary. Keeping the
// protection step inside registration prevents an accidentally bare Store API
// handler from being mounted.
func RegisterPaymentIntentRoutes(
	router gin.IRoutes,
	authenticator *merchantauth.HTTPAuthenticator,
	business http.Handler,
) error {
	if router == nil ||
		authenticator == nil ||
		isNilHTTPHandler(business) {
		return ErrInvalidPaymentIntentRoutes
	}
	protected, err := authenticator.Protect(
		merchantauth.HTTPRoutePolicy{
			Method:             http.MethodPost,
			ExactPath:          paymentintent.CreatePath,
			AllowQuery:         false,
			RequiredPermission: paymentintent.CreatePermission,
		},
		business,
	)
	if err != nil {
		return ErrInvalidPaymentIntentRoutes
	}
	router.POST(
		paymentintent.CreatePath,
		adaptMerchantAuthHTTPHandler(protected),
	)
	return nil
}
