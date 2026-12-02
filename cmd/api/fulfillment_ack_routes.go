package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentack"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

var ErrInvalidFulfillmentAckRoutes = errors.New("invalid fulfillment acknowledgement routes")

func RegisterFulfillmentAckRoutes(router gin.IRoutes, authenticator *merchantauth.HTTPAuthenticator, business http.Handler) error {
	if router == nil || authenticator == nil || isNilHTTPHandler(business) {
		return ErrInvalidFulfillmentAckRoutes
	}
	protected, err := authenticator.Protect(merchantauth.HTTPRoutePolicy{Method: http.MethodPost, ExactPath: fulfillmentack.CreatePath, AllowQuery: false, RequiredPermission: fulfillmentack.CreatePermission}, business)
	if err != nil {
		return ErrInvalidFulfillmentAckRoutes
	}
	router.POST(fulfillmentack.CreatePath, adaptMerchantAuthHTTPHandler(protected))
	return nil
}
