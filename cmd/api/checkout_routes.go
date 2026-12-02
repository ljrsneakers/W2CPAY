package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkoutview"
)

var ErrInvalidCheckoutRoutes = errors.New("invalid checkout route configuration")

func RegisterCheckoutRoutes(router gin.IRoutes, handler http.Handler) error {
	if router == nil || isNilHTTPHandler(handler) {
		return ErrInvalidCheckoutRoutes
	}
	router.GET(checkoutview.PathPrefix+":token", gin.WrapH(handler))
	return nil
}
