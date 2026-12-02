package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	credentialrotationhttpv2 "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationhttpv2"
)

const AdminWitnessCredentialRotatePath = "/api/admin/v1/platform/witness-credentials/actions/rotate"

var ErrInvalidAdminWitnessCredentialRoutes = errors.New(
	"invalid administrator witness credential route configuration",
)

// AdminWitnessCredentialHTTPHandlers deliberately contains one exact mutation
// route. Runtime construction of Rotate remains separate so a missing HSM,
// approval verifier, or dedicated writer pool cannot degrade into a partial
// route with weaker authority.
type AdminWitnessCredentialHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	Rotate       http.Handler
}

func RegisterAdminWitnessCredentialRoutes(
	router gin.IRoutes,
	handlers AdminWitnessCredentialHTTPHandlers,
) error {
	if router == nil || handlers.Authenticate == nil || isNilHTTPHandler(handlers.Rotate) ||
		AdminWitnessCredentialRotatePath != credentialrotationhttpv2.RouteV2() {
		return ErrInvalidAdminWitnessCredentialRoutes
	}
	router.POST(
		AdminWitnessCredentialRotatePath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(handlers.Rotate),
	)
	return nil
}
