package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	AdminStepUpChallengePath = "/api/admin/v1/auth/step-up-challenges"
	AdminStepUpVerifyPath    = "/api/admin/v1/auth/step-up-challenges/verify"
)

var ErrInvalidAdminStepUpRoutes = errors.New(
	"invalid administrator step-up route configuration",
)

// AdminStepUpHTTPHandlers contains only authenticated step-up endpoints. The
// challenge carrier is kept out of the URL so reverse-proxy access logs cannot
// capture it.
type AdminStepUpHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	Challenge    http.Handler
	Verify       http.Handler
}

func RegisterAdminStepUpRoutes(
	router gin.IRoutes,
	handlers AdminStepUpHTTPHandlers,
) error {
	if router == nil ||
		handlers.Authenticate == nil ||
		isNilHTTPHandler(handlers.Challenge) ||
		isNilHTTPHandler(handlers.Verify) {
		return ErrInvalidAdminStepUpRoutes
	}

	router.POST(
		AdminStepUpChallengePath,
		handlers.Authenticate,
		adaptAdminAuthHTTPHandler(handlers.Challenge),
	)
	router.POST(
		AdminStepUpVerifyPath,
		handlers.Authenticate,
		adaptAdminAuthHTTPHandler(handlers.Verify),
	)
	return nil
}
