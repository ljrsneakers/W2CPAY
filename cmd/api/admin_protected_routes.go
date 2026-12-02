package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const AdminMePath = "/api/admin/v1/me"

var ErrInvalidAdminProtectedRoutes = errors.New(
	"invalid administrator protected route configuration",
)

// AdminProtectedHTTPHandlers contains only handlers that must run after the
// composite access-token, live-session, and live-RBAC middleware.
type AdminProtectedHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	Me           http.Handler
}

func RegisterAdminProtectedRoutes(
	router gin.IRoutes,
	handlers AdminProtectedHTTPHandlers,
) error {
	if router == nil ||
		handlers.Authenticate == nil ||
		isNilHTTPHandler(handlers.Me) {
		return ErrInvalidAdminProtectedRoutes
	}

	router.GET(
		AdminMePath,
		handlers.Authenticate,
		adaptAdminProtectedHTTPHandler(handlers.Me),
	)
	return nil
}

func adaptAdminProtectedHTTPHandler(handler http.Handler) gin.HandlerFunc {
	return func(ginContext *gin.Context) {
		ginContext.Abort()
		handler.ServeHTTP(ginContext.Writer, ginContext.Request)
	}
}
