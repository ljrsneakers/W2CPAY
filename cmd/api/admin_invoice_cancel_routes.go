package main

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// AdminInvoiceCancelPath reuses the :invoice_no wildcard name shared by every
// other /api/admin/v1/invoices/:invoice_no[...] route so gin never sees a
// conflicting wildcard at the same position.
const AdminInvoiceCancelPath = "/api/admin/v1/invoices/:invoice_no/actions/cancel"

var ErrInvalidAdminInvoiceCancelRoutes = errors.New(
	"invalid administrator invoice-cancel route configuration",
)

// AdminInvoiceCancelHTTPHandlers is the single controlled write endpoint for
// cancelling an unfunded PENDING invoice. The route passes the composite
// access-token / live-session / live-RBAC middleware (h.Authenticate) before
// reaching the net/http handler; the handler then enforces its own step-up-free
// browser boundary (POST + Origin allowlist + double-submit CSRF) and the
// invoice_version CAS replay guard. invoice.cancel scope is derived by the
// service from the authenticated authorization snapshot — never from the path.
type AdminInvoiceCancelHTTPHandlers struct {
	Authenticate gin.HandlerFunc
	Cancel       http.Handler
}

// RegisterAdminInvoiceCancelRoutes validates the composition before mutating the
// router. The handler verifies the POST method itself (returning 405 with an
// Allow header), so the read adapter — which only injects the :invoice_no path
// value and no client IP — is sufficient.
func RegisterAdminInvoiceCancelRoutes(
	router gin.IRoutes,
	h AdminInvoiceCancelHTTPHandlers,
) error {
	if router == nil ||
		h.Authenticate == nil ||
		isNilHTTPHandler(h.Cancel) {
		return ErrInvalidAdminInvoiceCancelRoutes
	}
	router.POST(
		AdminInvoiceCancelPath,
		h.Authenticate,
		adaptAdminTenantHTTPHandler(h.Cancel, "invoice_no"),
	)
	return nil
}
