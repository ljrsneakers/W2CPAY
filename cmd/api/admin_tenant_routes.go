package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	"github.com/gin-gonic/gin"
)

const (
	AdminMerchantsPath        = "/api/admin/v1/merchants"
	AdminMerchantPath         = "/api/admin/v1/merchants/:merchant_no"
	AdminMerchantActivatePath = "/api/admin/v1/merchants/:merchant_no/actions/activate"
	AdminStoresPath           = "/api/admin/v1/merchants/:merchant_no/stores"
	AdminStorePath            = "/api/admin/v1/merchants/:merchant_no/stores/:store_no"
	AdminStoreActivatePath    = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/actions/activate"
	AdminAPIKeysPath          = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/api-keys"
	AdminAPIKeyPath           = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/api-keys/:key_id"
	AdminAPIKeyRevokePath     = "/api/admin/v1/merchants/:merchant_no/stores/:store_no/api-keys/:key_id/actions/revoke"
)

var ErrInvalidAdminTenantRoutes = errors.New(
	"invalid administrator tenant route configuration",
)

// AdminTenantHTTPHandlers contains authenticated tenant metadata reads and
// controlled write endpoints. Every route uses the composite access-token,
// live-session, and live-RBAC middleware before reaching the net/http handler;
// write handlers additionally enforce browser, step-up, and idempotency rules.
type AdminTenantHTTPHandlers struct {
	Authenticate     gin.HandlerFunc
	ListMerchants    http.Handler
	CreateMerchant   http.Handler
	UpdateMerchant   http.Handler
	ActivateMerchant http.Handler
	GetMerchant      http.Handler
	ListStores       http.Handler
	CreateStore      http.Handler
	UpdateStore      http.Handler
	ActivateStore    http.Handler
	GetStore         http.Handler
	ListAPIKeys      http.Handler
	CreateAPIKey     http.Handler
	GetAPIKey        http.Handler
	RevokeAPIKey     http.Handler
}

// RegisterAdminTenantRoutes validates the complete composition before
// mutating the router. Merchant scope is derived by the tenant service from
// the authenticated authorization snapshot and canonical path references;
// query parameters are never used as an authorization scope.
func RegisterAdminTenantRoutes(
	router gin.IRoutes,
	handlers AdminTenantHTTPHandlers,
) error {
	if router == nil ||
		handlers.Authenticate == nil ||
		isNilHTTPHandler(handlers.ListMerchants) ||
		isNilHTTPHandler(handlers.CreateMerchant) ||
		isNilHTTPHandler(handlers.UpdateMerchant) ||
		isNilHTTPHandler(handlers.ActivateMerchant) ||
		isNilHTTPHandler(handlers.GetMerchant) ||
		isNilHTTPHandler(handlers.ListStores) ||
		isNilHTTPHandler(handlers.CreateStore) ||
		isNilHTTPHandler(handlers.UpdateStore) ||
		isNilHTTPHandler(handlers.ActivateStore) ||
		isNilHTTPHandler(handlers.GetStore) ||
		isNilHTTPHandler(handlers.ListAPIKeys) ||
		isNilHTTPHandler(handlers.CreateAPIKey) ||
		isNilHTTPHandler(handlers.GetAPIKey) ||
		isNilHTTPHandler(handlers.RevokeAPIKey) {
		return ErrInvalidAdminTenantRoutes
	}

	router.GET(
		AdminMerchantsPath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(handlers.ListMerchants),
	)
	router.POST(
		AdminMerchantsPath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(handlers.CreateMerchant),
	)
	router.GET(
		AdminMerchantPath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(handlers.GetMerchant, "merchant_no"),
	)
	router.PUT(
		AdminMerchantPath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.UpdateMerchant,
			"merchant_no",
		),
	)
	router.POST(
		AdminMerchantActivatePath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.ActivateMerchant,
			"merchant_no",
		),
	)
	router.GET(
		AdminStoresPath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(handlers.ListStores, "merchant_no"),
	)
	router.POST(
		AdminStoresPath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.CreateStore,
			"merchant_no",
		),
	)
	router.GET(
		AdminStorePath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(
			handlers.GetStore,
			"merchant_no",
			"store_no",
		),
	)
	router.PUT(
		AdminStorePath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.UpdateStore,
			"merchant_no",
			"store_no",
		),
	)
	router.POST(
		AdminStoreActivatePath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.ActivateStore,
			"merchant_no",
			"store_no",
		),
	)
	router.GET(
		AdminAPIKeysPath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(
			handlers.ListAPIKeys,
			"merchant_no",
			"store_no",
		),
	)
	router.POST(
		AdminAPIKeysPath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.CreateAPIKey,
			"merchant_no",
			"store_no",
		),
	)
	router.GET(
		AdminAPIKeyPath,
		handlers.Authenticate,
		adaptAdminTenantHTTPHandler(
			handlers.GetAPIKey,
			"merchant_no",
			"store_no",
			"key_id",
		),
	)
	router.POST(
		AdminAPIKeyRevokePath,
		handlers.Authenticate,
		adaptAdminTenantWriteHTTPHandler(
			handlers.RevokeAPIKey,
			"merchant_no",
			"store_no",
			"key_id",
		),
	)
	return nil
}

func adaptAdminTenantHTTPHandler(
	handler http.Handler,
	pathValueNames ...string,
) gin.HandlerFunc {
	return func(ginContext *gin.Context) {
		for _, name := range pathValueNames {
			ginContext.Request.SetPathValue(name, ginContext.Param(name))
		}
		ginContext.Abort()
		handler.ServeHTTP(ginContext.Writer, ginContext.Request)
	}
}

func adaptAdminTenantWriteHTTPHandler(
	handler http.Handler,
	pathValueNames ...string,
) gin.HandlerFunc {
	return func(ginContext *gin.Context) {
		for _, name := range pathValueNames {
			ginContext.Request.SetPathValue(name, ginContext.Param(name))
		}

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
