package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/httpserver"
)

type adminTenantRouteRecorder struct {
	name        string
	order       *[]string
	calls       int
	pathValues  map[string]string
	queryScope  string
	clientIP    netip.Addr
	clientIPErr error
}

func (handler *adminTenantRouteRecorder) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	*handler.order = append(*handler.order, handler.name)
	handler.calls++
	handler.pathValues = map[string]string{
		"merchant_no": request.PathValue("merchant_no"),
		"store_no":    request.PathValue("store_no"),
		"key_id":      request.PathValue("key_id"),
	}
	handler.queryScope = request.URL.Query().Get("merchant_id")
	handler.clientIP, handler.clientIPErr =
		(AdminClientIPContextResolver{}).
			ResolveAdminWriteClientIP(request)
	writer.WriteHeader(http.StatusOK)
}

func TestRegisterAdminTenantRoutesMountsProtectedGETEndpointsInOrder(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}
	recorders := make(map[string]*adminTenantRouteRecorder)
	newRecorder := func(name string) *adminTenantRouteRecorder {
		recorder := &adminTenantRouteRecorder{name: name, order: &order}
		recorders[name] = recorder
		return recorder
	}
	err := RegisterAdminTenantRoutes(router, AdminTenantHTTPHandlers{
		Authenticate:     authenticate,
		ListMerchants:    newRecorder("list-merchants"),
		CreateMerchant:   newRecorder("create-merchant"),
		UpdateMerchant:   newRecorder("update-merchant"),
		ActivateMerchant: newRecorder("activate-merchant"),
		GetMerchant:      newRecorder("get-merchant"),
		ListStores:       newRecorder("list-stores"),
		CreateStore:      newRecorder("create-store"),
		UpdateStore:      newRecorder("update-store"),
		ActivateStore:    newRecorder("activate-store"),
		GetStore:         newRecorder("get-store"),
		ListAPIKeys:      newRecorder("list-api-keys"),
		CreateAPIKey:     newRecorder("create-api-key"),
		GetAPIKey:        newRecorder("get-api-key"),
		RevokeAPIKey:     newRecorder("revoke-api-key"),
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		path string
		want map[string]string
	}{
		{
			name: "list-merchants",
			path: AdminMerchantsPath,
			want: map[string]string{},
		},
		{
			name: "get-merchant",
			path: "/api/admin/v1/merchants/m_alpha",
			want: map[string]string{"merchant_no": "m_alpha"},
		},
		{
			name: "list-stores",
			path: "/api/admin/v1/merchants/m_alpha/stores",
			want: map[string]string{"merchant_no": "m_alpha"},
		},
		{
			name: "get-store",
			path: "/api/admin/v1/merchants/m_alpha/stores/s_main",
			want: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
			},
		},
		{
			name: "list-api-keys",
			path: "/api/admin/v1/merchants/m_alpha/stores/s_main/api-keys",
			want: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
			},
		},
		{
			name: "get-api-key",
			path: "/api/admin/v1/merchants/m_alpha/stores/s_main/api-keys/key_live_1" +
				"?merchant_id=00000000-0000-7000-8000-000000000099",
			want: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
				"key_id":      "key_live_1",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			order = order[:0]
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if !reflect.DeepEqual(
				order,
				[]string{"authenticate", test.name},
			) {
				t.Fatalf("middleware order=%v", order)
			}
			handler := recorders[test.name]
			for name, want := range test.want {
				if got := handler.pathValues[name]; got != want {
					t.Fatalf("PathValue(%q)=%q; want %q", name, got, want)
				}
			}
			for _, name := range []string{"merchant_no", "store_no", "key_id"} {
				if _, expected := test.want[name]; !expected &&
					handler.pathValues[name] != "" {
					t.Fatalf(
						"unexpected PathValue(%q)=%q",
						name,
						handler.pathValues[name],
					)
				}
			}
			if test.name == "get-api-key" &&
				handler.pathValues["merchant_no"] == handler.queryScope {
				t.Fatal("query merchant_id was trusted as the path scope")
			}
			if !errors.Is(
				handler.clientIPErr,
				ErrAdminClientIPContextMissing,
			) {
				t.Fatalf(
					"read adapter unexpectedly installed client IP: %v",
					handler.clientIPErr,
				)
			}
		})
	}
}

func TestRegisterAdminTenantRoutesMountsProtectedMutationsWithTrustedIP(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	if err := httpserver.ConfigureTrustedProxies(
		router,
		[]string{"192.0.2.10"},
	); err != nil {
		t.Fatal(err)
	}

	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}
	placeholder := http.HandlerFunc(func(
		writer http.ResponseWriter,
		_ *http.Request,
	) {
		writer.WriteHeader(http.StatusTeapot)
	})
	createMerchant := &adminTenantRouteRecorder{
		name:  "create-merchant",
		order: &order,
	}
	createStore := &adminTenantRouteRecorder{
		name:  "create-store",
		order: &order,
	}
	updateMerchant := &adminTenantRouteRecorder{
		name:  "update-merchant",
		order: &order,
	}
	activateMerchant := &adminTenantRouteRecorder{
		name:  "activate-merchant",
		order: &order,
	}
	updateStore := &adminTenantRouteRecorder{
		name:  "update-store",
		order: &order,
	}
	activateStore := &adminTenantRouteRecorder{
		name:  "activate-store",
		order: &order,
	}
	createAPIKey := &adminTenantRouteRecorder{
		name:  "create-api-key",
		order: &order,
	}
	revokeAPIKey := &adminTenantRouteRecorder{
		name:  "revoke-api-key",
		order: &order,
	}
	err := RegisterAdminTenantRoutes(router, AdminTenantHTTPHandlers{
		Authenticate:     authenticate,
		ListMerchants:    placeholder,
		CreateMerchant:   createMerchant,
		UpdateMerchant:   updateMerchant,
		ActivateMerchant: activateMerchant,
		GetMerchant:      placeholder,
		ListStores:       placeholder,
		CreateStore:      createStore,
		UpdateStore:      updateStore,
		ActivateStore:    activateStore,
		GetStore:         placeholder,
		ListAPIKeys:      placeholder,
		CreateAPIKey:     createAPIKey,
		GetAPIKey:        placeholder,
		RevokeAPIKey:     revokeAPIKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name            string
		method          string
		path            string
		remoteAddress   string
		forwardedFor    string
		handler         *adminTenantRouteRecorder
		wantPathValues  map[string]string
		expectedAddress netip.Addr
	}{
		{
			name:            "create-merchant",
			method:          http.MethodPost,
			path:            AdminMerchantsPath,
			remoteAddress:   "[::ffff:198.51.100.24]:43210",
			handler:         createMerchant,
			wantPathValues:  map[string]string{},
			expectedAddress: netip.MustParseAddr("198.51.100.24"),
		},
		{
			name:            "create-store",
			method:          http.MethodPost,
			path:            "/api/admin/v1/merchants/m_alpha/stores",
			remoteAddress:   "192.0.2.10:43210",
			forwardedFor:    "203.0.113.9",
			handler:         createStore,
			wantPathValues:  map[string]string{"merchant_no": "m_alpha"},
			expectedAddress: netip.MustParseAddr("203.0.113.9"),
		},
		{
			name:            "update-merchant",
			method:          http.MethodPut,
			path:            "/api/admin/v1/merchants/m_alpha",
			remoteAddress:   "192.0.2.10:43210",
			forwardedFor:    "203.0.113.10",
			handler:         updateMerchant,
			wantPathValues:  map[string]string{"merchant_no": "m_alpha"},
			expectedAddress: netip.MustParseAddr("203.0.113.10"),
		},
		{
			name:            "activate-merchant",
			method:          http.MethodPost,
			path:            "/api/admin/v1/merchants/m_alpha/actions/activate",
			remoteAddress:   "192.0.2.10:43210",
			forwardedFor:    "203.0.113.11",
			handler:         activateMerchant,
			wantPathValues:  map[string]string{"merchant_no": "m_alpha"},
			expectedAddress: netip.MustParseAddr("203.0.113.11"),
		},
		{
			name:          "update-store",
			method:        http.MethodPut,
			path:          "/api/admin/v1/merchants/m_alpha/stores/s_main",
			remoteAddress: "192.0.2.10:43210",
			forwardedFor:  "203.0.113.12",
			handler:       updateStore,
			wantPathValues: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
			},
			expectedAddress: netip.MustParseAddr("203.0.113.12"),
		},
		{
			name:          "activate-store",
			method:        http.MethodPost,
			path:          "/api/admin/v1/merchants/m_alpha/stores/s_main/actions/activate",
			remoteAddress: "192.0.2.10:43210",
			forwardedFor:  "203.0.113.13",
			handler:       activateStore,
			wantPathValues: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
			},
			expectedAddress: netip.MustParseAddr("203.0.113.13"),
		},
		{
			name:          "create-api-key",
			method:        http.MethodPost,
			path:          "/api/admin/v1/merchants/m_alpha/stores/s_main/api-keys",
			remoteAddress: "192.0.2.10:43210",
			forwardedFor:  "203.0.113.14",
			handler:       createAPIKey,
			wantPathValues: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
			},
			expectedAddress: netip.MustParseAddr("203.0.113.14"),
		},
		{
			name:          "revoke-api-key",
			method:        http.MethodPost,
			path:          "/api/admin/v1/merchants/m_alpha/stores/s_main/api-keys/w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567/actions/revoke",
			remoteAddress: "192.0.2.10:43210",
			forwardedFor:  "203.0.113.15",
			handler:       revokeAPIKey,
			wantPathValues: map[string]string{
				"merchant_no": "m_alpha",
				"store_no":    "s_main",
				"key_id":      "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567",
			},
			expectedAddress: netip.MustParseAddr("203.0.113.15"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			order = order[:0]
			request := httptest.NewRequest(test.method, test.path, nil)
			request.RemoteAddr = test.remoteAddress
			if test.forwardedFor != "" {
				request.Header.Set("X-Forwarded-For", test.forwardedFor)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf(
					"status=%d body=%q",
					response.Code,
					response.Body.String(),
				)
			}
			if !reflect.DeepEqual(
				order,
				[]string{"authenticate", test.name},
			) {
				t.Fatalf("middleware order=%v", order)
			}
			if test.handler.clientIPErr != nil ||
				test.handler.clientIP != test.expectedAddress {
				t.Fatalf(
					"trusted client IP=%s error=%v; want %s",
					test.handler.clientIP,
					test.handler.clientIPErr,
					test.expectedAddress,
				)
			}
			for name, want := range test.wantPathValues {
				if got := test.handler.pathValues[name]; got != want {
					t.Fatalf(
						"PathValue(%q)=%q; want %q",
						name,
						got,
						want,
					)
				}
			}
			if _, expected := test.wantPathValues["merchant_no"]; !expected &&
				test.handler.pathValues["merchant_no"] != "" {
				t.Fatalf(
					"unexpected merchant PathValue=%q",
					test.handler.pathValues["merchant_no"],
				)
			}
		})
	}

	beforeCalls := createMerchant.calls
	order = order[:0]
	spoofed := httptest.NewRequest(
		http.MethodPost,
		AdminMerchantsPath,
		nil,
	)
	spoofed.RemoteAddr = "198.51.100.25:43210"
	spoofed.Header.Set("X-Forwarded-For", "203.0.113.99")
	spoofedResponse := httptest.NewRecorder()
	router.ServeHTTP(spoofedResponse, spoofed)
	if spoofedResponse.Code != http.StatusOK ||
		createMerchant.calls != beforeCalls+1 ||
		createMerchant.clientIP != netip.MustParseAddr("198.51.100.25") {
		t.Fatalf(
			"untrusted proxy influenced client IP: status=%d calls=%d ip=%s",
			spoofedResponse.Code,
			createMerchant.calls,
			createMerchant.clientIP,
		)
	}

	for _, remoteAddress := range []string{
		"not-an-ip",
		"[fe80::1%eth0]:43210",
	} {
		beforeCalls = createMerchant.calls
		invalid := httptest.NewRequest(
			http.MethodPost,
			AdminMerchantsPath,
			nil,
		)
		invalid.RemoteAddr = remoteAddress
		invalidResponse := httptest.NewRecorder()
		router.ServeHTTP(invalidResponse, invalid)
		if invalidResponse.Code != http.StatusBadRequest ||
			createMerchant.calls != beforeCalls {
			t.Fatalf(
				"invalid client IP %q did not fail closed: status=%d calls=%d",
				remoteAddress,
				invalidResponse.Code,
				createMerchant.calls,
			)
		}
	}
}

func TestRegisterAdminTenantRoutesRejectsInvalidCompositionBeforeMutation(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	authenticate := func(context *gin.Context) { context.Next() }
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := AdminTenantHTTPHandlers{
		Authenticate:     authenticate,
		ListMerchants:    handler,
		CreateMerchant:   handler,
		UpdateMerchant:   handler,
		ActivateMerchant: handler,
		GetMerchant:      handler,
		ListStores:       handler,
		CreateStore:      handler,
		UpdateStore:      handler,
		ActivateStore:    handler,
		GetStore:         handler,
		ListAPIKeys:      handler,
		CreateAPIKey:     handler,
		GetAPIKey:        handler,
		RevokeAPIKey:     handler,
	}
	var typedNil *adminTenantRouteRecorder

	tests := []struct {
		name    string
		prepare func(*AdminTenantHTTPHandlers)
	}{
		{name: "nil authenticate", prepare: func(value *AdminTenantHTTPHandlers) {
			value.Authenticate = nil
		}},
		{name: "nil list merchants", prepare: func(value *AdminTenantHTTPHandlers) {
			value.ListMerchants = nil
		}},
		{name: "nil create merchant", prepare: func(value *AdminTenantHTTPHandlers) {
			value.CreateMerchant = nil
		}},
		{name: "nil update merchant", prepare: func(value *AdminTenantHTTPHandlers) {
			value.UpdateMerchant = nil
		}},
		{name: "nil activate merchant", prepare: func(value *AdminTenantHTTPHandlers) {
			value.ActivateMerchant = nil
		}},
		{name: "typed nil get merchant", prepare: func(value *AdminTenantHTTPHandlers) {
			value.GetMerchant = typedNil
		}},
		{name: "nil list stores", prepare: func(value *AdminTenantHTTPHandlers) {
			value.ListStores = nil
		}},
		{name: "typed nil create store", prepare: func(value *AdminTenantHTTPHandlers) {
			value.CreateStore = typedNil
		}},
		{name: "typed nil update store", prepare: func(value *AdminTenantHTTPHandlers) {
			value.UpdateStore = typedNil
		}},
		{name: "nil activate store", prepare: func(value *AdminTenantHTTPHandlers) {
			value.ActivateStore = nil
		}},
		{name: "nil get store", prepare: func(value *AdminTenantHTTPHandlers) {
			value.GetStore = nil
		}},
		{name: "nil list API keys", prepare: func(value *AdminTenantHTTPHandlers) {
			value.ListAPIKeys = nil
		}},
		{name: "nil create API key", prepare: func(value *AdminTenantHTTPHandlers) {
			value.CreateAPIKey = nil
		}},
		{name: "typed nil get API key", prepare: func(value *AdminTenantHTTPHandlers) {
			value.GetAPIKey = typedNil
		}},
		{name: "typed nil revoke API key", prepare: func(value *AdminTenantHTTPHandlers) {
			value.RevokeAPIKey = typedNil
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			handlers := valid
			test.prepare(&handlers)
			err := RegisterAdminTenantRoutes(router, handlers)
			if !errors.Is(err, ErrInvalidAdminTenantRoutes) {
				t.Fatalf("error=%v", err)
			}
			if routes := router.Routes(); len(routes) != 0 {
				t.Fatalf("invalid composition registered routes: %#v", routes)
			}
		})
	}

	if err := RegisterAdminTenantRoutes(nil, valid); !errors.Is(
		err,
		ErrInvalidAdminTenantRoutes,
	) {
		t.Fatalf("nil router error=%v", err)
	}
}
