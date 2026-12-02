package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

type webhookEndpointRouteProbe struct{ called bool }

func (p *webhookEndpointRouteProbe) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	p.called = true
	w.WriteHeader(http.StatusNoContent)
}

func TestRegisterAdminWebhookEndpointRoutesProtectsAllMutations(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authCalls := 0
	authenticate := func(c *gin.Context) { authCalls++; c.Next() }
	probes := make([]*webhookEndpointRouteProbe, 5)
	for i := range probes {
		probes[i] = &webhookEndpointRouteProbe{}
	}
	readProbe := &webhookEndpointRouteProbe{}
	err := RegisterAdminWebhookEndpointRoutes(router, AdminWebhookEndpointHTTPHandlers{
		Authenticate: authenticate, Create: probes[0], RequestVerification: probes[1],
		Activate: probes[2], RotateSecret: probes[3], Disable: probes[4],
		GetWebhookEndpoint: readProbe,
	})
	if err != nil {
		t.Fatalf("register routes: %v", err)
	}
	paths := []string{
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints",
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints/whep_0123456789abcdef/actions/request-verification",
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints/whep_0123456789abcdef/actions/activate",
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints/whep_0123456789abcdef/actions/rotate-secret",
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints/whep_0123456789abcdef/actions/disable",
	}
	for i, path := range paths {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusNoContent || !probes[i].called {
			t.Fatalf("route %d was not mounted", i)
		}
	}
	// 只读路由：GET 单个 Webhook 端点，经过同一鉴权中间件后命中只读处理器。
	readResponse := httptest.NewRecorder()
	router.ServeHTTP(readResponse, httptest.NewRequest(http.MethodGet,
		"/api/admin/v1/merchants/m_alpha/stores/s_main/webhook-endpoints/whep_0123456789abcdef", nil))
	if readResponse.Code != http.StatusNoContent || !readProbe.called {
		t.Fatalf("read route was not mounted")
	}
	if authCalls != len(paths)+1 {
		t.Fatalf("authentication calls = %d, want %d", authCalls, len(paths)+1)
	}
}

func TestRegisterAdminWebhookEndpointRoutesFailsClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	if err := RegisterAdminWebhookEndpointRoutes(gin.New(), AdminWebhookEndpointHTTPHandlers{}); err != ErrInvalidAdminWebhookEndpointRoutes {
		t.Fatalf("error = %v", err)
	}
}
