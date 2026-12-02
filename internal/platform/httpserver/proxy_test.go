package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestConfigureTrustedProxiesControlsForwardedClientIP(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name     string
		proxies  []string
		expected string
	}{
		{name: "disabled", proxies: nil, expected: "192.0.2.10"},
		{name: "trusted", proxies: []string{"192.0.2.10"}, expected: "203.0.113.9"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine := gin.New()
			if err := ConfigureTrustedProxies(engine, test.proxies); err != nil {
				t.Fatal(err)
			}
			engine.GET("/", func(c *gin.Context) {
				c.String(http.StatusOK, c.ClientIP())
			})

			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = "192.0.2.10:43210"
			request.Header.Set("X-Forwarded-For", "203.0.113.9")
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, request)
			if body := response.Body.String(); body != test.expected {
				t.Fatalf("ClientIP() = %q, want %q", body, test.expected)
			}
		})
	}
}
