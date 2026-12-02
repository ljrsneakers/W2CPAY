package httpserver

import "github.com/gin-gonic/gin"

// ConfigureTrustedProxies applies the validated proxy allow-list. A nil or
// empty list explicitly disables trust in forwarded client-IP headers.
func ConfigureTrustedProxies(engine *gin.Engine, proxies []string) error {
	if len(proxies) == 0 {
		return engine.SetTrustedProxies(nil)
	}
	return engine.SetTrustedProxies(proxies)
}
