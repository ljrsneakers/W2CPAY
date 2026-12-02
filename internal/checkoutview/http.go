package checkoutview

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Handler struct {
	service *Service
	limiter RateLimiter
	timeout time.Duration
}

func NewHandler(service *Service, limiter RateLimiter, timeout time.Duration) (*Handler, error) {
	if service == nil || limiter == nil || timeout < time.Second || timeout > 30*time.Second {
		return nil, ErrInvalidConfiguration
	}
	return &Handler{service: service, limiter: limiter, timeout: timeout}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || !strings.HasPrefix(r.URL.Path, PathPrefix) {
		notFound(w)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, PathPrefix)
	if strings.Contains(token, "/") {
		notFound(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	hash, valid := TokenHash(token)
	if !valid {
		notFound(w)
		return
	}
	allowed, retry, err := h.limiter.Allow(ctx, clientIP(r), hash)
	if err != nil {
		unavailable(w)
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Round(time.Second)/time.Second))))
		write(w, http.StatusTooManyRequests, map[string]any{"success": false, "error": map[string]string{"code": "RATE_LIMITED", "message": "too many requests"}})
		return
	}
	view, _, err := h.service.Get(ctx, token)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			unavailable(w)
			return
		}
		notFound(w)
		return
	}
	write(w, http.StatusOK, map[string]any{"success": true, "data": view})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
func notFound(w http.ResponseWriter) {
	write(w, http.StatusNotFound, map[string]any{"success": false, "error": map[string]string{"code": "CHECKOUT_NOT_FOUND", "message": "checkout not found"}})
}
func unavailable(w http.ResponseWriter) {
	write(w, http.StatusServiceUnavailable, map[string]any{"success": false, "error": map[string]string{"code": "CHECKOUT_UNAVAILABLE", "message": "checkout unavailable"}})
}
func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
