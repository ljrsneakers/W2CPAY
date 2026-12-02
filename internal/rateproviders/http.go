package rateproviders

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func trustedEndpoint(
	raw string,
	expectedHost string,
	expectedPath string,
) (*url.URL, error) {
	if raw == "" ||
		raw != strings.TrimSpace(raw) {
		return nil, ErrInvalidConfiguration
	}
	parsed, err := url.Parse(raw)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host != expectedHost ||
		parsed.Hostname() != expectedHost ||
		parsed.Port() != "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		parsed.Path != expectedPath ||
		parsed.EscapedPath() != expectedPath ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawFragment != "" {
		return nil, ErrInvalidConfiguration
	}
	return parsed, nil
}

func (provider *Provider) get(
	ctx context.Context,
	target *url.URL,
) ([]byte, string, error) {
	if provider == nil ||
		ctx == nil ||
		target == nil ||
		isNilDoer(provider.doer) {
		return nil, "", ErrInvalidConfiguration
	}
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		target.String(),
		nil,
	)
	if err != nil {
		return nil, "", ErrInvalidConfiguration
	}
	request.Header.Set("Accept", "application/json")
	response, err := provider.doer.Do(request)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, "", contextErr
		}
		return nil, "", ErrRequestFailed
	}
	if response == nil || response.Body == nil {
		return nil, "", ErrInvalidResponse
	}
	defer response.Body.Close()
	if response.Request != nil &&
		(response.Request.Method != http.MethodGet ||
			response.Request.URL == nil ||
			response.Request.URL.String() != target.String()) {
		return nil, "", ErrInvalidResponse
	}
	if response.StatusCode < 100 || response.StatusCode > 599 {
		return nil, "", ErrInvalidResponse
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, "", &HTTPStatusError{
			StatusCode: response.StatusCode,
		}
	}
	body, err := io.ReadAll(io.LimitReader(
		response.Body,
		provider.maxResponseBytes+1,
	))
	if err != nil ||
		int64(len(body)) > provider.maxResponseBytes {
		return nil, "", ErrInvalidResponse
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(body)
	return body, hex.EncodeToString(digest[:]), nil
}
