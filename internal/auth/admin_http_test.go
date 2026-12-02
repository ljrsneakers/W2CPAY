package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	adminHTTPNewRefreshID  = "019fa816-1234-7123-8123-1234567890ab"
	adminHTTPAccessTokenID = "019fa817-1234-7123-8123-1234567890ab"
)

type adminRefreshRotatorStub struct {
	result         AdminRefreshRotation
	err            error
	ctx            context.Context
	input          RotateAdminRefreshByHashInput
	callCount      int
	waitForContext bool
}

func (rotator *adminRefreshRotatorStub) RotateRefreshByHash(
	ctx context.Context,
	input RotateAdminRefreshByHashInput,
) (AdminRefreshRotation, error) {
	rotator.callCount++
	rotator.ctx = ctx
	rotator.input = input
	if rotator.waitForContext {
		<-ctx.Done()
		return AdminRefreshRotation{}, ctx.Err()
	}
	return rotator.result, rotator.err
}

type adminHashLogoutRevokerStub struct {
	result         AdminSessionHashLogoutResult
	err            error
	ctx            context.Context
	input          RevokeAdminSessionByRefreshHashInput
	callCount      int
	waitForContext bool
}

func (revoker *adminHashLogoutRevokerStub) RevokeByRefreshHash(
	ctx context.Context,
	input RevokeAdminSessionByRefreshHashInput,
) (AdminSessionHashLogoutResult, error) {
	revoker.callCount++
	revoker.ctx = ctx
	revoker.input = input
	if revoker.waitForContext {
		<-ctx.Done()
		return AdminSessionHashLogoutResult{}, ctx.Err()
	}
	return revoker.result, revoker.err
}

type adminClientIPResolverStub struct {
	address   netip.Addr
	err       error
	request   *http.Request
	callCount int
}

func (resolver *adminClientIPResolverStub) ResolveAdminClientIP(
	request *http.Request,
) (netip.Addr, error) {
	resolver.callCount++
	resolver.request = request
	return resolver.address, resolver.err
}

func newAdminHTTPTestAccessTokens(t *testing.T) *AccessTokenManager {
	t.Helper()
	manager, err := NewAccessTokenManager(
		bytes.Repeat([]byte{0x6b}, sha256.Size),
		AccessTokenOptions{
			Issuer:   "w2cpay-admin-test",
			Audience: "w2cpay-admin-web-test",
			TTL:      10 * time.Minute,
			Clock: AccessTokenClockFunc(func() time.Time {
				return browserSecurityTestNow
			}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Wipe)
	return manager
}

func deterministicAdminHTTPRefreshToken(
	t *testing.T,
	value byte,
) (string, [sha256.Size]byte) {
	t.Helper()
	token, digest, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{value}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return token, digest
}

func newAdminHTTPTestRequest(
	t *testing.T,
	refreshToken string,
	body string,
) *http.Request {
	t.Helper()
	csrfToken := deterministicCSRFToken(t, 0x66)
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/admin/v1/auth/refresh",
		strings.NewReader(body),
	)
	request.Header.Set("Origin", "https://admin-pay.example.com")
	request.Header.Set(AdminCSRFHeaderName, csrfToken)
	request.Header.Set("User-Agent", "W2C Admin Test/1.0")
	request.AddCookie(&http.Cookie{
		Name:  AdminCSRFCookieName,
		Value: csrfToken,
	})
	request.AddCookie(&http.Cookie{
		Name:  AdminRefreshCookieName,
		Value: refreshToken,
	})
	return request
}

func newAdminHTTPTestHandler(
	t *testing.T,
	rotator AdminRefreshRotator,
	accessTokens *AccessTokenManager,
	clientIPs AdminClientIPResolver,
) (*AdminRefreshHTTPHandler, string, [sha256.Size]byte) {
	t.Helper()
	browser := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	newToken, newHash := deterministicAdminHTTPRefreshToken(t, 0x74)
	ids := []string{adminHTTPNewRefreshID, adminHTTPAccessTokenID}
	nextID := 0
	handler, err := newAdminRefreshHTTPHandler(
		browser,
		rotator,
		accessTokens,
		clientIPs,
		func() (string, [sha256.Size]byte, error) {
			return newToken, newHash, nil
		},
		func() (string, error) {
			if nextID >= len(ids) {
				return "", errors.New("unexpected ID request")
			}
			value := ids[nextID]
			nextID++
			return value, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return handler, newToken, newHash
}

func TestAdminRefreshHTTPHandlerRotatesAndUsesDatabaseExpiry(t *testing.T) {
	oldToken, oldHash := deterministicAdminHTTPRefreshToken(t, 0x73)
	actualRefreshExpiry := browserSecurityTestNow.UTC().
		Truncate(time.Second).
		Add(4 * time.Hour)
	rotator := &adminRefreshRotatorStub{result: AdminRefreshRotation{
		Status:           AdminSessionRotateRotated,
		UserID:           testAdminUserID,
		SessionID:        testAdminSessionID,
		FamilyID:         testAdminFamilyID,
		RefreshTokenID:   adminHTTPNewRefreshID,
		RefreshExpiresAt: actualRefreshExpiry,
	}}
	clientIPs := &adminClientIPResolverStub{
		address: netip.MustParseAddr("::ffff:192.0.2.80"),
	}
	accessTokens := newAdminHTTPTestAccessTokens(t)
	handler, newToken, newHash := newAdminHTTPTestHandler(
		t,
		rotator,
		accessTokens,
		clientIPs,
	)
	request := newAdminHTTPTestRequest(t, oldToken, "")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	if rotator.callCount != 1 ||
		clientIPs.callCount != 1 ||
		clientIPs.request != request {
		t.Fatalf(
			"dependencies were not called once with request context: rotate=%d ip=%d",
			rotator.callCount,
			clientIPs.callCount,
		)
	}
	databaseDeadline, hasDatabaseDeadline := rotator.ctx.Deadline()
	if !hasDatabaseDeadline ||
		databaseDeadline.Sub(time.Now()) > DefaultAdminHTTPDatabaseTimeout ||
		databaseDeadline.Before(time.Now()) {
		t.Fatalf("rotation context deadline = %s, present=%v", databaseDeadline, hasDatabaseDeadline)
	}
	if rotator.input.PresentedTokenHash != oldHash ||
		rotator.input.NewRefreshTokenID != adminHTTPNewRefreshID ||
		rotator.input.NewRefreshTokenHash != newHash ||
		rotator.input.RequestIP != netip.MustParseAddr("192.0.2.80") ||
		rotator.input.UserAgentHash != sha256.Sum256([]byte("W2C Admin Test/1.0")) {
		t.Fatalf("unexpected rotation input: %#v", rotator.input)
	}
	wantRequestedExpiry := browserSecurityTestNow.UTC().
		Add(30 * 24 * time.Hour).
		Truncate(time.Second)
	if !rotator.input.NewRefreshExpiresAt.Equal(wantRequestedExpiry) {
		t.Fatalf(
			"requested expiry = %s; want %s",
			rotator.input.NewRefreshExpiresAt,
			wantRequestedExpiry,
		)
	}

	response := recorder.Result()
	defer response.Body.Close()
	var refreshCookie *http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == AdminRefreshCookieName {
			refreshCookie = cookie
		}
	}
	if refreshCookie == nil ||
		refreshCookie.Value != newToken ||
		!refreshCookie.Expires.Equal(actualRefreshExpiry) ||
		refreshCookie.MaxAge != 4*60*60-1 ||
		!refreshCookie.Secure ||
		!refreshCookie.HttpOnly ||
		refreshCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected rotated refresh cookie: %#v", refreshCookie)
	}

	var payload adminRefreshHTTPSuccess
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.TokenType != adminRefreshTokenType ||
		payload.AccessToken == "" ||
		payload.ExpiresAt == "" ||
		strings.Contains(recorder.Body.String(), newToken) {
		t.Fatalf("unexpected success payload: %#v", payload)
	}
	claims, err := accessTokens.Verify(payload.AccessToken)
	if err != nil {
		t.Fatalf("verify issued access token: %v", err)
	}
	if claims.Subject != testAdminUserID ||
		claims.SessionID != testAdminSessionID ||
		claims.TokenID != adminHTTPAccessTokenID ||
		payload.ExpiresAt != claims.ExpiresAt.Format(time.RFC3339) {
		t.Fatalf("unexpected access identity: %#v, payload=%#v", claims, payload)
	}
	assertAdminHTTPResponseSecurityHeaders(t, recorder.Header())
}

func TestAdminRefreshHTTPHandlerMalformedAndUnknownAreUniformAndHitDatabase(
	t *testing.T,
) {
	unknownToken, _ := deterministicAdminHTTPRefreshToken(t, 0x75)
	tests := []struct {
		name    string
		carrier string
	}{
		{name: "malformed", carrier: "malformed"},
		{name: "unknown canonical", carrier: unknownToken},
	}
	var firstStatus int
	var firstBody string
	var firstCookie string
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rotator := &adminRefreshRotatorStub{result: AdminRefreshRotation{
				Status: AdminSessionRotateTokenNotFound,
			}}
			handler, _, _ := newAdminHTTPTestHandler(
				t,
				rotator,
				newAdminHTTPTestAccessTokens(t),
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.81"),
				},
			)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, test.carrier, ""),
			)

			if rotator.callCount != 1 ||
				rotator.input.PresentedTokenHash == ([sha256.Size]byte{}) {
				t.Fatalf(
					"carrier did not reach hash-only DB lookup: calls=%d hash=%x",
					rotator.callCount,
					rotator.input.PresentedTokenHash,
				)
			}
			cookie := recorder.Header().Get("Set-Cookie")
			if !strings.Contains(cookie, AdminRefreshCookieName+"=") ||
				!strings.Contains(cookie, "Max-Age=0") {
				t.Fatalf("terminal rejection did not clear refresh cookie: %q", cookie)
			}
			if index == 0 {
				firstStatus = recorder.Code
				firstBody = recorder.Body.String()
				firstCookie = cookie
			} else if recorder.Code != firstStatus ||
				recorder.Body.String() != firstBody ||
				cookie != firstCookie {
				t.Fatalf(
					"rejections differ: status=%d/%d body=%q/%q cookie=%q/%q",
					recorder.Code,
					firstStatus,
					recorder.Body.String(),
					firstBody,
					cookie,
					firstCookie,
				)
			}
			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != string(adminRefreshRejectedBody) {
				t.Fatalf(
					"unexpected rejection: %d %q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestAdminRefreshHTTPHandlerTerminalStatusesAreUniform(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x76)
	statuses := []string{
		AdminSessionRotateReuseDetected,
		AdminSessionRotateTokenNotFound,
		AdminSessionRotateCompromised,
		AdminSessionRotateRevoked,
		AdminSessionRotateSessionExpired,
		AdminSessionRotateUserInactive,
		AdminSessionRotateTokenRevoked,
		AdminSessionRotateTokenExpired,
	}
	for _, status := range statuses {
		t.Run(status, func(t *testing.T) {
			handler, _, _ := newAdminHTTPTestHandler(
				t,
				&adminRefreshRotatorStub{
					result: AdminRefreshRotation{Status: status},
				},
				newAdminHTTPTestAccessTokens(t),
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.82"),
				},
			)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, oldToken, ""),
			)
			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != string(adminRefreshRejectedBody) ||
				!strings.Contains(
					recorder.Header().Get("Set-Cookie"),
					AdminRefreshCookieName+"=",
				) {
				t.Fatalf(
					"status %s leaked a distinct response: %d %q %q",
					status,
					recorder.Code,
					recorder.Body.String(),
					recorder.Header().Get("Set-Cookie"),
				)
			}
		})
	}
}

func TestAdminRefreshHTTPHandlerIntegrityStatusesReturn503AndPreserveCookie(
	t *testing.T,
) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x7c)
	for _, status := range []string{
		AdminSessionRotateInvalid,
		AdminSessionRotateTokenInvalidState,
		AdminSessionRotateScopeMismatch,
		"UNKNOWN_STATUS",
		"",
	} {
		t.Run(status, func(t *testing.T) {
			handler, _, _ := newAdminHTTPTestHandler(
				t,
				&adminRefreshRotatorStub{
					result: AdminRefreshRotation{Status: status},
				},
				newAdminHTTPTestAccessTokens(t),
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.88"),
				},
			)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, oldToken, ""),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != adminRefreshUnavailableBody ||
				recorder.Header().Get("Set-Cookie") != "" {
				t.Fatalf(
					"integrity status %q response = %d %q cookie=%q",
					status,
					recorder.Code,
					recorder.Body,
					recorder.Header().Get("Set-Cookie"),
				)
			}
		})
	}
}

func TestAdminRefreshHTTPHandlerRejectsBrowserBoundaryAndNonemptyBodyBeforeDB(
	t *testing.T,
) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x77)
	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{
			name: "nonempty body",
			mutate: func(request *http.Request) {
				request.Body = ioNopCloserForAdminHTTP(`{}`)
				request.ContentLength = 2
			},
		},
		{
			name: "missing origin",
			mutate: func(request *http.Request) {
				request.Header.Del("Origin")
			},
		},
		{
			name: "missing CSRF",
			mutate: func(request *http.Request) {
				request.Header.Del(AdminCSRFHeaderName)
			},
		},
		{
			name: "duplicate refresh",
			mutate: func(request *http.Request) {
				request.AddCookie(&http.Cookie{
					Name:  AdminRefreshCookieName,
					Value: oldToken,
				})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rotator := &adminRefreshRotatorStub{}
			handler, _, _ := newAdminHTTPTestHandler(
				t,
				rotator,
				newAdminHTTPTestAccessTokens(t),
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.83"),
				},
			)
			request := newAdminHTTPTestRequest(t, oldToken, "")
			test.mutate(request)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != string(adminRefreshRejectedBody) ||
				rotator.callCount != 0 ||
				recorder.Header().Get("Set-Cookie") != "" {
				t.Fatalf(
					"pre-DB rejection = %d %q calls=%d cookie=%q",
					recorder.Code,
					recorder.Body.String(),
					rotator.callCount,
					recorder.Header().Get("Set-Cookie"),
				)
			}
		})
	}
}

func TestAdminRefreshHTTPHandlerHandlesDependencyOutcomesFailClosed(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x78)
	t.Run("uncertain database outcome clears carrier", func(t *testing.T) {
		rotator := &adminRefreshRotatorStub{
			err: errors.New("database timeout"),
		}
		handler, _, _ := newAdminHTTPTestHandler(
			t,
			rotator,
			newAdminHTTPTestAccessTokens(t),
			&adminClientIPResolverStub{
				address: netip.MustParseAddr("192.0.2.84"),
			},
		)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
		if recorder.Code != http.StatusServiceUnavailable ||
			recorder.Body.String() != string(adminRefreshUnavailableBody) ||
			!strings.Contains(
				recorder.Header().Get("Set-Cookie"),
				AdminRefreshCookieName+"=",
			) {
			t.Fatalf("database failure response = %d %q", recorder.Code, recorder.Body)
		}
	})

	t.Run("replacement conflict preserves old carrier", func(t *testing.T) {
		handler, _, _ := newAdminHTTPTestHandler(
			t,
			&adminRefreshRotatorStub{
				result: AdminRefreshRotation{Status: AdminSessionRotateConflict},
			},
			newAdminHTTPTestAccessTokens(t),
			&adminClientIPResolverStub{
				address: netip.MustParseAddr("192.0.2.85"),
			},
		)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
		if recorder.Code != http.StatusServiceUnavailable ||
			recorder.Body.String() != string(adminRefreshUnavailableBody) ||
			recorder.Header().Get("Set-Cookie") != "" {
			t.Fatalf(
				"conflict response = %d %q cookie=%q",
				recorder.Code,
				recorder.Body,
				recorder.Header().Get("Set-Cookie"),
			)
		}
	})

	t.Run("store protocol violation clears possibly committed rotation", func(t *testing.T) {
		handler, _, _ := newAdminHTTPTestHandler(
			t,
			&adminRefreshRotatorStub{
				err: ErrAdminSessionStoreProtocol,
			},
			newAdminHTTPTestAccessTokens(t),
			&adminClientIPResolverStub{
				address: netip.MustParseAddr("192.0.2.97"),
			},
		)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
		if recorder.Code != http.StatusServiceUnavailable ||
			recorder.Body.String() != adminRefreshUnavailableBody ||
			!strings.Contains(
				recorder.Header().Get("Set-Cookie"),
				AdminRefreshCookieName+"=",
			) {
			t.Fatalf(
				"protocol response = %d %q cookie=%q",
				recorder.Code,
				recorder.Body,
				recorder.Header().Get("Set-Cookie"),
			)
		}
	})

	t.Run("access signer failure clears committed rotation", func(t *testing.T) {
		accessTokens := newAdminHTTPTestAccessTokens(t)
		accessTokens.Wipe()
		handler, _, _ := newAdminHTTPTestHandler(
			t,
			&adminRefreshRotatorStub{result: AdminRefreshRotation{
				Status:         AdminSessionRotateRotated,
				UserID:         testAdminUserID,
				SessionID:      testAdminSessionID,
				FamilyID:       testAdminFamilyID,
				RefreshTokenID: adminHTTPNewRefreshID,
				RefreshExpiresAt: browserSecurityTestNow.UTC().
					Truncate(time.Second).
					Add(time.Hour),
			}},
			accessTokens,
			&adminClientIPResolverStub{
				address: netip.MustParseAddr("192.0.2.86"),
			},
		)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
		if recorder.Code != http.StatusServiceUnavailable ||
			!strings.Contains(
				recorder.Header().Get("Set-Cookie"),
				AdminRefreshCookieName+"=",
			) {
			t.Fatalf("signer failure did not fail closed: %d", recorder.Code)
		}
	})
}

func TestAdminRefreshHTTPHandlerDatabaseTimeoutIsBoundedAndClearsCookie(
	t *testing.T,
) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x7d)
	rotator := &adminRefreshRotatorStub{waitForContext: true}
	handler, _, _ := newAdminHTTPTestHandler(
		t,
		rotator,
		newAdminHTTPTestAccessTokens(t),
		&adminClientIPResolverStub{
			address: netip.MustParseAddr("192.0.2.89"),
		},
	)
	handler.databaseTimeout = minAdminHTTPDatabaseTimeout
	startedAt := time.Now()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))

	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Body.String() != adminRefreshUnavailableBody ||
		!strings.Contains(
			recorder.Header().Get("Set-Cookie"),
			AdminRefreshCookieName+"=",
		) ||
		rotator.callCount != 1 ||
		!errors.Is(rotator.ctx.Err(), context.DeadlineExceeded) ||
		time.Since(startedAt) < minAdminHTTPDatabaseTimeout ||
		time.Since(startedAt) > time.Second {
		t.Fatalf(
			"timeout response = %d %q calls=%d ctx=%v elapsed=%s",
			recorder.Code,
			recorder.Body,
			rotator.callCount,
			rotator.ctx.Err(),
			time.Since(startedAt),
		)
	}
}

func TestAdminRefreshHTTPHandlerRejectsInvalidClientIPBeforeDB(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x79)
	rotator := &adminRefreshRotatorStub{}
	handler, _, _ := newAdminHTTPTestHandler(
		t,
		rotator,
		newAdminHTTPTestAccessTokens(t),
		&adminClientIPResolverStub{err: errors.New("untrusted proxy chain")},
	)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
	if recorder.Code != http.StatusUnauthorized ||
		recorder.Body.String() != string(adminRefreshRejectedBody) ||
		rotator.callCount != 0 {
		t.Fatalf(
			"invalid IP response = %d %q calls=%d",
			recorder.Code,
			recorder.Body,
			rotator.callCount,
		)
	}
}

func TestAdminRefreshHTTPHandlerRejectsInvalidGeneratedMaterialBeforeDB(
	t *testing.T,
) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x7a)
	validNewToken, validNewHash := deterministicAdminHTTPRefreshToken(t, 0x7b)
	tests := []struct {
		name          string
		generateToken adminRefreshTokenGenerator
		ids           []string
	}{
		{
			name: "carrier hash mismatch",
			generateToken: func() (string, [sha256.Size]byte, error) {
				badHash := validNewHash
				badHash[0] ^= 0xff
				return validNewToken, badHash, nil
			},
			ids: []string{adminHTTPNewRefreshID, adminHTTPAccessTokenID},
		},
		{
			name: "invalid refresh ID",
			generateToken: func() (string, [sha256.Size]byte, error) {
				return validNewToken, validNewHash, nil
			},
			ids: []string{"not-a-refresh-id", adminHTTPAccessTokenID},
		},
		{
			name: "invalid access ID",
			generateToken: func() (string, [sha256.Size]byte, error) {
				return validNewToken, validNewHash, nil
			},
			ids: []string{adminHTTPNewRefreshID, "not-an-access-id"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rotator := &adminRefreshRotatorStub{}
			nextID := 0
			handler, err := newAdminRefreshHTTPHandler(
				newTestBrowserSecurity(t, "https://admin-pay.example.com"),
				rotator,
				newAdminHTTPTestAccessTokens(t),
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.87"),
				},
				test.generateToken,
				func() (string, error) {
					value := test.ids[nextID]
					nextID++
					return value, nil
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, oldToken, ""),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != string(adminRefreshUnavailableBody) ||
				rotator.callCount != 0 ||
				recorder.Header().Get("Set-Cookie") != "" {
				t.Fatalf(
					"generated-material failure = %d %q calls=%d cookie=%q",
					recorder.Code,
					recorder.Body,
					rotator.callCount,
					recorder.Header().Get("Set-Cookie"),
				)
			}
		})
	}
}

func TestAdminLogoutHTTPHandlerMalformedAndUnknownAreUniform204(t *testing.T) {
	unknownToken, _ := deterministicAdminHTTPRefreshToken(t, 0x7e)
	tests := []struct {
		name    string
		carrier string
	}{
		{name: "malformed", carrier: "malformed"},
		{name: "unknown canonical", carrier: unknownToken},
	}
	var firstCookie string
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			revoker := &adminHashLogoutRevokerStub{
				result: AdminSessionHashLogoutResult{
					Status: AdminSessionRevokeTokenNotFound,
				},
			}
			clientIPs := &adminClientIPResolverStub{
				address: netip.MustParseAddr("::ffff:192.0.2.91"),
			}
			handler, err := NewAdminLogoutHTTPHandler(
				newTestBrowserSecurity(t, "https://admin-pay.example.com"),
				revoker,
				clientIPs,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := newAdminHTTPTestRequest(t, test.carrier, "")
			request.URL.Path = "/api/admin/v1/auth/logout"
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusNoContent ||
				recorder.Body.Len() != 0 ||
				revoker.callCount != 1 ||
				revoker.input.PresentedTokenHash == ([sha256.Size]byte{}) ||
				revoker.input.RequestIP != netip.MustParseAddr("192.0.2.91") ||
				revoker.input.UserAgentHash !=
					sha256.Sum256([]byte("W2C Admin Test/1.0")) {
				t.Fatalf(
					"logout result = %d %q calls=%d input=%#v",
					recorder.Code,
					recorder.Body,
					revoker.callCount,
					revoker.input,
				)
			}
			deadline, hasDeadline := revoker.ctx.Deadline()
			if !hasDeadline ||
				deadline.Sub(time.Now()) > DefaultAdminHTTPDatabaseTimeout ||
				deadline.Before(time.Now()) {
				t.Fatalf("logout DB deadline = %s, present=%v", deadline, hasDeadline)
			}
			cookie := recorder.Header().Get("Set-Cookie")
			if !strings.Contains(cookie, AdminRefreshCookieName+"=") ||
				!strings.Contains(cookie, "Max-Age=0") {
				t.Fatalf("logout did not clear refresh cookie: %q", cookie)
			}
			if index == 0 {
				firstCookie = cookie
			} else if cookie != firstCookie {
				t.Fatalf("malformed/unknown logout cookies differ: %q / %q", cookie, firstCookie)
			}
			if recorder.Header().Get("Cache-Control") != "no-store" ||
				recorder.Header().Get("Pragma") != "no-cache" ||
				recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
				recorder.Header().Get("Content-Type") != "" {
				t.Fatalf("unexpected 204 headers: %#v", recorder.Header())
			}
		})
	}
}

func TestAdminLogoutHTTPHandlerKnownTerminalStatusesAreUniform(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x7f)
	for _, status := range []string{
		AdminSessionRevokeRevoked,
		AdminSessionRevokeAlreadyRevoked,
		AdminSessionRevokeAlreadyCompromised,
		AdminSessionRevokeExpired,
		AdminSessionRevokeUserInactiveRevoked,
		AdminSessionRevokeTokenNotFound,
	} {
		t.Run(status, func(t *testing.T) {
			handler, err := NewAdminLogoutHTTPHandler(
				newTestBrowserSecurity(t, "https://admin-pay.example.com"),
				&adminHashLogoutRevokerStub{
					result: AdminSessionHashLogoutResult{Status: status},
				},
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.92"),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, oldToken, ""),
			)
			if recorder.Code != http.StatusNoContent ||
				recorder.Body.Len() != 0 ||
				!strings.Contains(
					recorder.Header().Get("Set-Cookie"),
					AdminRefreshCookieName+"=",
				) {
				t.Fatalf(
					"terminal status %q response = %d %q cookie=%q",
					status,
					recorder.Code,
					recorder.Body,
					recorder.Header().Get("Set-Cookie"),
				)
			}
		})
	}
}

func TestAdminLogoutHTTPHandlerIntegrityAndDatabaseFailuresPreserveCookie(
	t *testing.T,
) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x80)
	tests := []struct {
		name   string
		result AdminSessionHashLogoutResult
		err    error
	}{
		{
			name: "invalid input protocol",
			result: AdminSessionHashLogoutResult{
				Status: AdminSessionRevokeInvalid,
			},
		},
		{
			name: "token invalid state",
			result: AdminSessionHashLogoutResult{
				Status: AdminSessionRevokeTokenInvalidState,
			},
		},
		{
			name: "session not found protocol",
			result: AdminSessionHashLogoutResult{
				Status: AdminSessionRevokeNotFound,
			},
		},
		{
			name: "scope mismatch protocol",
			result: AdminSessionHashLogoutResult{
				Status: AdminSessionRevokeScopeMismatch,
			},
		},
		{
			name: "database error",
			err:  errors.New("database timeout"),
		},
		{
			name: "unknown protocol",
			result: AdminSessionHashLogoutResult{
				Status: "UNKNOWN",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := NewAdminLogoutHTTPHandler(
				newTestBrowserSecurity(t, "https://admin-pay.example.com"),
				&adminHashLogoutRevokerStub{
					result: test.result,
					err:    test.err,
				},
				&adminClientIPResolverStub{
					address: netip.MustParseAddr("192.0.2.93"),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(
				recorder,
				newAdminHTTPTestRequest(t, oldToken, ""),
			)
			if recorder.Code != http.StatusServiceUnavailable ||
				recorder.Body.String() != adminRefreshUnavailableBody ||
				recorder.Header().Get("Set-Cookie") != "" {
				t.Fatalf(
					"failure response = %d %q cookie=%q",
					recorder.Code,
					recorder.Body,
					recorder.Header().Get("Set-Cookie"),
				)
			}
			assertAdminHTTPResponseSecurityHeaders(t, recorder.Header())
		})
	}
}

func TestAdminLogoutHTTPHandlerRejectsBrowserBoundaryBeforeDB(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x81)
	tests := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{
			name: "nonempty body",
			mutate: func(request *http.Request) {
				request.Body = ioNopCloserForAdminHTTP("x")
				request.ContentLength = 1
			},
		},
		{
			name: "wrong method",
			mutate: func(request *http.Request) {
				request.Method = http.MethodGet
			},
		},
		{
			name: "missing origin",
			mutate: func(request *http.Request) {
				request.Header.Del("Origin")
			},
		},
		{
			name: "missing CSRF",
			mutate: func(request *http.Request) {
				request.Header.Del(AdminCSRFHeaderName)
			},
		},
		{
			name:   "invalid IP",
			mutate: func(*http.Request) {},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			revoker := &adminHashLogoutRevokerStub{}
			clientIPs := &adminClientIPResolverStub{
				address: netip.MustParseAddr("192.0.2.94"),
			}
			if test.name == "invalid IP" {
				clientIPs.address = netip.Addr{}
			}
			handler, err := NewAdminLogoutHTTPHandler(
				newTestBrowserSecurity(t, "https://admin-pay.example.com"),
				revoker,
				clientIPs,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := newAdminHTTPTestRequest(t, oldToken, "")
			test.mutate(request)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusUnauthorized ||
				recorder.Body.String() != adminRefreshRejectedBody ||
				recorder.Header().Get("Set-Cookie") != "" ||
				revoker.callCount != 0 {
				t.Fatalf(
					"pre-DB response = %d %q cookie=%q calls=%d",
					recorder.Code,
					recorder.Body,
					recorder.Header().Get("Set-Cookie"),
					revoker.callCount,
				)
			}
		})
	}
}

func TestAdminLogoutHTTPHandlerDatabaseTimeoutPreservesCookie(t *testing.T) {
	oldToken, _ := deterministicAdminHTTPRefreshToken(t, 0x82)
	revoker := &adminHashLogoutRevokerStub{waitForContext: true}
	handler, err := NewAdminLogoutHTTPHandler(
		newTestBrowserSecurity(t, "https://admin-pay.example.com"),
		revoker,
		&adminClientIPResolverStub{
			address: netip.MustParseAddr("192.0.2.95"),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	handler.databaseTimeout = minAdminHTTPDatabaseTimeout
	startedAt := time.Now()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, newAdminHTTPTestRequest(t, oldToken, ""))
	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Body.String() != adminRefreshUnavailableBody ||
		recorder.Header().Get("Set-Cookie") != "" ||
		revoker.callCount != 1 ||
		!errors.Is(revoker.ctx.Err(), context.DeadlineExceeded) ||
		time.Since(startedAt) < minAdminHTTPDatabaseTimeout ||
		time.Since(startedAt) > time.Second {
		t.Fatalf(
			"timeout response = %d %q cookie=%q calls=%d ctx=%v elapsed=%s",
			recorder.Code,
			recorder.Body,
			recorder.Header().Get("Set-Cookie"),
			revoker.callCount,
			revoker.ctx.Err(),
			time.Since(startedAt),
		)
	}
}

func TestNewAdminLogoutHTTPHandlerRejectsUnsafeDependencies(t *testing.T) {
	browser := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	revoker := &adminHashLogoutRevokerStub{}
	clientIPs := &adminClientIPResolverStub{
		address: netip.MustParseAddr("192.0.2.96"),
	}
	tests := []struct {
		name      string
		browser   *BrowserSecurity
		revoker   AdminHashLogoutRevoker
		clientIPs AdminClientIPResolver
	}{
		{name: "nil browser", revoker: revoker, clientIPs: clientIPs},
		{name: "nil revoker", browser: browser, clientIPs: clientIPs},
		{name: "nil IP resolver", browser: browser, revoker: revoker},
		{
			name:      "typed nil revoker",
			browser:   browser,
			revoker:   (*adminHashLogoutRevokerStub)(nil),
			clientIPs: clientIPs,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := NewAdminLogoutHTTPHandler(
				test.browser,
				test.revoker,
				test.clientIPs,
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminLogoutHTTPConfig) {
				t.Fatalf("handler, error = %#v, %v", handler, err)
			}
		})
	}
}

func TestNewAdminRefreshHTTPHandlerRejectsUnsafeDependencies(t *testing.T) {
	browser := newTestBrowserSecurity(t, "https://admin-pay.example.com")
	rotator := &adminRefreshRotatorStub{}
	accessTokens := newAdminHTTPTestAccessTokens(t)
	clientIPs := &adminClientIPResolverStub{
		address: netip.MustParseAddr("192.0.2.90"),
	}
	tests := []struct {
		name         string
		browser      *BrowserSecurity
		rotator      AdminRefreshRotator
		accessTokens *AccessTokenManager
		clientIPs    AdminClientIPResolver
	}{
		{name: "nil browser", rotator: rotator, accessTokens: accessTokens, clientIPs: clientIPs},
		{name: "nil rotator", browser: browser, accessTokens: accessTokens, clientIPs: clientIPs},
		{name: "nil tokens", browser: browser, rotator: rotator, clientIPs: clientIPs},
		{name: "nil IP resolver", browser: browser, rotator: rotator, accessTokens: accessTokens},
		{
			name:         "typed nil IP resolver",
			browser:      browser,
			rotator:      rotator,
			accessTokens: accessTokens,
			clientIPs:    (*adminClientIPResolverStub)(nil),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := NewAdminRefreshHTTPHandler(
				test.browser,
				test.rotator,
				test.accessTokens,
				test.clientIPs,
			)
			if handler != nil ||
				!errors.Is(err, ErrInvalidAdminRefreshHTTPConfig) {
				t.Fatalf("handler, error = %#v, %v", handler, err)
			}
		})
	}

	longTTLBrowser, err := NewBrowserSecurity(BrowserSecurityOptions{
		RefreshTTL:     31 * 24 * time.Hour,
		AllowedOrigins: []string{"https://admin-pay.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if handler, err := NewAdminRefreshHTTPHandler(
		longTTLBrowser,
		rotator,
		accessTokens,
		clientIPs,
	); handler != nil || !errors.Is(err, ErrInvalidAdminRefreshHTTPConfig) {
		t.Fatalf("long TTL handler, error = %#v, %v", handler, err)
	}
}

func assertAdminHTTPResponseSecurityHeaders(
	t *testing.T,
	header http.Header,
) {
	t.Helper()
	if header.Get("Cache-Control") != "no-store" ||
		header.Get("Pragma") != "no-cache" ||
		header.Get("Content-Type") != "application/json; charset=utf-8" ||
		header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing response security headers: %#v", header)
	}
}

func ioNopCloserForAdminHTTP(value string) io.ReadCloser {
	return io.NopCloser(strings.NewReader(value))
}
