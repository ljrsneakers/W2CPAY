package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

var (
	ErrAdminAccessDenied      = errors.New("administrator access denied")
	ErrAdminAccessUnavailable = errors.New("administrator access dependency unavailable")
)

const authorizationBearerPrefix = "Bearer "

type AdminSessionValidator interface {
	ValidateActive(
		ctx context.Context,
		userID string,
		sessionID string,
	) (ActiveAdminSession, error)
}

// AdminPrincipal contains only server-validated access-token and live-session
// state. Role names or permissions are deliberately absent; authorization must
// be resolved from trusted database grants after authentication.
type AdminPrincipal struct {
	UserID    string
	SessionID string
	TokenID   string
	Session   ActiveAdminSession
	Claims    AccessTokenClaims
}

type AdminAccessAuthenticator struct {
	tokens   *AccessTokenManager
	sessions AdminSessionValidator
}

func NewAdminAccessAuthenticator(
	tokens *AccessTokenManager,
	sessions AdminSessionValidator,
) (*AdminAccessAuthenticator, error) {
	if tokens == nil || sessions == nil {
		return nil, ErrAdminAccessUnavailable
	}
	return &AdminAccessAuthenticator{
		tokens:   tokens,
		sessions: sessions,
	}, nil
}

// AuthenticateRequest accepts exactly one fixed Bearer Authorization header,
// validates the access token, and then rechecks live database session/account
// state. A valid JWT alone is never sufficient authorization.
func (authenticator *AdminAccessAuthenticator) AuthenticateRequest(
	request *http.Request,
) (AdminPrincipal, error) {
	if authenticator == nil ||
		authenticator.tokens == nil ||
		authenticator.sessions == nil ||
		request == nil ||
		request.Context() == nil ||
		request.Context().Err() != nil {
		return AdminPrincipal{}, ErrAdminAccessUnavailable
	}

	authorization, scalar := singleScalarHeader(request.Header, "Authorization")
	if scalar != 1 ||
		!strings.HasPrefix(authorization, authorizationBearerPrefix) ||
		len(authorization) <= len(authorizationBearerPrefix) ||
		authorization != strings.TrimSpace(authorization) {
		return AdminPrincipal{}, ErrAdminAccessDenied
	}
	token := authorization[len(authorizationBearerPrefix):]
	if strings.ContainsAny(token, " \t\r\n,") {
		return AdminPrincipal{}, ErrAdminAccessDenied
	}

	claims, err := authenticator.tokens.Verify(token)
	if err != nil {
		if errors.Is(err, ErrAccessTokenManagerClosed) ||
			errors.Is(err, ErrInvalidAccessTokenConfig) {
			return AdminPrincipal{}, ErrAdminAccessUnavailable
		}
		return AdminPrincipal{}, ErrAdminAccessDenied
	}

	session, err := authenticator.sessions.ValidateActive(
		request.Context(),
		claims.Subject,
		claims.SessionID,
	)
	if err != nil {
		if errors.Is(err, ErrAdminSessionNotActive) {
			return AdminPrincipal{}, ErrAdminAccessDenied
		}
		return AdminPrincipal{}, ErrAdminAccessUnavailable
	}
	if session.UserID != claims.Subject ||
		session.SessionID != claims.SessionID {
		return AdminPrincipal{}, ErrAdminAccessUnavailable
	}

	return AdminPrincipal{
		UserID:    claims.Subject,
		SessionID: claims.SessionID,
		TokenID:   claims.TokenID,
		Session:   session,
		Claims:    claims,
	}, nil
}
