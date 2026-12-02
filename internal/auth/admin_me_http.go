package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

var (
	ErrInvalidAdminMeHTTPConfig = errors.New(
		"invalid administrator current-principal HTTP configuration",
	)
	ErrAdminRequestPrincipalUnavailable = errors.New(
		"trusted administrator request principal is unavailable",
	)
)

const (
	adminMeInvalidRequestBody = "{\"error\":\"invalid_request\"}\n"
	adminMeMethodRejectedBody = "{\"error\":\"method_not_allowed\"}\n"
	adminMeUnavailableBody    = "{\"error\":\"temporarily_unavailable\"}\n"
)

// AdminRequestPrincipal is the minimum sanitized identity snapshot that may be
// placed in a request context after access-token validation, live session
// validation, and live PostgreSQL RBAC resolution all succeed. It deliberately
// excludes access claims, token IDs, raw token carriers, password material,
// and MFA secret state.
type AdminRequestPrincipal struct {
	UserID        string
	SessionID     string
	Username      string
	Email         string
	Roles         []AdminRoleAssignment
	Authorization *Authorization
}

// AdminRequestPrincipalProvider reads a principal only from a trusted
// server-side request boundary, such as a private typed context value injected
// by authentication middleware. Implementations must not reconstruct identity
// from request headers, query parameters, cookies, or request bodies.
type AdminRequestPrincipalProvider interface {
	ResolveAdminRequestPrincipal(
		request *http.Request,
	) (AdminRequestPrincipal, error)
}

// AdminMeHTTPHandler returns a safe, current view of the authenticated
// administrator. Authentication and live authorization resolution happen
// before this transport through AdminRequestPrincipalProvider.
type AdminMeHTTPHandler struct {
	principals AdminRequestPrincipalProvider
}

func NewAdminMeHTTPHandler(
	principals AdminRequestPrincipalProvider,
) (*AdminMeHTTPHandler, error) {
	if isNilAuthValue(principals) {
		return nil, ErrInvalidAdminMeHTTPConfig
	}
	return &AdminMeHTTPHandler{principals: principals}, nil
}

type adminMeHTTPResponse struct {
	User        adminMeUserResponse         `json:"user"`
	Session     adminMeSessionResponse      `json:"session"`
	Roles       []adminMeRoleResponse       `json:"roles"`
	Permissions []adminMePermissionResponse `json:"permissions"`
}

type adminMeUserResponse struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type adminMeSessionResponse struct {
	ID string `json:"id"`
}

type adminMeRoleResponse struct {
	Code       string  `json:"code"`
	Scope      string  `json:"scope"`
	MerchantID *string `json:"merchant_id"`
}

type adminMePermissionResponse struct {
	Code       string  `json:"code"`
	Scope      string  `json:"scope"`
	MerchantID *string `json:"merchant_id"`
}

func (handler *AdminMeHTTPHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil {
		return
	}
	setAdminMeHTTPResponseHeaders(writer)

	if handler == nil ||
		isNilAuthValue(handler.principals) ||
		request == nil ||
		request.Context() == nil ||
		request.Context().Err() != nil {
		writeAdminMeHTTPError(writer, http.StatusServiceUnavailable)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeAdminMeHTTPError(writer, http.StatusMethodNotAllowed)
		return
	}
	if !emptyAdminMeHTTPRequestBody(request) {
		writeAdminMeHTTPError(writer, http.StatusBadRequest)
		return
	}

	principal, err := handler.principals.ResolveAdminRequestPrincipal(request)
	if err != nil {
		writeAdminMeHTTPError(writer, http.StatusServiceUnavailable)
		return
	}
	response, ok := buildAdminMeHTTPResponse(principal)
	if !ok {
		writeAdminMeHTTPError(writer, http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(response)
	if err != nil {
		writeAdminMeHTTPError(writer, http.StatusServiceUnavailable)
		return
	}
	body = append(body, '\n')
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func buildAdminMeHTTPResponse(
	principal AdminRequestPrincipal,
) (adminMeHTTPResponse, bool) {
	if !isCanonicalUUIDv7(principal.UserID) ||
		!isCanonicalUUIDv7(principal.SessionID) ||
		!validResolvedAdminIdentity(principal.Username, principal.Email) ||
		principal.Authorization == nil {
		return adminMeHTTPResponse{}, false
	}

	roles, err := normalizeAdminRoleAssignments(principal.Roles)
	if err != nil {
		return adminMeHTTPResponse{}, false
	}
	response := adminMeHTTPResponse{
		User: adminMeUserResponse{
			ID:       principal.UserID,
			Username: principal.Username,
			Email:    principal.Email,
		},
		Session: adminMeSessionResponse{ID: principal.SessionID},
		Roles:   make([]adminMeRoleResponse, 0, len(roles)),
	}
	for _, role := range roles {
		response.Roles = append(response.Roles, adminMeRoleResponse{
			Code:       role.Code,
			Scope:      string(role.Scope),
			MerchantID: adminMeMerchantID(role.Scope, role.MerchantID),
		})
	}

	grants := principal.Authorization.EffectivePermissions()
	response.Permissions = make(
		[]adminMePermissionResponse,
		0,
		len(grants),
	)
	for _, grant := range grants {
		if !validAdminMePermissionGrant(grant) {
			return adminMeHTTPResponse{}, false
		}
		response.Permissions = append(
			response.Permissions,
			adminMePermissionResponse{
				Code:       grant.Permission,
				Scope:      string(grant.Scope),
				MerchantID: adminMeMerchantID(grant.Scope, grant.MerchantID),
			},
		)
	}
	return response, true
}

func adminMeMerchantID(
	scope PermissionGrantScope,
	merchantID string,
) *string {
	if scope == PermissionGrantScopePlatform {
		return nil
	}
	result := merchantID
	return &result
}

func validAdminMePermissionGrant(grant PermissionGrant) bool {
	if !isValidPermissionCode(grant.Permission) {
		return false
	}
	switch grant.Scope {
	case PermissionGrantScopePlatform:
		return grant.MerchantID == ""
	case PermissionGrantScopeMerchant:
		return isCanonicalRFCUUID(grant.MerchantID)
	default:
		return false
	}
}

func emptyAdminMeHTTPRequestBody(request *http.Request) bool {
	if request == nil ||
		request.Body == nil ||
		request.Body == http.NoBody {
		return true
	}
	var probe [1]byte
	count, err := request.Body.Read(probe[:])
	return count == 0 && errors.Is(err, io.EOF)
}

func writeAdminMeHTTPError(writer http.ResponseWriter, status int) {
	body := adminMeUnavailableBody
	switch status {
	case http.StatusBadRequest:
		body = adminMeInvalidRequestBody
	case http.StatusMethodNotAllowed:
		body = adminMeMethodRejectedBody
	}
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func setAdminMeHTTPResponseHeaders(writer http.ResponseWriter) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
}
