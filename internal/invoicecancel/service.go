package invoicecancel

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// Service validates authorization, derives the actor's live invoice.cancel
// scope, and re-affirms every repository postcondition. Because
// payments.cancel_unfunded_invoice performs no RBAC check of its own, the scope
// carried on the Command is load-bearing: the repository must bind its
// invoice_no -> (id, merchant_id) resolution to exactly this scope so an actor
// can never cancel an Invoice outside their grants.
type Service struct {
	repository Repository
}

func NewService(repository Repository) (*Service, error) {
	if isNilValue(repository) {
		return nil, ErrInvalidConfiguration
	}
	return &Service{repository: repository}, nil
}

func (service *Service) CancelInvoice(
	ctx context.Context,
	authorization *auth.Authorization,
	input Input,
) (Cancellation, error) {
	if service == nil || isNilValue(service.repository) {
		return Cancellation{}, ErrUnavailable
	}
	if ctx == nil {
		return Cancellation{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return Cancellation{}, err
	}
	// The public Invoice reference cannot establish its Merchant. The scope
	// below (and the repository's scope-bound resolution) is the real fence;
	// this is a cheap fail-closed precheck only.
	if !hasPermission(authorization) {
		return Cancellation{}, ErrForbidden
	}
	if !validInput(input) {
		return Cancellation{}, ErrInvalidRequest
	}
	platformAllowed, merchantIDs, ok := permissionScope(authorization)
	if !ok {
		return Cancellation{}, ErrForbidden
	}

	command := Command{
		Input:                input,
		ActionCode:           ActionCode,
		ScopePlatformAllowed: platformAllowed,
		ScopeMerchantIDs:     merchantIDs,
	}
	result, err := service.repository.CancelUnfundedInvoice(ctx, command)
	if err != nil {
		return Cancellation{}, normalizeRepositoryError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return Cancellation{}, err
	}
	if !validRepositoryResult(result, command, authorization) {
		return Cancellation{}, ErrInvalidResult
	}
	return Cancellation{
		InvoiceNo: result.InvoiceNo,
		// A successful cancel is only reachable from PENDING (the function's
		// 23514 guard), so the pre-cancel status is this constant rather than a
		// value read back from the mutation.
		PreviousStatus: previousStatusPending,
		Status:         result.Status,
		InvoiceVersion: result.InvoiceVersion,
	}, nil
}

func hasPermission(authorization *auth.Authorization) bool {
	if authorization == nil {
		return false
	}
	for _, grant := range authorization.EffectivePermissions() {
		if grant.Permission == Permission {
			return true
		}
	}
	return false
}

// permissionScope derives the actor's live invoice.cancel scope from the
// authorization snapshot. A Platform grant returns platformAllowed=true and an
// empty merchant set (the flag alone authorizes the read-only resolution across
// merchants); otherwise the deduplicated, sorted merchant set is returned. It
// fails closed when neither a platform grant nor any merchant grant is present.
func permissionScope(authorization *auth.Authorization) (bool, []string, bool) {
	if authorization == nil {
		return false, nil, false
	}
	platformAllowed := false
	merchantIDs := make([]string, 0)
	seen := make(map[string]struct{})
	for _, grant := range authorization.EffectivePermissions() {
		if grant.Permission != Permission {
			continue
		}
		switch grant.Scope {
		case auth.PermissionGrantScopePlatform:
			platformAllowed = true
		case auth.PermissionGrantScopeMerchant:
			if !validUUID(grant.MerchantID) {
				continue
			}
			if _, duplicate := seen[grant.MerchantID]; duplicate {
				continue
			}
			seen[grant.MerchantID] = struct{}{}
			merchantIDs = append(merchantIDs, grant.MerchantID)
		}
	}
	if !platformAllowed && len(merchantIDs) == 0 {
		return false, nil, false
	}
	sort.Strings(merchantIDs)
	return platformAllowed, merchantIDs, true
}

func validInput(input Input) bool {
	return validUUID(input.UserID) &&
		validInvoiceNo(input.InvoiceNo) &&
		input.ExpectedVersion >= 1 &&
		input.ExpectedVersion < int64(^uint64(0)>>1) &&
		validReason(input.Reason) &&
		validRequestID(input.RequestID)
}

// validRepositoryResult re-affirms every fact the authoritative mutation
// actually returns: that it touched exactly the requested Invoice, reached the
// CANCELLED target, advanced the version by exactly one, and belongs to a
// Merchant the actor is still authorized for. It does NOT re-check the
// pre-cancel status — that the Invoice was PENDING is guaranteed by the
// function's own 23514 raise, not by any column it returns, so asserting it
// here would be a tautology rather than a postcondition. MerchantID is a
// postcondition only and is never surfaced to the client.
func validRepositoryResult(
	result RepositoryResult,
	command Command,
	authorization *auth.Authorization,
) bool {
	merchantID := result.MerchantID
	return validUUID(result.MerchantID) &&
		authorization != nil && authorization.Allows(Permission, &merchantID) &&
		result.InvoiceNo == command.InvoiceNo &&
		result.Status == cancelledStatus &&
		result.InvoiceVersion == command.ExpectedVersion+1
}

func validReason(value string) bool {
	return value == strings.TrimSpace(value) &&
		validText(value, 8, 1000) &&
		!containsCredentialMaterial(value)
}

func validText(value string, minimum, maximum int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	count := utf8.RuneCountInString(value)
	if count < minimum || count > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func containsCredentialMaterial(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{
		"authorization:", "authorization=", "bearer ", "password:",
		"password=", "api_secret:", "api_secret=", "webhook_secret:",
		"webhook_secret=", "access_token:", "access_token=", "w2c_sk_live_",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validInvoiceNo(value string) bool {
	const prefix = "inv_"
	if len(value) != len(prefix)+26 || !strings.HasPrefix(value, prefix) ||
		value[len(prefix)] < '0' || value[len(prefix)] > '7' {
		return false
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	for _, character := range value[len(prefix):] {
		if !strings.ContainsRune(alphabet, character) {
			return false
		}
	}
	return true
}

func validRequestID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for index, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case index > 0 && strings.ContainsRune("-_.:", rune(character)):
		default:
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return false
	}
	var decoded [16]byte
	source := 0
	for index := range decoded {
		if source == 8 || source == 13 || source == 18 || source == 23 {
			source++
		}
		high, highOK := lowerHex(value[source])
		low, lowOK := lowerHex(value[source+1])
		if !highOK || !lowOK {
			return false
		}
		decoded[index] = high<<4 | low
		source += 2
	}
	version := decoded[6] >> 4
	return version >= 1 && version <= 8 && decoded[8]&0xc0 == 0x80 &&
		decoded != [16]byte{}
}

func lowerHex(value byte) (byte, bool) {
	if value >= '0' && value <= '9' {
		return value - '0', true
	}
	if value >= 'a' && value <= 'f' {
		return value - 'a' + 10, true
	}
	return 0, false
}

func normalizeRepositoryError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrInvalidRequest):
		return ErrInvalidRequest
	case errors.Is(err, ErrForbidden):
		return ErrForbidden
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, ErrVersionConflict):
		return ErrVersionConflict
	case errors.Is(err, ErrInvalidState):
		return ErrInvalidState
	case errors.Is(err, ErrConflict):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
