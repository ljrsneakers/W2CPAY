package manualreviewresolution

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// Service validates authorization and all repository postconditions. The
// repository remains responsible for resolving the Invoice's Merchant/Store
// and rechecking the actor's live, exact scope in its atomic database call.
type Service struct {
	repository Repository
}

func NewService(repository Repository) (*Service, error) {
	if isNilValue(repository) {
		return nil, ErrInvalidConfiguration
	}
	return &Service{repository: repository}, nil
}

func (service *Service) ResolveNoValidPayment(
	ctx context.Context,
	authorization *auth.Authorization,
	input Input,
) (Resolution, error) {
	if service == nil || isNilValue(service.repository) {
		return Resolution{}, ErrUnavailable
	}
	if ctx == nil {
		return Resolution{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return Resolution{}, err
	}
	// The public Invoice reference cannot establish its Merchant. This is a
	// cheap fail-closed precheck only. The repository contract requires an
	// atomic live permission check after resolving Invoice -> Store -> Merchant.
	if !hasPermission(authorization) {
		return Resolution{}, ErrForbidden
	}
	input.ClientIP = input.ClientIP.Unmap()
	if !validInput(input) {
		return Resolution{}, ErrInvalidRequest
	}

	fingerprint := requestFingerprint(input)
	command := Command{
		Input:              input,
		ActionCode:         ActionCode,
		ResolutionCode:     ResolutionCode,
		RequestFingerprint: fingerprint,
	}
	result, err := service.repository.ResolveNoValidPayment(ctx, command)
	if err != nil {
		return Resolution{}, normalizeRepositoryError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return Resolution{}, err
	}
	if !validRepositoryResult(result, command, authorization) {
		return Resolution{}, ErrInvalidResult
	}
	return Resolution{
		InvoiceNo:      result.InvoiceNo,
		PreviousStatus: result.PreviousStatus,
		Status:         result.Status,
		InvoiceVersion: result.InvoiceVersion,
		Disposition:    result.Disposition,
		ResolvedAt:     result.ResolvedAt,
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

func requestFingerprint(input Input) [sha256.Size]byte {
	// Length prefixes make this canonical and unambiguous without JSON encoder
	// behavior becoming part of the database idempotency ABI.
	hash := sha256.New()
	hash.Write([]byte("W2CPAY/MANUAL-REVIEW-NO-VALID-PAYMENT/V1\x00"))
	writeFingerprintString(hash, input.InvoiceNo)
	var version [8]byte
	binary.BigEndian.PutUint64(version[:], uint64(input.ExpectedVersion))
	hash.Write(version[:])
	writeFingerprintString(hash, ResolutionCode)
	writeFingerprintString(hash, input.Reason)
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

type fingerprintWriter interface {
	Write([]byte) (int, error)
}

func writeFingerprintString(writer fingerprintWriter, value string) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write([]byte(value))
}

func validInput(input Input) bool {
	return validUUID(input.UserID) &&
		validUUID(input.SessionID) &&
		input.StepUpProofHash != [sha256.Size]byte{} &&
		input.StepUpBindingHash != [sha256.Size]byte{} &&
		input.RawBodyHash != [sha256.Size]byte{} &&
		input.IdempotencyKeyHash != [sha256.Size]byte{} &&
		validInvoiceNo(input.InvoiceNo) &&
		input.ExpectedVersion >= 1 &&
		input.ExpectedVersion < int64(^uint64(0)>>1) &&
		validReason(input.Reason) &&
		input.ClientIP.IsValid() &&
		!input.ClientIP.IsUnspecified() &&
		input.ClientIP.Zone() == "" &&
		validOptionalText(input.UserAgent, 512) &&
		!containsCredentialMaterial(input.UserAgent) &&
		validRequestID(input.RequestID)
}

func validRepositoryResult(
	result RepositoryResult,
	command Command,
	authorization *auth.Authorization,
) bool {
	merchantID := result.MerchantID
	return (result.Disposition == DispositionResolved ||
		result.Disposition == DispositionReplayed) &&
		result.ActorUserID == command.UserID &&
		result.ActorSessionID == command.SessionID &&
		validUUID(result.StepUpGrantID) &&
		result.StepUpProofHash == command.StepUpProofHash &&
		result.StepUpBindingHash == command.StepUpBindingHash &&
		!result.StepUpConsumedAt.IsZero() &&
		result.StepUpConsumedAt.UTC().Year() >= 1970 &&
		result.StepUpConsumedAt.UTC().Year() <= 9999 &&
		validUUID(result.MerchantID) &&
		validUUID(result.StoreID) &&
		authorization != nil && authorization.Allows(Permission, &merchantID) &&
		result.InvoiceNo == command.InvoiceNo &&
		result.ExpectedVersion == command.ExpectedVersion &&
		result.PreviousStatus == PreviousStatusManualReview &&
		validDerivedTarget(result.Status) &&
		result.InvoiceVersion == command.ExpectedVersion+1 &&
		result.ActionCode == command.ActionCode &&
		result.ResolutionCode == command.ResolutionCode &&
		result.RawBodyHash == command.RawBodyHash &&
		result.IdempotencyKeyHash == command.IdempotencyKeyHash &&
		result.RequestFingerprint == command.RequestFingerprint &&
		!result.ResolvedAt.IsZero() && result.ResolvedAt.UTC().Year() >= 1970 &&
		result.ResolvedAt.UTC().Year() <= 9999 &&
		!result.StepUpConsumedAt.After(result.ResolvedAt)
}

func validDerivedTarget(status string) bool {
	return status == "PENDING" || status == "EXPIRED" || status == "CANCELLED"
}

func validReason(value string) bool {
	return value == strings.TrimSpace(value) &&
		validText(value, 8, 1000) &&
		!containsCredentialMaterial(value)
}

func validOptionalText(value string, maximum int) bool {
	return value == "" || validText(value, 1, maximum)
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
	case errors.Is(err, ErrIdempotencyConflict):
		return ErrIdempotencyConflict
	case errors.Is(err, ErrVersionConflict):
		return ErrVersionConflict
	case errors.Is(err, ErrInvalidState):
		return ErrInvalidState
	case errors.Is(err, ErrStepUpRejected):
		return ErrStepUpRejected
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
