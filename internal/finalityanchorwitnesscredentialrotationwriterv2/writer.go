package finalityanchorwitnesscredentialrotationwriterv2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"regexp"
	"strings"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

var (
	commandIDV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
	uuidV7V2    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	requestIDV2 = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{7,63}$`)
)

func New(factory StoreFactoryV2) (*WriterV2, error) {
	if nilValueV2(factory) {
		return nil, ErrWriterInvariantV2
	}
	writer := &WriterV2{}
	if _, err := rand.Read(writer.secret[:]); err != nil {
		return nil, ErrWriterUnavailableV2
	}
	store, err := newStoreForWriterV2(factory, writer)
	if err != nil || nilValueV2(store) || boundWriterV2(store) != writer {
		return nil, ErrWriterInvariantV2
	}
	writer.store = store
	return writer, nil
}

func (writer *WriterV2) authorizeAndExecuteV2(
	ctx context.Context,
	principal auth.AdminRequestPrincipal,
	fields CommandFieldsV2,
) (OutcomeV2, error) {
	if writer == nil || nilValueV2(writer.store) || boundWriterV2(writer.store) != writer ||
		ctx == nil || ctx.Err() != nil {
		return OutcomeV2{}, ErrWriterUnavailableV2
	}
	if !validPrincipalV2(principal) || !principal.Authorization.Allows(PermissionV2, nil) {
		return OutcomeV2{}, ErrWriterForbiddenV2
	}
	if !validCommandFieldsV2(fields) {
		return OutcomeV2{}, ErrWriterInvariantV2
	}
	authorized := AuthorizedFieldsV2{
		CommandID: fields.CommandID, CommandSHA256: fields.CommandSHA256,
		ActorUserID: principal.UserID, SessionID: principal.SessionID,
		RawBodySHA256: fields.RawBodySHA256, StepUpProofSHA256: fields.StepUpProofSHA256,
		StepUpBindingSHA256: fields.StepUpBindingSHA256, IdempotencySHA256: fields.IdempotencySHA256,
		ClientIP: fields.ClientIP.Unmap(), Reason: fields.Reason,
		RequestID: fields.RequestID, UserAgent: fields.UserAgent,
	}
	binding := &authorizedBindingV2{issuer: writer, fields: authorized}
	binding.seal = writer.sealV2(authorized)
	return executeAuthorizedV2(writer.store, ctx, AuthorizedCommandV2{binding: binding})
}

func newStoreForWriterV2(factory StoreFactoryV2, writer *WriterV2) (store StoreV2, err error) {
	defer func() {
		if recover() != nil {
			store, err = nil, ErrWriterInvariantV2
		}
	}()
	return factory.NewStoreForWriterV2(writer)
}

func boundWriterV2(store StoreV2) (writer *WriterV2) {
	defer func() {
		if recover() != nil {
			writer = nil
		}
	}()
	return store.BoundWriterV2()
}

func executeAuthorizedV2(store StoreV2, ctx context.Context, command AuthorizedCommandV2) (outcome OutcomeV2, err error) {
	defer func() {
		if recover() != nil {
			outcome, err = OutcomeV2{}, ErrWriterUnavailableV2
		}
	}()
	return store.ExecuteAuthorizedV2(ctx, command)
}

// ViewAuthorizedV2 is the only defensive comparator accessor for a concrete
// Store configured with this exact WriterV2 instance.
func (writer *WriterV2) ViewAuthorizedV2(command AuthorizedCommandV2) (AuthorizedFieldsV2, error) {
	if writer == nil || command.binding == nil || command.binding.issuer != writer {
		return AuthorizedFieldsV2{}, ErrWriterInvariantV2
	}
	expectedSeal := writer.sealV2(command.binding.fields)
	if subtle.ConstantTimeCompare(command.binding.seal[:], expectedSeal[:]) != 1 ||
		!validAuthorizedFieldsV2(command.binding.fields) {
		return AuthorizedFieldsV2{}, ErrWriterInvariantV2
	}
	return command.binding.fields, nil
}

func (writer *WriterV2) sealV2(fields AuthorizedFieldsV2) [32]byte {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_V2\x00"))
	_, _ = hasher.Write(writer.secret[:])
	for _, value := range []string{fields.CommandID, fields.CommandSHA256, fields.ActorUserID,
		fields.SessionID, fields.ClientIP.String(), fields.Reason, fields.RequestID, fields.UserAgent} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(value))
	}
	for _, digest := range [][32]byte{fields.RawBodySHA256, fields.StepUpProofSHA256,
		fields.StepUpBindingSHA256, fields.IdempotencySHA256} {
		_, _ = hasher.Write(digest[:])
	}
	var seal [32]byte
	copy(seal[:], hasher.Sum(nil))
	return seal
}

func validPrincipalV2(principal auth.AdminRequestPrincipal) bool {
	return uuidV7V2.MatchString(principal.UserID) && uuidV7V2.MatchString(principal.SessionID) &&
		principal.Authorization != nil
}

func validCommandFieldsV2(fields CommandFieldsV2) bool {
	return commandIDV2.MatchString(fields.CommandID) && validDigestTextV2(fields.CommandSHA256) &&
		!zeroDigestV2(fields.RawBodySHA256) && !zeroDigestV2(fields.StepUpProofSHA256) &&
		!zeroDigestV2(fields.StepUpBindingSHA256) && !zeroDigestV2(fields.IdempotencySHA256) &&
		fields.RawBodySHA256 != fields.StepUpProofSHA256 &&
		fields.StepUpProofSHA256 != fields.StepUpBindingSHA256 &&
		fields.ClientIP.IsValid() && fields.ClientIP.Zone() == "" && !fields.ClientIP.IsUnspecified() &&
		len(fields.Reason) >= 8 && len(fields.Reason) <= 512 && strings.TrimSpace(fields.Reason) == fields.Reason &&
		requestIDV2.MatchString(fields.RequestID) && len(fields.UserAgent) <= 512 &&
		!containsSecretV2(fields.UserAgent)
}

func validAuthorizedFieldsV2(fields AuthorizedFieldsV2) bool {
	return uuidV7V2.MatchString(fields.ActorUserID) && uuidV7V2.MatchString(fields.SessionID) &&
		validCommandFieldsV2(CommandFieldsV2{CommandID: fields.CommandID, CommandSHA256: fields.CommandSHA256,
			RawBodySHA256: fields.RawBodySHA256, StepUpProofSHA256: fields.StepUpProofSHA256,
			StepUpBindingSHA256: fields.StepUpBindingSHA256, IdempotencySHA256: fields.IdempotencySHA256,
			ClientIP: fields.ClientIP, Reason: fields.Reason, RequestID: fields.RequestID, UserAgent: fields.UserAgent})
}

func validDigestTextV2(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && value != strings.Repeat("0", 64)
}

func zeroDigestV2(value [32]byte) bool { return value == [32]byte{} }

func containsSecretV2(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer") ||
		strings.Contains(lower, "password") || strings.Contains(lower, "token=") || strings.Contains(lower, "secret=")
}

func nilValueV2(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
