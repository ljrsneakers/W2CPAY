package finalityanchorwitnesscredentialrotationapprovalv2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"
)

const commandSchemaV2 = "w2cpay.finality-anchor-witness-credential-rotation-command.v2"

var (
	ErrApprovalRejectedV2 = errors.New("witness credential rotation approval rejected")
	identifierV2          = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
)

type ApprovalRoleV2 string

const (
	ApprovalRoleSecurityV2   ApprovalRoleV2 = "SECURITY"
	ApprovalRoleOperationsV2 ApprovalRoleV2 = "OPERATIONS"
)

type CommandFieldsV2 struct {
	CommandID string
	ActorID   string
	Rotation  finalityanchorwitnesscredentialrotationv2.RotationFieldsV2
}

type ApprovalV2 struct {
	KeyID     string
	Signature []byte
}

type VerifierConfigV2 struct {
	SecurityKeyID       string
	SecurityPublicKey   ed25519.PublicKey
	OperationsKeyID     string
	OperationsPublicKey ed25519.PublicKey
}

type commandDocumentV2 struct {
	Schema    string                                                     `json:"schema"`
	CommandID string                                                     `json:"command_id"`
	ActorID   string                                                     `json:"actor_id"`
	Rotation  finalityanchorwitnesscredentialrotationv2.RotationFieldsV2 `json:"rotation"`
}

type approvedBindingV2 struct {
	raw                 []byte
	digest              string
	securityKeyID       string
	operationsKeyID     string
	securitySignature   []byte
	operationsSignature []byte
	seal                [32]byte
}

type ApprovedRotationV2 struct{ binding *approvedBindingV2 }

type attestationBindingV2 struct {
	raw       []byte
	digest    string
	role      ApprovalRoleV2
	keyID     string
	signature []byte
	seal      [32]byte
}

type VerifiedAttestationV2 struct{ binding *attestationBindingV2 }

func (VerifiedAttestationV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-credential-rotation-attestation>")
}

func (VerifiedAttestationV2) MarshalJSON() ([]byte, error) { return nil, ErrApprovalRejectedV2 }

func (ApprovedRotationV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-approved-credential-rotation>")
}

func (value ApprovedRotationV2) MarshalJSON() ([]byte, error) {
	return nil, ErrApprovalRejectedV2
}

type VerifierV2 struct {
	securityKeyID       string
	securityPublicKey   ed25519.PublicKey
	operationsKeyID     string
	operationsPublicKey ed25519.PublicKey
	secret              [32]byte
}

func NewVerifierV2(config VerifierConfigV2) (*VerifierV2, error) {
	if !identifierV2.MatchString(config.SecurityKeyID) ||
		!identifierV2.MatchString(config.OperationsKeyID) ||
		config.SecurityKeyID == config.OperationsKeyID ||
		len(config.SecurityPublicKey) != ed25519.PublicKeySize ||
		len(config.OperationsPublicKey) != ed25519.PublicKeySize ||
		subtle.ConstantTimeCompare(config.SecurityPublicKey, config.OperationsPublicKey) == 1 {
		return nil, ErrApprovalRejectedV2
	}
	verifier := &VerifierV2{
		securityKeyID: config.SecurityKeyID, securityPublicKey: bytes.Clone(config.SecurityPublicKey),
		operationsKeyID: config.OperationsKeyID, operationsPublicKey: bytes.Clone(config.OperationsPublicKey),
	}
	seed := sha256.Sum256(append(append([]byte("W2CPAY_ROTATION_APPROVAL_VERIFIER_V2\x00"), config.SecurityPublicKey...), config.OperationsPublicKey...))
	verifier.secret = seed
	return verifier, nil
}

func CanonicalCommandV2(fields CommandFieldsV2) ([]byte, string, error) {
	if !identifierV2.MatchString(fields.CommandID) || !identifierV2.MatchString(fields.ActorID) {
		return nil, "", ErrApprovalRejectedV2
	}
	raw, err := json.Marshal(commandDocumentV2{
		Schema: commandSchemaV2, CommandID: fields.CommandID, ActorID: fields.ActorID,
		Rotation: cloneRotationV2(fields.Rotation),
	})
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 {
		return nil, "", ErrApprovalRejectedV2
	}
	digest := commandDigestV2(raw)
	return raw, digest, nil
}

// SigningMessageV2 returns the domain-separated digest signed independently by
// security and operations. The returned bytes are a defensive copy.
func SigningMessageV2(fields CommandFieldsV2) ([]byte, error) {
	raw, _, err := CanonicalCommandV2(fields)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(approvalMessageV2(raw)), nil
}

func (verifier *VerifierV2) VerifyV2(
	fields CommandFieldsV2,
	security ApprovalV2,
	operations ApprovalV2,
) (ApprovedRotationV2, error) {
	if verifier == nil || security.KeyID != verifier.securityKeyID ||
		operations.KeyID != verifier.operationsKeyID ||
		len(security.Signature) != ed25519.SignatureSize || len(operations.Signature) != ed25519.SignatureSize {
		return ApprovedRotationV2{}, ErrApprovalRejectedV2
	}
	raw, digest, err := CanonicalCommandV2(fields)
	if err != nil {
		return ApprovedRotationV2{}, err
	}
	message := approvalMessageV2(raw)
	if !ed25519.Verify(verifier.securityPublicKey, message, security.Signature) ||
		!ed25519.Verify(verifier.operationsPublicKey, message, operations.Signature) {
		return ApprovedRotationV2{}, ErrApprovalRejectedV2
	}
	binding := &approvedBindingV2{
		raw: bytes.Clone(raw), digest: digest,
		securityKeyID: security.KeyID, operationsKeyID: operations.KeyID,
		securitySignature: bytes.Clone(security.Signature), operationsSignature: bytes.Clone(operations.Signature),
	}
	binding.seal = verifier.sealV2(binding)
	return ApprovedRotationV2{binding: binding}, nil
}

// VerifyCanonicalRawV2 reconstructs an approved command from the exact
// canonical bytes locked by a protected Store transaction. Raw JSON is never
// authority: both independent signatures are still verified, and the input
// must round-trip byte-for-byte through the canonical command encoder.
func (verifier *VerifierV2) VerifyCanonicalRawV2(
	raw []byte,
	security ApprovalV2,
	operations ApprovalV2,
) (ApprovedRotationV2, error) {
	if verifier == nil || len(raw) == 0 || len(raw) > 1<<20 {
		return ApprovedRotationV2{}, ErrApprovalRejectedV2
	}
	var document commandDocumentV2
	if err := json.Unmarshal(raw, &document); err != nil || document.Schema != commandSchemaV2 {
		return ApprovedRotationV2{}, ErrApprovalRejectedV2
	}
	fields := CommandFieldsV2{
		CommandID: document.CommandID,
		ActorID:   document.ActorID,
		Rotation:  document.Rotation,
	}
	canonical, _, err := CanonicalCommandV2(fields)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ApprovedRotationV2{}, ErrApprovalRejectedV2
	}
	return verifier.VerifyV2(fields, security, operations)
}

func (verifier *VerifierV2) VerifyAttestationV2(fields CommandFieldsV2, role ApprovalRoleV2, approval ApprovalV2) (VerifiedAttestationV2, error) {
	if verifier == nil || len(approval.Signature) != ed25519.SignatureSize {
		return VerifiedAttestationV2{}, ErrApprovalRejectedV2
	}
	keyID, publicKey := verifier.securityKeyID, verifier.securityPublicKey
	if role == ApprovalRoleOperationsV2 {
		keyID, publicKey = verifier.operationsKeyID, verifier.operationsPublicKey
	} else if role != ApprovalRoleSecurityV2 {
		return VerifiedAttestationV2{}, ErrApprovalRejectedV2
	}
	if approval.KeyID != keyID {
		return VerifiedAttestationV2{}, ErrApprovalRejectedV2
	}
	raw, digest, err := CanonicalCommandV2(fields)
	if err != nil || !ed25519.Verify(publicKey, approvalMessageV2(raw), approval.Signature) {
		return VerifiedAttestationV2{}, ErrApprovalRejectedV2
	}
	binding := &attestationBindingV2{raw: bytes.Clone(raw), digest: digest, role: role, keyID: keyID, signature: bytes.Clone(approval.Signature)}
	binding.seal = verifier.attestationSealV2(binding)
	return VerifiedAttestationV2{binding: binding}, nil
}

type AttestationViewV2 struct {
	CommandRaw    []byte
	CommandSHA256 string
	CommandID     string
	ActorID       string
	Role          ApprovalRoleV2
	KeyID         string
	Signature     []byte
}

func (verifier *VerifierV2) ViewAttestationV2(value VerifiedAttestationV2) (AttestationViewV2, error) {
	if verifier == nil || value.binding == nil || value.binding.seal != verifier.attestationSealV2(value.binding) ||
		commandDigestV2(value.binding.raw) != value.binding.digest {
		return AttestationViewV2{}, ErrApprovalRejectedV2
	}
	var document commandDocumentV2
	if err := json.Unmarshal(value.binding.raw, &document); err != nil || document.Schema != commandSchemaV2 {
		return AttestationViewV2{}, ErrApprovalRejectedV2
	}
	canonical, digest, err := CanonicalCommandV2(CommandFieldsV2{CommandID: document.CommandID, ActorID: document.ActorID, Rotation: document.Rotation})
	if err != nil || digest != value.binding.digest || !bytes.Equal(canonical, value.binding.raw) {
		return AttestationViewV2{}, ErrApprovalRejectedV2
	}
	keyID, publicKey := verifier.securityKeyID, verifier.securityPublicKey
	if value.binding.role == ApprovalRoleOperationsV2 {
		keyID, publicKey = verifier.operationsKeyID, verifier.operationsPublicKey
	} else if value.binding.role != ApprovalRoleSecurityV2 {
		return AttestationViewV2{}, ErrApprovalRejectedV2
	}
	if value.binding.keyID != keyID || !ed25519.Verify(publicKey, approvalMessageV2(value.binding.raw), value.binding.signature) {
		return AttestationViewV2{}, ErrApprovalRejectedV2
	}
	return AttestationViewV2{CommandRaw: bytes.Clone(value.binding.raw), CommandSHA256: digest, CommandID: document.CommandID,
		ActorID: document.ActorID, Role: value.binding.role, KeyID: keyID, Signature: bytes.Clone(value.binding.signature)}, nil
}

type ApprovedViewV2 struct {
	CommandRaw          []byte
	CommandSHA256       string
	CommandID           string
	ActorID             string
	Rotation            finalityanchorwitnesscredentialrotationv2.RotationFieldsV2
	SecurityKeyID       string
	OperationsKeyID     string
	SecuritySignature   []byte
	OperationsSignature []byte
}

func (verifier *VerifierV2) ViewV2(value ApprovedRotationV2) (ApprovedViewV2, error) {
	if verifier == nil || value.binding == nil || value.binding.seal != verifier.sealV2(value.binding) ||
		commandDigestV2(value.binding.raw) != value.binding.digest {
		return ApprovedViewV2{}, ErrApprovalRejectedV2
	}
	var document commandDocumentV2
	if err := json.Unmarshal(value.binding.raw, &document); err != nil || document.Schema != commandSchemaV2 {
		return ApprovedViewV2{}, ErrApprovalRejectedV2
	}
	canonical, digest, err := CanonicalCommandV2(CommandFieldsV2{
		CommandID: document.CommandID, ActorID: document.ActorID, Rotation: document.Rotation,
	})
	if err != nil || digest != value.binding.digest || !bytes.Equal(canonical, value.binding.raw) {
		return ApprovedViewV2{}, ErrApprovalRejectedV2
	}
	return ApprovedViewV2{
		CommandRaw: bytes.Clone(value.binding.raw), CommandSHA256: value.binding.digest,
		CommandID: document.CommandID, ActorID: document.ActorID,
		Rotation:      cloneRotationV2(document.Rotation),
		SecurityKeyID: value.binding.securityKeyID, OperationsKeyID: value.binding.operationsKeyID,
		SecuritySignature:   bytes.Clone(value.binding.securitySignature),
		OperationsSignature: bytes.Clone(value.binding.operationsSignature),
	}, nil
}

func approvalMessageV2(raw []byte) []byte {
	digest := sha256.Sum256(append([]byte("W2CPAY_WITNESS_CREDENTIAL_ROTATION_APPROVAL_V2\x00"), raw...))
	return digest[:]
}

func commandDigestV2(raw []byte) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_WITNESS_CREDENTIAL_ROTATION_COMMAND_V2\x00"), raw...))
	return hex.EncodeToString(digest[:])
}

func (verifier *VerifierV2) sealV2(value *approvedBindingV2) [32]byte {
	material := append([]byte("W2CPAY_ROTATION_APPROVED_SEAL_V2\x00"), verifier.secret[:]...)
	material = append(material, value.raw...)
	material = append(material, value.securitySignature...)
	material = append(material, value.operationsSignature...)
	return sha256.Sum256(material)
}

func (verifier *VerifierV2) attestationSealV2(value *attestationBindingV2) [32]byte {
	material := append([]byte("W2CPAY_ROTATION_ATTESTATION_SEAL_V2\x00"), verifier.secret[:]...)
	material = append(material, value.raw...)
	material = append(material, []byte(value.role)...)
	material = append(material, value.signature...)
	return sha256.Sum256(material)
}

func cloneRotationV2(value finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) finalityanchorwitnesscredentialrotationv2.RotationFieldsV2 {
	clone := value
	clone.ClientCertificateChainDER = make([][]byte, len(value.ClientCertificateChainDER))
	for index := range value.ClientCertificateChainDER {
		clone.ClientCertificateChainDER[index] = bytes.Clone(value.ClientCertificateChainDER[index])
	}
	return clone
}
