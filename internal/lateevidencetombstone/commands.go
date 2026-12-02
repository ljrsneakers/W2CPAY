package lateevidencetombstone

import "crypto/sha256"

const (
	closeCommandFingerprintDomain = "W2CPAY_TOMBSTONE_CLOSE_COMMAND_V1"
	lateCommandFingerprintDomain  = "W2CPAY_TOMBSTONE_LATE_EVIDENCE_COMMAND_V1"
)

type closeCommandData struct {
	commandID CommandID
	root      BusinessRootIdentity
	invoice   InvoiceIdentity
}

// CloseNoValidPaymentCommand has no target, time, asset, address, amount,
// evidence scope or SQL field. The database derives the one allowed result,
// EXPIRED, after locking its complete scope.
type CloseNoValidPaymentCommand struct{ data closeCommandData }

func NewCloseNoValidPaymentCommand(
	commandID CommandID,
	root BusinessRootIdentity,
	invoice InvoiceIdentity,
) (CloseNoValidPaymentCommand, error) {
	if !commandID.valid() || !root.valid() || !invoice.valid() {
		return CloseNoValidPaymentCommand{}, errInvalidCommand
	}
	return CloseNoValidPaymentCommand{data: closeCommandData{
		commandID: commandID,
		root:      root,
		invoice:   invoice,
	}}, nil
}

type lateEvidenceCommandData struct {
	commandID CommandID
	evidence  EvidenceRootIdentity
}

// RecordLateEvidenceCommand contains only the immutable transaction-root
// identity, including its fixed candidate-universe commitment. Plausible
// invoices, settlement generations, amount relations, matching windows,
// tombstones and ambiguity are derived under database locks. The commitment
// remains untrusted until a future package-private adapter rederives it there.
type RecordLateEvidenceCommand struct{ data lateEvidenceCommandData }

func NewRecordLateEvidenceCommand(
	commandID CommandID,
	evidence EvidenceRootIdentity,
) (RecordLateEvidenceCommand, error) {
	if !commandID.valid() || !evidence.valid() {
		return RecordLateEvidenceCommand{}, errInvalidCommand
	}
	return RecordLateEvidenceCommand{data: lateEvidenceCommandData{
		commandID: commandID,
		evidence:  evidence,
	}}, nil
}

// The views have no public fields and no scope setters. Only the
// capability-disabled coordinator can construct them.
type CloseCommandView struct {
	commandID   CommandID
	root        BusinessRootIdentity
	invoice     InvoiceIdentity
	fingerprint [sha256.Size]byte
}

func (view CloseCommandView) CommandID() CommandID               { return view.commandID }
func (view CloseCommandView) BusinessRoot() BusinessRootIdentity { return view.root }
func (view CloseCommandView) Invoice() InvoiceIdentity           { return view.invoice }
func (view CloseCommandView) Fingerprint() [sha256.Size]byte     { return view.fingerprint }

type LateEvidenceCommandView struct {
	commandID   CommandID
	evidence    EvidenceRootIdentity
	fingerprint [sha256.Size]byte
}

func (view LateEvidenceCommandView) CommandID() CommandID { return view.commandID }
func (view LateEvidenceCommandView) EvidenceRoot() EvidenceRootIdentity {
	return view.evidence
}
func (view LateEvidenceCommandView) Fingerprint() [sha256.Size]byte {
	return view.fingerprint
}

func closeCommandView(command CloseNoValidPaymentCommand) (CloseCommandView, error) {
	if !command.data.commandID.valid() || !command.data.root.valid() ||
		!command.data.invoice.valid() {
		return CloseCommandView{}, errInvalidCommand
	}
	view := CloseCommandView{
		commandID: command.data.commandID,
		root:      command.data.root,
		invoice:   command.data.invoice,
	}
	view.fingerprint = closeCommandFingerprint(view)
	return view, nil
}

func lateEvidenceCommandView(command RecordLateEvidenceCommand) (LateEvidenceCommandView, error) {
	if !command.data.commandID.valid() || !command.data.evidence.valid() {
		return LateEvidenceCommandView{}, errInvalidCommand
	}
	view := LateEvidenceCommandView{
		commandID: command.data.commandID,
		evidence:  command.data.evidence,
	}
	view.fingerprint = lateEvidenceCommandFingerprint(view)
	return view, nil
}
