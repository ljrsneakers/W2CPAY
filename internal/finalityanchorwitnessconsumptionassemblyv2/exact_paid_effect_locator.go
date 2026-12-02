package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const (
	exactPaidProtectedInvoiceLocatorDomainV1 = "W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1\x00"
	exactPaidProtectedInvoiceLocatorMaxV1    = 4 << 10
)

var (
	errExactPaidProtectedInvoiceLocatorV1          = errors.New("finality authority exact-paid protected Invoice locator invariant")
	errExactPaidProtectedInvoiceLocatorCarrierV1   = errors.New("finality authority exact-paid protected Invoice locator carrier remains unassigned")
	exactPaidProtectedInvoiceLocatorRequirementsV1 = [...]string{
		"locator-canonical-raw-is-stored-by-the-durable-effect-owner-before-consumption",
		"locator-canonical-raw-and-sha256-are-covered-by-one-existing-protected-effect-digest",
		"locator-is-reloaded-under-the-same-effect-and-money-lock-transaction",
		"intent-id-equals-the-sealed-effect-stored-consumption-and-consumed-fence-intent",
		"invoice-id-and-expected-version-equal-the-fresh-locked-Invoice-pre-state",
		"zero-missing-duplicate-malformed-extra-or-differently-bound-locator-refuses",
		"generic-workflow-target-and-version-fields-never-substitute-for-this-locator",
		"caller-environment-file-database-name-row-text-json-text-and-fixture-hash-never-select-the-locator",
	}
)

type exactPaidProtectedInvoiceLocatorFieldsV1 struct {
	IntentID               string
	InvoiceID              schema56projection.UUID
	ExpectedInvoiceVersion int64
}

type exactPaidProtectedInvoiceLocatorBindingV1 struct {
	fields exactPaidProtectedInvoiceLocatorFieldsV1
	raw    []byte
	sha    string
}

// exactPaidProtectedInvoiceLocatorV1 is a canonical comparator candidate. It
// is not sealed effect authority until a separately reviewed durable carrier
// stores these exact bytes and binds their digest. The carrier remains
// intentionally unassigned below.
type exactPaidProtectedInvoiceLocatorV1 struct {
	binding *exactPaidProtectedInvoiceLocatorBindingV1
}

func newExactPaidProtectedInvoiceLocatorV1(
	fields exactPaidProtectedInvoiceLocatorFieldsV1,
) (exactPaidProtectedInvoiceLocatorV1, error) {
	if !exactPaidIdentifierV1.MatchString(fields.IntentID) || !fields.InvoiceID.Valid() ||
		fields.ExpectedInvoiceVersion < 1 || fields.ExpectedInvoiceVersion > 9_223_372_036_854_775_804 {
		return exactPaidProtectedInvoiceLocatorV1{}, errExactPaidProtectedInvoiceLocatorV1
	}
	var raw bytes.Buffer
	writeExactPaidLocatorFieldV1(&raw, []byte(exactPaidProtectedInvoiceLocatorDomainV1))
	writeExactPaidLocatorFieldV1(&raw, []byte(fields.IntentID))
	writeExactPaidLocatorFieldV1(&raw, fields.InvoiceID[:])
	var version [8]byte
	binary.BigEndian.PutUint64(version[:], uint64(fields.ExpectedInvoiceVersion))
	writeExactPaidLocatorFieldV1(&raw, version[:])
	if raw.Len() == 0 || raw.Len() > exactPaidProtectedInvoiceLocatorMaxV1 {
		return exactPaidProtectedInvoiceLocatorV1{}, errExactPaidProtectedInvoiceLocatorV1
	}
	canonical := raw.Bytes()
	digest := sha256.Sum256(canonical)
	return exactPaidProtectedInvoiceLocatorV1{binding: &exactPaidProtectedInvoiceLocatorBindingV1{
		fields: fields,
		raw:    append([]byte(nil), canonical...),
		sha:    hex.EncodeToString(digest[:]),
	}}, nil
}

func parseCanonicalExactPaidProtectedInvoiceLocatorV1(
	raw []byte,
) (exactPaidProtectedInvoiceLocatorV1, error) {
	if len(raw) == 0 || len(raw) > exactPaidProtectedInvoiceLocatorMaxV1 {
		return exactPaidProtectedInvoiceLocatorV1{}, errExactPaidProtectedInvoiceLocatorV1
	}
	offset := 0
	domain, err := readExactPaidLocatorFieldV1(raw, &offset)
	intent, intentErr := readExactPaidLocatorFieldV1(raw, &offset)
	invoice, invoiceErr := readExactPaidLocatorFieldV1(raw, &offset)
	version, versionErr := readExactPaidLocatorFieldV1(raw, &offset)
	if err != nil || intentErr != nil || invoiceErr != nil || versionErr != nil || offset != len(raw) ||
		!bytes.Equal(domain, []byte(exactPaidProtectedInvoiceLocatorDomainV1)) || len(invoice) != 16 || len(version) != 8 {
		return exactPaidProtectedInvoiceLocatorV1{}, errExactPaidProtectedInvoiceLocatorV1
	}
	var invoiceID schema56projection.UUID
	copy(invoiceID[:], invoice)
	rebuilt, rebuildErr := newExactPaidProtectedInvoiceLocatorV1(exactPaidProtectedInvoiceLocatorFieldsV1{
		IntentID:               string(intent),
		InvoiceID:              invoiceID,
		ExpectedInvoiceVersion: int64(binary.BigEndian.Uint64(version)),
	})
	if rebuildErr != nil || !bytes.Equal(rebuilt.binding.raw, raw) {
		return exactPaidProtectedInvoiceLocatorV1{}, errExactPaidProtectedInvoiceLocatorV1
	}
	return rebuilt, nil
}

func (value exactPaidProtectedInvoiceLocatorV1) snapshotV1() (
	exactPaidProtectedInvoiceLocatorFieldsV1,
	[]byte,
	string,
	error,
) {
	if value.binding == nil {
		return exactPaidProtectedInvoiceLocatorFieldsV1{}, nil, "", errExactPaidProtectedInvoiceLocatorV1
	}
	rebuilt, err := newExactPaidProtectedInvoiceLocatorV1(value.binding.fields)
	if err != nil || !bytes.Equal(rebuilt.binding.raw, value.binding.raw) ||
		subtle.ConstantTimeCompare([]byte(rebuilt.binding.sha), []byte(value.binding.sha)) != 1 {
		return exactPaidProtectedInvoiceLocatorFieldsV1{}, nil, "", errExactPaidProtectedInvoiceLocatorV1
	}
	return value.binding.fields, append([]byte(nil), value.binding.raw...), value.binding.sha, nil
}

func (value exactPaidProtectedInvoiceLocatorV1) fieldsV1() (exactPaidProtectedInvoiceLocatorFieldsV1, error) {
	fields, _, _, err := value.snapshotV1()
	return fields, err
}

func (value exactPaidProtectedInvoiceLocatorV1) canonicalCopyV1() ([]byte, error) {
	_, raw, _, err := value.snapshotV1()
	return raw, err
}

func (value exactPaidProtectedInvoiceLocatorV1) sha256V1() (string, error) {
	_, _, digest, err := value.snapshotV1()
	return digest, err
}

func exactPaidProtectedInvoiceLocatorCarrierRequirementsV1() []string {
	return append([]string(nil), exactPaidProtectedInvoiceLocatorRequirementsV1[:]...)
}

// exactPaidProtectedInvoiceLocatorCarrierApprovalV1 is deliberately a hard
// refusal. The codec cannot become sealed effect authority merely because its
// bytes are canonical; relation/column ownership and digest coverage must be
// reviewed with the future SQL source.
func exactPaidProtectedInvoiceLocatorCarrierApprovalV1() error {
	return errExactPaidProtectedInvoiceLocatorCarrierV1
}

func writeExactPaidLocatorFieldV1(destination *bytes.Buffer, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	destination.Write(length[:])
	destination.Write(value)
}

func readExactPaidLocatorFieldV1(raw []byte, offset *int) ([]byte, error) {
	if offset == nil || *offset < 0 || *offset > len(raw)-4 {
		return nil, errExactPaidProtectedInvoiceLocatorV1
	}
	length := binary.BigEndian.Uint32(raw[*offset : *offset+4])
	*offset += 4
	if length == ^uint32(0) || uint64(length) > uint64(len(raw)-*offset) {
		return nil, errExactPaidProtectedInvoiceLocatorV1
	}
	value := raw[*offset : *offset+int(length)]
	*offset += int(length)
	return value, nil
}
