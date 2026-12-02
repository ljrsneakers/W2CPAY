package finalitysecondobserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

const timestampLayout = "2006-01-02T15:04:05.000000Z"
const maximumReceiptSize = 256 << 10

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func CanonicalReceiptV1(value ReceiptV1) ([]byte, error) {
	if validateReceipt(value) != nil {
		return nil, fail(FailureInternal, ReasonInput)
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > maximumReceiptSize {
		return nil, fail(FailureInternal, ReasonContext)
	}
	return raw, nil
}

func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	if len(raw) == 0 || len(raw) > maximumReceiptSize || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || scanShape(raw) != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var value ReceiptV1
	if decoder.Decode(&value) != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateReceipt(value) != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonInput)
	}
	return value, nil
}

func validateReceipt(value ReceiptV1) error {
	if value.Schema != ReceiptSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || !validDigest(value.Stage1BundleSHA256) || !validDigest(value.Stage2B1ReceiptSHA256) || !validNonce(value.Stage1Nonce) || value.RouteViewsOrigin != RouteViewsOriginV1 || !value.RoutingObserversAgree || !validDigest(value.VerifierBuildSHA256) || !validDigest(value.ReceiptSHA256) || value.Sources[0].Slot != "A" || value.Sources[1].Slot != "B" {
		return fail(FailureInternal, ReasonInput)
	}
	observed, ok1 := parseTime(value.ObservedAt)
	from, ok2 := parseTime(value.ValidFrom)
	until, ok3 := parseTime(value.ValidUntil)
	if !ok1 || !ok2 || !ok3 || from.Before(observed) || from.After(observed.Add(2*time.Minute)) || until.After(observed.Add(5*time.Minute)) || !until.After(from.Add(30*time.Second)) {
		return fail(FailureInternal, ReasonTime)
	}
	for _, source := range value.Sources {
		if len(source.Prefixes) == 0 || len(source.Prefixes) > 32 || !validDigest(source.SourceSHA256) {
			return fail(FailureInternal, ReasonInput)
		}
		expected, err := sourceDigest(source)
		if err != nil || !constantEqual(expected, source.SourceSHA256) {
			return fail(FailureInternal, ReasonInput)
		}
		previous := ""
		for _, prefix := range source.Prefixes {
			if previous != "" && previous >= prefix.HostPrefix {
				return fail(FailureInternal, ReasonInput)
			}
			if validatePrefixReceipt(prefix, observed) != nil {
				return fail(FailureInternal, ReasonInput)
			}
			previous = prefix.HostPrefix
		}
	}
	expected, err := receiptDigest(value)
	if err != nil || !constantEqual(expected, value.ReceiptSHA256) {
		return fail(FailureInternal, ReasonInput)
	}
	return nil
}

func validatePrefixReceipt(value PrefixReceiptV1, receiptObserved time.Time) error {
	if value.OriginASN == 0 || value.ReportingPeerCount < 3 || value.ReportingPeerCount != uint64(len(value.Peers)) || value.CollectorCount < 2 || value.CollectorCount != uint64(len(value.CollectorIDs)) || !sortedUnique(value.CollectorIDs) || !validDigest(value.PeerSetSHA256) || !validDigest(value.RouteViewsEvidenceSHA256) || value.RoutinatorInstanceID == "" || !validDigest(value.RoutinatorBuildSHA256) || !validDigest(value.RoutinatorTALSetSHA256) || !validDigest(value.RoutinatorSyncEvidenceSHA256) || !validDigest(value.RoutinatorEvidenceSHA256) || value.RPKIValidity != "valid" || !validDigest(value.PrefixSHA256) {
		return fail(FailureInternal, ReasonInput)
	}
	observed, ok := parseTime(value.ObservedAt)
	if !ok || observed.Before(receiptObserved.Add(-15*time.Minute)) || observed.After(receiptObserved.Add(2*time.Minute)) {
		return fail(FailureInternal, ReasonTime)
	}
	collectors := map[string]struct{}{}
	previousPeer := ""
	for _, peer := range value.Peers {
		peerTime, timeOK := parseTime(peer.ObservedAt)
		peerAddress, addressErr := netip.ParseAddr(peer.PeerAddress)
		key := peer.CollectorID + "\x00" + strconv.FormatUint(uint64(peer.PeerASN), 10) + "\x00" + peer.PeerAddress
		if peer.PeerASN == 0 || privateASN(peer.PeerASN) || addressErr != nil || !publicPeerAddress(peerAddress) || peer.CollectorID == "" || !validDigest(peer.ASPathSHA256) || !timeOK || peerTime.Before(receiptObserved.Add(-15*time.Minute)) || peerTime.After(receiptObserved.Add(2*time.Minute)) || (previousPeer != "" && previousPeer >= key) {
			return fail(FailureInternal, ReasonInput)
		}
		collectors[peer.CollectorID] = struct{}{}
		previousPeer = key
	}
	if len(collectors) != len(value.CollectorIDs) || !constantEqual(peerSetDigest(value.Peers), value.PeerSetSHA256) {
		return fail(FailureInternal, ReasonInput)
	}
	for _, collector := range value.CollectorIDs {
		if _, exists := collectors[collector]; !exists {
			return fail(FailureInternal, ReasonInput)
		}
	}
	expected, err := prefixDigest(value)
	if err != nil || !constantEqual(expected, value.PrefixSHA256) {
		return fail(FailureInternal, ReasonInput)
	}
	return nil
}

func prefixDigest(value PrefixReceiptV1) (string, error) {
	copyValue := value
	copyValue.PrefixSHA256 = ""
	return digestWithoutLast(PrefixDomainV1, copyValue, `,"prefix_sha256":""}`)
}
func sourceDigest(value SourceReceiptV1) (string, error) {
	copyValue := value
	copyValue.SourceSHA256 = ""
	return digestWithoutLast(SourceDomainV1, copyValue, `,"source_sha256":""}`)
}
func receiptDigest(value ReceiptV1) (string, error) {
	copyValue := value
	copyValue.ReceiptSHA256 = ""
	return digestWithoutLast(ReceiptDomainV1, copyValue, `,"receipt_sha256":""}`)
}
func digestWithoutLast(domain string, value any, suffixText string) (string, error) {
	raw, err := json.Marshal(value)
	suffix := []byte(suffixText)
	if err != nil || !bytes.HasSuffix(raw, suffix) {
		return "", fail(FailureInternal, ReasonContext)
	}
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	return domainDigest(domain, raw), nil
}
func domainDigest(domain string, raw []byte) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func validDigest(value string) bool {
	if !digestPattern.MatchString(value) {
		return false
	}
	decoded, _ := hex.DecodeString(value)
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func validNonce(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return false
	}
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && formatTime(parsed) == value
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
func constantEqual(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
func sortedUnique(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for index, value := range values {
		if value == "" || (index > 0 && values[index-1] >= value) {
			return false
		}
	}
	return true
}

func scanShape(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func scanValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return io.ErrUnexpectedEOF
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return io.ErrUnexpectedEOF
			}
			if _, exists := seen[key]; exists {
				return io.ErrUnexpectedEOF
			}
			seen[key] = struct{}{}
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return io.ErrUnexpectedEOF
		}
	case '[':
		for decoder.More() {
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return io.ErrUnexpectedEOF
		}
	default:
		return io.ErrUnexpectedEOF
	}
	return nil
}
