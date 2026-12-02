package finalitylive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const (
	dnsTypeA     uint16 = 1
	dnsTypeCNAME uint16 = 5
	dnsTypeAAAA  uint16 = 28
	dnsClassIN   uint16 = 1
	maxDNSWire          = 65535
)

type resolverProfile struct {
	operator string
	server   string
	IPs      [2]string
}

var (
	cloudflareProfileV1 = resolverProfile{ResolverCloudflareV1, "one.one.one.one", [2]string{"1.1.1.1", "1.0.0.1"}}
	googleProfileV1     = resolverProfile{ResolverGoogleV1, "dns.google", [2]string{"8.8.8.8", "8.8.4.4"}}
)

type contextDialer func(context.Context, string, string) (net.Conn, error)

type dotResolver struct {
	profile resolverProfile
	dial    contextDialer
	now     func() time.Time
}

func newDoTResolver(profile resolverProfile) DNSResolver {
	dialer := &net.Dialer{Timeout: operationTimeout, KeepAlive: -1}
	return &dotResolver{profile: profile, dial: dialer.DialContext, now: time.Now}
}

func (resolver *dotResolver) OperatorID() string { return resolver.profile.operator }

func (resolver *dotResolver) Resolve(ctx context.Context, hostname string) (DNSObservation, error) {
	if resolver == nil || ctx == nil || resolver.dial == nil || resolver.now == nil ||
		!finalityadmission.ValidDNSNameV1(hostname) {
		return DNSObservation{}, errors.New("invalid resolver input")
	}
	a, err := resolver.query(ctx, hostname, dnsTypeA)
	if err != nil {
		return DNSObservation{}, err
	}
	aaaa, err := resolver.query(ctx, hostname, dnsTypeAAAA)
	if err != nil || !equalStrings(a.chain, aaaa.chain) {
		return DNSObservation{}, errors.New("inconsistent resolver result")
	}
	prefixes := append(append([]string(nil), a.prefixes...), aaaa.prefixes...)
	sort.Strings(prefixes)
	if len(prefixes) == 0 || len(prefixes) > 32 || adjacentDuplicate(prefixes) {
		return DNSObservation{}, errors.New("invalid resolver address set")
	}
	for _, prefix := range prefixes {
		if _, err := finalityadmission.ParsePublicHostPrefixV1(prefix); err != nil {
			return DNSObservation{}, errors.New("prohibited resolver address")
		}
	}
	observedAt := resolver.now().UTC().Truncate(time.Microsecond)
	evidence := strings.Join([]string{
		SourceDomainV1,
		resolver.profile.operator,
		hostname,
		strings.Join(a.chain, ","),
		strings.Join(prefixes, ","),
		formatTime(observedAt),
	}, "\x00")
	digest := sha256.Sum256([]byte(evidence))
	return DNSObservation{
		OperatorID:     resolver.profile.operator,
		Hostname:       hostname,
		CNAMEChain:     a.chain,
		PublicPrefixes: prefixes,
		EvidenceSHA256: hex.EncodeToString(digest[:]),
		ObservedAt:     observedAt,
	}, nil
}

type dnsResult struct {
	chain    []string
	prefixes []string
}

func (resolver *dotResolver) query(ctx context.Context, hostname string, queryType uint16) (dnsResult, error) {
	query, id, err := buildDNSQuery(hostname, queryType)
	if err != nil {
		return dnsResult{}, err
	}
	var lastErr error
	for _, address := range resolver.profile.IPs {
		result, queryErr := resolver.queryAddress(ctx, address, hostname, queryType, id, query)
		if queryErr == nil {
			return result, nil
		}
		lastErr = queryErr
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("resolver unavailable")
	}
	return dnsResult{}, lastErr
}

func (resolver *dotResolver) queryAddress(ctx context.Context, address, hostname string, queryType, id uint16, query []byte) (dnsResult, error) {
	raw, err := resolver.dial(ctx, "tcp", net.JoinHostPort(address, "853"))
	if err != nil {
		return dnsResult{}, err
	}
	defer raw.Close()
	connection := tls.Client(raw, &tls.Config{
		ServerName:         resolver.profile.server,
		MinVersion:         tls.VersionTLS12,
		Renegotiation:      tls.RenegotiateNever,
		InsecureSkipVerify: false,
	})
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return dnsResult{}, err
		}
	}
	if err := connection.HandshakeContext(ctx); err != nil {
		return dnsResult{}, err
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := connection.Write(framed); err != nil {
		return dnsResult{}, err
	}
	var length [2]byte
	if _, err := io.ReadFull(connection, length[:]); err != nil {
		return dnsResult{}, err
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size < 12 || size > maxDNSWire {
		return dnsResult{}, errors.New("invalid dns frame")
	}
	message := make([]byte, size)
	if _, err := io.ReadFull(connection, message); err != nil {
		return dnsResult{}, err
	}
	return parseDNSResponse(message, id, hostname, queryType)
}

func buildDNSQuery(hostname string, queryType uint16) ([]byte, uint16, error) {
	if !finalityadmission.ValidDNSNameV1(hostname) || (queryType != dnsTypeA && queryType != dnsTypeAAAA) {
		return nil, 0, errors.New("invalid dns query")
	}
	var randomID [2]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(randomID[:])
	message := make([]byte, 12, 12+len(hostname)+6)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], 1)
	for _, label := range strings.Split(hostname, ".") {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0, byte(queryType>>8), byte(queryType), 0, byte(dnsClassIN))
	return message, id, nil
}

type dnsRecord struct {
	owner  string
	typeID uint16
	class  uint16
	rdata  []byte
	offset int
}

func parseDNSResponse(message []byte, id uint16, hostname string, queryType uint16) (dnsResult, error) {
	if len(message) < 12 || len(message) > maxDNSWire || binary.BigEndian.Uint16(message[:2]) != id {
		return dnsResult{}, errors.New("invalid dns header")
	}
	flags := binary.BigEndian.Uint16(message[2:4])
	qd := int(binary.BigEndian.Uint16(message[4:6]))
	an := int(binary.BigEndian.Uint16(message[6:8]))
	ns := int(binary.BigEndian.Uint16(message[8:10]))
	ar := int(binary.BigEndian.Uint16(message[10:12]))
	if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 || flags&0x000f != 0 ||
		qd != 1 || an+ns+ar > 128 {
		return dnsResult{}, errors.New("invalid dns response")
	}
	offset := 12
	question, next, err := decodeDNSName(message, offset)
	if err != nil || next+4 > len(message) || question != hostname ||
		binary.BigEndian.Uint16(message[next:next+2]) != queryType ||
		binary.BigEndian.Uint16(message[next+2:next+4]) != dnsClassIN {
		return dnsResult{}, errors.New("dns question mismatch")
	}
	offset = next + 4
	records := make([]dnsRecord, 0, an)
	for index := 0; index < an+ns+ar; index++ {
		owner, nameEnd, nameErr := decodeDNSName(message, offset)
		if nameErr != nil || nameEnd+10 > len(message) {
			return dnsResult{}, errors.New("invalid dns record")
		}
		typeID := binary.BigEndian.Uint16(message[nameEnd : nameEnd+2])
		class := binary.BigEndian.Uint16(message[nameEnd+2 : nameEnd+4])
		length := int(binary.BigEndian.Uint16(message[nameEnd+8 : nameEnd+10]))
		dataOffset := nameEnd + 10
		if length < 0 || dataOffset+length > len(message) {
			return dnsResult{}, errors.New("invalid dns rdata")
		}
		if index < an {
			records = append(records, dnsRecord{owner, typeID, class, message[dataOffset : dataOffset+length], dataOffset})
		}
		offset = dataOffset + length
	}
	if offset != len(message) {
		return dnsResult{}, errors.New("trailing dns bytes")
	}
	return canonicalDNSAnswer(message, hostname, queryType, records)
}

func canonicalDNSAnswer(message []byte, hostname string, queryType uint16, records []dnsRecord) (dnsResult, error) {
	aliases := make(map[string]string)
	addresses := make(map[string][]netip.Addr)
	for _, record := range records {
		if record.class != dnsClassIN {
			return dnsResult{}, errors.New("unexpected dns class")
		}
		switch record.typeID {
		case dnsTypeCNAME:
			target, end, err := decodeDNSName(message, record.offset)
			if err != nil || end != record.offset+len(record.rdata) || target == record.owner {
				return dnsResult{}, errors.New("invalid cname")
			}
			if existing, exists := aliases[record.owner]; exists && existing != target {
				return dnsResult{}, errors.New("ambiguous cname")
			}
			aliases[record.owner] = target
		case dnsTypeA:
			if len(record.rdata) != 4 {
				return dnsResult{}, errors.New("invalid a record")
			}
			addresses[record.owner] = append(addresses[record.owner], netip.AddrFrom4([4]byte(record.rdata)))
		case dnsTypeAAAA:
			if len(record.rdata) != 16 {
				return dnsResult{}, errors.New("invalid aaaa record")
			}
			var raw [16]byte
			copy(raw[:], record.rdata)
			address := netip.AddrFrom16(raw)
			if address.Is4In6() {
				return dnsResult{}, errors.New("mapped ipv6 address")
			}
			addresses[record.owner] = append(addresses[record.owner], address)
		}
	}
	chain := []string{hostname}
	seen := map[string]struct{}{hostname: {}}
	current := hostname
	for {
		target, exists := aliases[current]
		if !exists {
			break
		}
		if len(chain) >= 8 {
			return dnsResult{}, errors.New("cname chain too long")
		}
		if _, duplicate := seen[target]; duplicate {
			return dnsResult{}, errors.New("cname loop")
		}
		seen[target] = struct{}{}
		chain = append(chain, target)
		current = target
	}
	for owner := range aliases {
		if _, reachable := seen[owner]; !reachable {
			return dnsResult{}, errors.New("unreachable cname")
		}
	}
	prefixes := make([]string, 0, len(addresses[current]))
	for owner, values := range addresses {
		if owner != current {
			return dnsResult{}, errors.New("unknown address owner")
		}
		for _, address := range values {
			if queryType == dnsTypeA && !address.Is4() || queryType == dnsTypeAAAA && !address.Is6() {
				return dnsResult{}, errors.New("address family mismatch")
			}
			bits := 128
			if address.Is4() {
				bits = 32
			}
			prefixes = append(prefixes, netip.PrefixFrom(address, bits).String())
		}
	}
	sort.Strings(prefixes)
	if adjacentDuplicate(prefixes) {
		return dnsResult{}, errors.New("duplicate dns address")
	}
	return dnsResult{chain: chain, prefixes: prefixes}, nil
}

func decodeDNSName(message []byte, start int) (string, int, error) {
	if start < 0 || start >= len(message) {
		return "", 0, errors.New("invalid dns name offset")
	}
	labels := make([]string, 0, 8)
	visited := make(map[int]struct{}, 8)
	position := start
	next := -1
	for steps := 0; steps < 128; steps++ {
		if position >= len(message) {
			return "", 0, errors.New("truncated dns name")
		}
		length := int(message[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(message) {
				return "", 0, errors.New("truncated dns pointer")
			}
			pointer := (length&0x3f)<<8 | int(message[position+1])
			if pointer >= len(message) {
				return "", 0, errors.New("invalid dns pointer")
			}
			if _, exists := visited[pointer]; exists {
				return "", 0, errors.New("dns pointer loop")
			}
			visited[pointer] = struct{}{}
			if next < 0 {
				next = position + 2
			}
			position = pointer
			continue
		}
		if length&0xc0 != 0 || length > 63 {
			return "", 0, errors.New("invalid dns label")
		}
		position++
		if length == 0 {
			if next < 0 {
				next = position
			}
			name := strings.ToLower(strings.Join(labels, "."))
			if name != "" && !finalityadmission.ValidDNSNameV1(name) {
				return "", 0, errors.New("invalid dns name")
			}
			return name, next, nil
		}
		if position+length > len(message) {
			return "", 0, errors.New("truncated dns label")
		}
		label := string(message[position : position+length])
		labels = append(labels, label)
		if len(strings.Join(labels, ".")) > 253 {
			return "", 0, errors.New("dns name too long")
		}
		position += length
	}
	return "", 0, errors.New("dns name expansion limit")
}

func adjacentDuplicate(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index-1] == values[index] {
			return true
		}
	}
	return false
}
