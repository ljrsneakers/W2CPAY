package finalitylive

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseDNSResponseCanonicalAnswer(t *testing.T) {
	hostname := "node-a.example.com"
	terminal := "edge-a.example.net"
	query, id, err := buildDNSQuery(hostname, dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	response := dnsTestResponse(query, terminal, dnsTypeA, netip.MustParseAddr("8.8.8.8").AsSlice())
	result, err := parseDNSResponse(response, id, hostname, dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(result.chain, []string{hostname, terminal}) ||
		!equalStrings(result.prefixes, []string{"8.8.8.8/32"}) {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestParseDNSResponseFailsClosed(t *testing.T) {
	hostname := "node-a.example.com"
	terminal := "edge-a.example.net"
	query, id, err := buildDNSQuery(hostname, dnsTypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	valid := dnsTestResponse(query, terminal, dnsTypeAAAA, netip.MustParseAddr("2606:4700:4700::1111").AsSlice())
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"id mismatch", func(value []byte) []byte { value[1] ^= 1; return value }},
		{"not response", func(value []byte) []byte { value[2] &^= 0x80; return value }},
		{"truncated", func(value []byte) []byte { value[2] |= 0x02; return value }},
		{"rcode", func(value []byte) []byte { value[3] |= 0x03; return value }},
		{"question count", func(value []byte) []byte { binary.BigEndian.PutUint16(value[4:6], 2); return value }},
		{"record count", func(value []byte) []byte { binary.BigEndian.PutUint16(value[6:8], 129); return value }},
		{"trailing bytes", func(value []byte) []byte { return append(value, 0) }},
		{"mapped ipv6", func(value []byte) []byte {
			copy(value[len(value)-16:], netip.MustParseAddr("::ffff:8.8.8.8").AsSlice())
			return value
		}},
		{"pointer loop", func(value []byte) []byte {
			questionEnd := len(query)
			value[questionEnd], value[questionEnd+1] = 0xc0, byte(questionEnd)
			return value
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := append([]byte(nil), valid...)
			if _, err := parseDNSResponse(test.mutate(value), id, hostname, dnsTypeAAAA); err == nil {
				t.Fatal("malformed DNS response accepted")
			}
		})
	}
}

func TestCanonicalDNSAnswerRejectsCNAMELoopAndUnknownOwner(t *testing.T) {
	hostname := "node-a.example.com"
	terminal := "edge-a.example.net"
	query, id, err := buildDNSQuery(hostname, dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	loop := dnsTestResponse(query, terminal, dnsTypeA, netip.MustParseAddr("8.8.8.8").AsSlice())
	loop = appendDNSRecord(loop, terminal, dnsTypeCNAME, dnsNameWire(hostname))
	binary.BigEndian.PutUint16(loop[6:8], 3)
	if _, err := parseDNSResponse(loop, id, hostname, dnsTypeA); err == nil {
		t.Fatal("CNAME loop accepted")
	}

	unknown := dnsTestResponse(query, terminal, dnsTypeA, netip.MustParseAddr("8.8.8.8").AsSlice())
	ownerStart := len(query) + 2 + 10 + len(dnsNameWire(terminal))
	copy(unknown[ownerStart:], dnsNameWire("other-a.example.net"))
	if _, err := parseDNSResponse(unknown, id, hostname, dnsTypeA); err == nil {
		t.Fatal("unknown address owner accepted")
	}
}

func dnsTestResponse(query []byte, terminal string, recordType uint16, address []byte) []byte {
	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 2)
	response = append(response, 0xc0, 0x0c)
	response = appendDNSRecordTail(response, dnsTypeCNAME, dnsNameWire(terminal))
	return appendDNSRecord(response, terminal, recordType, address)
}

func appendDNSRecord(message []byte, owner string, recordType uint16, rdata []byte) []byte {
	message = append(message, dnsNameWire(owner)...)
	return appendDNSRecordTail(message, recordType, rdata)
}

func appendDNSRecordTail(message []byte, recordType uint16, rdata []byte) []byte {
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], recordType)
	binary.BigEndian.PutUint16(fixed[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(fixed[4:8], 60)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	message = append(message, fixed[:]...)
	return append(message, rdata...)
}

func dnsNameWire(name string) []byte {
	result := make([]byte, 0, len(name)+2)
	start := 0
	for index := 0; index <= len(name); index++ {
		if index != len(name) && name[index] != '.' {
			continue
		}
		result = append(result, byte(index-start))
		result = append(result, name[start:index]...)
		start = index + 1
	}
	return append(result, 0)
}
