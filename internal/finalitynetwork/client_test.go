package finalitynetwork

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPrefixOverviewAndRPKIParsing(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	prefixBody := `{"version":"1.3","data_call_name":"prefix-overview","data_call_status":"supported","status":"ok","status_code":200,"time":"2026-08-08T08:00:00Z","data":{"is_less_specific":true,"announced":true,"asns":[{"asn":15169,"holder":"GOOGLE - Google LLC"}],"resource":"8.8.8.0/24","type":"prefix","actual_num_related":0,"query_time":"2026-08-08T08:00:00","num_filtered_out":0}}`
	rpkiBody := `{"version":"0.3","data_call_name":"rpki-validation","data_call_status":"supported","status":"ok","status_code":200,"time":"2026-08-08T08:00:00Z","data":{"resource":"15169","prefix":"8.8.8.0/24","status":"valid","validator":"routinator"}}`
	doer := &scriptedDoer{bodies: []string{prefixBody, rpkiBody}}
	observer := &liveObserver{client: doer, now: func() time.Time { return now }}
	result, body, err := observer.prefixOverview(context.Background(), netip.MustParseAddr("8.8.8.8"), now)
	if err != nil || result.Prefix != "8.8.8.0/24" || result.ASN != 15169 || string(body) != prefixBody {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, err := observer.rpki(context.Background(), result.ASN, result.Prefix, now); err != nil {
		t.Fatal(err)
	}
	if len(doer.requests) != 2 || doer.requests[0].URL.Hostname() != "stat.ripe.net" ||
		doer.requests[0].URL.Query().Get("resource") != "8.8.8.8" ||
		doer.requests[1].URL.Query().Get("prefix") != "8.8.8.0/24" {
		t.Fatalf("unexpected requests: %+v", doer.requests)
	}
}

func TestRIPEStatParsingFailsClosed(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	validPrefix := `{"version":"1.3","data_call_name":"prefix-overview","data_call_status":"supported","status":"ok","status_code":200,"time":"2026-08-08T08:00:00Z","data":{"announced":true,"asns":[{"asn":15169,"holder":"holder"}],"resource":"8.8.8.0/24","type":"prefix","actual_num_related":0,"query_time":"2026-08-08T08:00:00","num_filtered_out":0}}`
	prefixTests := []struct{ name, body string }{
		{"duplicate member", strings.Replace(validPrefix, `"announced":true`, `"announced":true,"announced":true`, 1)},
		{"multiple origins", strings.Replace(validPrefix, `{"asn":15169,"holder":"holder"}`, `{"asn":15169,"holder":"holder"},{"asn":13335,"holder":"other"}`, 1)},
		{"filtered", strings.Replace(validPrefix, `"num_filtered_out":0`, `"num_filtered_out":1`, 1)},
		{"stale snapshot", strings.Replace(validPrefix, `"query_time":"2026-08-08T08:00:00"`, `"query_time":"2026-08-07T07:59:59"`, 1)},
		{"route miss", strings.Replace(validPrefix, `8.8.8.0/24`, `8.8.4.0/24`, 1)},
	}
	for _, test := range prefixTests {
		t.Run(test.name, func(t *testing.T) {
			observer := &liveObserver{client: &scriptedDoer{bodies: []string{test.body}}, now: func() time.Time { return now }}
			if _, _, err := observer.prefixOverview(context.Background(), netip.MustParseAddr("8.8.8.8"), now); err == nil {
				t.Fatal("invalid prefix response accepted")
			}
		})
	}

	validRPKI := `{"version":"0.3","data_call_name":"rpki-validation","data_call_status":"supported","status":"ok","status_code":200,"time":"2026-08-08T08:00:00Z","data":{"resource":"15169","prefix":"8.8.8.0/24","status":"valid","validator":"routinator"}}`
	for _, status := range []string{"unknown", "invalid_asn", "invalid_length"} {
		t.Run("rpki "+status, func(t *testing.T) {
			body := strings.Replace(validRPKI, `"status":"valid","validator"`, `"status":"`+status+`","validator"`, 1)
			observer := &liveObserver{client: &scriptedDoer{bodies: []string{body}}, now: func() time.Time { return now }}
			if _, err := observer.rpki(context.Background(), 15169, "8.8.8.0/24", now); err == nil {
				t.Fatal("invalid RPKI accepted")
			}
		})
	}
}

func TestRDAPBootstrapLongestPrefixAndMalformedDocuments(t *testing.T) {
	document := []byte(`{"version":"1.0","publication":"2026-08-08T00:00:00Z","services":[[["8.0.0.0/8"],["https://broad.example.net/"]],[["8.8.0.0/16"],["https://specific.example.net/registry"]]]}`)
	service, err := selectRDAPService(document, netip.MustParseAddr("8.8.8.8"))
	if err != nil || service != "https://specific.example.net/registry" {
		t.Fatalf("service=%q err=%v", service, err)
	}
	for _, raw := range [][]byte{
		[]byte(`{"version":"1.0","version":"1.0","publication":"x","services":[]}`),
		[]byte(`{"version":"1.0","publication":"x","services":[[["bad"],["https://rdap.example.net/"]]]}`),
		[]byte(`{"version":"1.0","publication":"x","services":[[["1.0.0.0/8"],["https://rdap.example.net/","https://second.example.net/"]]]}`),
	} {
		if _, err := selectRDAPService(raw, netip.MustParseAddr("8.8.8.8")); err == nil {
			t.Fatal("malformed bootstrap accepted")
		}
	}
}

func TestPublicDialRejectsPrivateDNSAndRemoteRebinding(t *testing.T) {
	privateResolver := resolverStub{addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	dialer := &dialerStub{}
	if _, err := publicDialContext(dialer, privateResolver)(context.Background(), "tcp", "rdap.example.net:443"); err == nil || dialer.calls != 0 {
		t.Fatal("private DNS result was dialed")
	}

	publicResolver := resolverStub{addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	dialer.remote = &net.TCPAddr{IP: net.ParseIP("8.8.4.4"), Port: 443}
	if _, err := publicDialContext(dialer, publicResolver)(context.Background(), "tcp", "rdap.example.net:443"); err == nil {
		t.Fatal("remote rebinding accepted")
	}
}

type scriptedDoer struct {
	bodies   []string
	requests []*http.Request
}

func (doer *scriptedDoer) Do(request *http.Request) (*http.Response, error) {
	if len(doer.bodies) == 0 {
		return nil, errors.New("unexpected request")
	}
	body := doer.bodies[0]
	doer.bodies = doer.bodies[1:]
	doer.requests = append(doer.requests, request.Clone(request.Context()))
	contentType := "application/json"
	if strings.Contains(request.URL.Path, "/ip/") {
		contentType = "application/rdap+json"
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{contentType}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}, nil
}

type resolverStub struct{ addresses []netip.Addr }

func (resolver resolverStub) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return resolver.addresses, nil
}

type dialerStub struct {
	remote net.Addr
	calls  int
}

func (dialer *dialerStub) DialContext(context.Context, string, string) (net.Conn, error) {
	dialer.calls++
	client, server := net.Pipe()
	_ = server.Close()
	remote := dialer.remote
	if remote == nil {
		remote = &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 443}
	}
	return &remoteConn{Conn: client, remote: remote}, nil
}

type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (connection *remoteConn) RemoteAddr() net.Addr { return connection.remote }
