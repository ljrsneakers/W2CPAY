package finalitysecondobserver

import (
	"strings"
	"testing"
	"time"
)

func TestParseRouteViewsLongestPrefixAndAmbiguity(t *testing.T) {
	raw := `[{"prefix":"8.0.0.0/8","origin_asn":1,"rpki_state":"not-found","rpki_roas":null,"reporting_peers":[]},{"prefix":"8.8.8.0/24","origin_asn":15169,"rpki_state":"valid","rpki_roas":[],"reporting_peers":[{"peer_asn":15169,"peer_addr":"8.8.4.4","collector":"rv-a","as_path":"15169","communities":"","timestamp":"2026-08-08T08:00:00Z"},{"peer_asn":13335,"peer_addr":"1.0.0.1","collector":"rv-b","as_path":"13335 15169","communities":"","timestamp":"2026-08-08T08:00:01Z"},{"peer_asn":19281,"peer_addr":"9.9.9.9","collector":"rv-a","as_path":"19281 15169","communities":"","timestamp":"2026-08-08T08:00:02Z"}]}]`
	value, err := parseRouteViewsResponse([]byte(raw), "8.8.8.8/32")
	if err != nil {
		t.Fatal(err)
	}
	if value.RoutedPrefix != "8.8.8.0/24" || value.OriginASN != 15169 || len(value.Peers) != 3 {
		t.Fatalf("unexpected: %#v", value)
	}
	ambiguous := strings.TrimSuffix(raw, "]") + `,{"prefix":"8.8.8.0/24","origin_asn":13335,"rpki_state":"valid","rpki_roas":[],"reporting_peers":[]}]`
	if _, err := parseRouteViewsResponse([]byte(ambiguous), "8.8.8.8/32"); ClassOf(err) != FailureAmbiguous {
		t.Fatalf("ambiguity: %v", err)
	}
}

func TestParseRouteViewsRejectsDuplicateUnknownAndMalformed(t *testing.T) {
	for _, raw := range []string{`[{"prefix":"8.8.8.0/24","prefix":"8.8.0.0/16"}]`, `[{"prefix":"8.8.8.0/24","origin_asn":15169,"rpki_state":"valid","rpki_roas":null,"reporting_peers":[],"unknown":1}]`, `[]`} {
		if _, err := parseRouteViewsResponse([]byte(raw), "8.8.8.8/32"); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestParseRoutinatorValidity(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	config := Config{RoutinatorInstanceID: "r-a", RoutinatorBuildSHA256: shaHex([]byte("build")), RoutinatorTALSetSHA256: shaHex([]byte("tal"))}
	raw := `{"validated_routes":[{"route":{"origin_asn":"AS15169","prefix":"8.8.8.0/24"},"validity":{"state":"valid","description":"matched","VRPs":{"matched":[]}}}],"generatedTime":"2026-08-08T08:00:00Z"}`
	value, err := parseRoutinatorResponse([]byte(raw), "8.8.8.0/24", 15169, config, now, shaHex([]byte("sync")), now)
	if err != nil {
		t.Fatal(err)
	}
	if value.Validity != "valid" || value.OriginASN != 15169 {
		t.Fatalf("unexpected: %#v", value)
	}
	for _, replacement := range []string{`"state":"invalid"`, `"origin_asn":"AS13335"`, `"prefix":"1.1.1.0/24"`} {
		mutated := raw
		switch replacement {
		case `"state":"invalid"`:
			mutated = strings.Replace(raw, `"state":"valid"`, replacement, 1)
		case `"origin_asn":"AS13335"`:
			mutated = strings.Replace(raw, `"origin_asn":"AS15169"`, replacement, 1)
		default:
			mutated = strings.Replace(raw, `"prefix":"8.8.8.0/24"`, replacement, 1)
		}
		if _, err := parseRoutinatorResponse([]byte(mutated), "8.8.8.0/24", 15169, config, now, shaHex([]byte("sync")), now); err == nil {
			t.Fatalf("accepted %s", replacement)
		}
	}
}
