package finalitysecondobserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maximumAPIResponseSize = 2 << 20

type routeViewsPeerJSON struct {
	PeerASN     uint32 `json:"peer_asn"`
	PeerAddress string `json:"peer_addr"`
	Collector   string `json:"collector"`
	ASPath      string `json:"as_path"`
	Communities string `json:"communities"`
	Timestamp   string `json:"timestamp"`
}
type routeViewsPrefixJSON struct {
	Prefix         string               `json:"prefix"`
	OriginASN      uint32               `json:"origin_asn"`
	RPKIState      string               `json:"rpki_state"`
	RPKIROAs       json.RawMessage      `json:"rpki_roas"`
	ReportingPeers []routeViewsPeerJSON `json:"reporting_peers"`
}

func parseRouteViewsResponse(raw []byte, hostPrefix string) (RouteObservation, error) {
	if len(raw) == 0 || len(raw) > maximumAPIResponseSize || scanShape(raw) != nil {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	var values []routeViewsPrefixJSON
	if strictDecode(raw, &values) != nil || len(values) == 0 || len(values) > 1024 {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	host, err := finalityHostPrefix(hostPrefix)
	if err != nil {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	bestBits := -1
	selected := -1
	origins := map[uint32]struct{}{}
	for index, value := range values {
		prefix, parseErr := netip.ParsePrefix(value.Prefix)
		if parseErr != nil || prefix != prefix.Masked() || prefix.String() != value.Prefix || !prefix.Contains(host.Addr()) || prefix.Addr().Is4() != host.Addr().Is4() {
			continue
		}
		bits := prefix.Bits()
		if bits > bestBits {
			bestBits = bits
			selected = index
			origins = map[uint32]struct{}{value.OriginASN: {}}
		} else if bits == bestBits && value.Prefix == values[selected].Prefix {
			origins[value.OriginASN] = struct{}{}
		}
	}
	if selected < 0 {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	if len(origins) != 1 {
		return RouteObservation{}, fail(FailureAmbiguous, ReasonAmbiguous)
	}
	chosen := values[selected]
	if chosen.OriginASN == 0 || len(chosen.ReportingPeers) < 3 {
		return RouteObservation{}, fail(FailureRouteViews, ReasonObservation)
	}
	peers := make([]PeerObservation, 0, len(chosen.ReportingPeers))
	var newest time.Time
	for _, peer := range chosen.ReportingPeers {
		observed, parseErr := time.Parse(time.RFC3339Nano, peer.Timestamp)
		if parseErr != nil || observed.UTC().Format(time.RFC3339Nano) != peer.Timestamp {
			return RouteObservation{}, fail(FailureRouteViews, ReasonTime)
		}
		observed = observed.UTC()
		if observed.After(newest) {
			newest = observed
		}
		peers = append(peers, PeerObservation{PeerASN: peer.PeerASN, PeerAddress: peer.PeerAddress, CollectorID: peer.Collector, ASPath: peer.ASPath, ObservedAt: observed})
	}
	return RouteObservation{HostPrefix: hostPrefix, RoutedPrefix: chosen.Prefix, OriginASN: chosen.OriginASN, Peers: peers, EvidenceSHA256: shaHex(raw), ObservedAt: newest}, nil
}

type routinatorResponseJSON struct {
	ValidatedRoutes []struct {
		Route struct {
			OriginASN string `json:"origin_asn"`
			Prefix    string `json:"prefix"`
		} `json:"route"`
		Validity struct {
			State       string          `json:"state"`
			Reason      string          `json:"reason,omitempty"`
			Description string          `json:"description"`
			VRPs        json.RawMessage `json:"VRPs"`
		} `json:"validity"`
	} `json:"validated_routes"`
	GeneratedTime string `json:"generatedTime"`
}

func parseRoutinatorResponse(raw []byte, prefix string, asn uint32, config Config, observedAt time.Time, syncEvidence string, synchronizedAt time.Time) (RPKIObservation, error) {
	if len(raw) == 0 || len(raw) > maximumAPIResponseSize || scanShape(raw) != nil || !validDigest(syncEvidence) {
		return RPKIObservation{}, fail(FailureRoutinator, ReasonValidation)
	}
	var value routinatorResponseJSON
	if strictDecode(raw, &value) != nil || len(value.ValidatedRoutes) != 1 {
		return RPKIObservation{}, fail(FailureRoutinator, ReasonValidation)
	}
	route := value.ValidatedRoutes[0]
	generated, err := time.Parse(time.RFC3339Nano, value.GeneratedTime)
	if err != nil || generated.After(observedAt.Add(2*time.Minute)) || generated.Before(observedAt.Add(-5*time.Minute)) {
		return RPKIObservation{}, fail(FailureTime, ReasonTime)
	}
	parsedASN, err := parseASN(route.Route.OriginASN)
	if err != nil || parsedASN != asn || route.Route.Prefix != prefix || route.Validity.State != "valid" || len(route.Validity.VRPs) == 0 || string(route.Validity.VRPs) == "null" {
		return RPKIObservation{}, fail(FailureRoutinator, ReasonValidation)
	}
	return RPKIObservation{Prefix: prefix, OriginASN: asn, Validity: route.Validity.State, InstanceID: config.RoutinatorInstanceID, BuildSHA256: config.RoutinatorBuildSHA256, TALSetSHA256: config.RoutinatorTALSetSHA256, SyncEvidenceSHA256: syncEvidence, EvidenceSHA256: shaHex(raw), SynchronizedAt: synchronizedAt.UTC(), ObservedAt: observedAt.UTC()}, nil
}

func strictDecode(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func parseASN(value string) (uint32, error) {
	trimmed := strings.TrimPrefix(value, "AS")
	parsed, err := strconv.ParseUint(trimmed, 10, 32)
	return uint32(parsed), err
}
func finalityHostPrefix(value string) (netip.Prefix, error) { return netip.ParsePrefix(value) }
