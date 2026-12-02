// Package providerdrill runs deterministic, local-only failure exercises. Its
// output is diagnostic evidence, never proof of production provider independence.
package providerdrill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
	"github.com/w2cpay/w2c-crypto-pay/internal/chainscanner"
)

const Disclaimer = "CONTROLLED_MOCK_DRILL_ONLY_NOT_PRODUCTION_INDEPENDENCE_PROOF"

type Scenario struct {
	Name     string `json:"name"`
	Layer    string `json:"layer"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Passed   bool   `json:"passed"`
}
type Report struct {
	Schema     string     `json:"schema"`
	Disclaimer string     `json:"disclaimer"`
	Passed     bool       `json:"passed"`
	Scenarios  []Scenario `json:"scenarios"`
}
type Envelope struct {
	Report Report `json:"report"`
	SHA256 string `json:"sha256"`
}

func Run(ctx context.Context) (Envelope, error) {
	if ctx == nil {
		return Envelope{}, errors.New("nil drill context")
	}
	secret := "0123456789abcdef0123456789abcdef"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/timeout":
			select {
			case <-r.Context().Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
		case "/network":
			_, _ = io.WriteString(w, `{"network":"SHASTA"}`)
			return
		case "/rate":
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case "/error":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case "/auth":
			if r.Header.Get("TRON-PRO-API-KEY") != secret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		case "/page/1":
			_, _ = io.WriteString(w, `["tx1","tx2"]`)
			return
		case "/page/2":
			_, _ = io.WriteString(w, `["tx2","tx3"]`)
			return
		}
		_, _ = io.WriteString(w, `{"network":"TRON_MAINNET"}`)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 100 * time.Millisecond
	request := func(path, key string) (int, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			return 0, "", err
		}
		if key != "" {
			req.Header.Set("TRON-PRO-API-KEY", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, string(body), nil
	}
	var scenarios []Scenario
	add := func(name, layer, expected, observed string, pass bool) {
		scenarios = append(scenarios, Scenario{Name: name, Layer: layer, Expected: expected, Observed: observed, Passed: pass})
	}
	_, _, errA := request("/timeout", secret)
	codeB, _, errB := request("/normal", secret)
	add("A_TIMEOUT_B_NORMAL", "TRANSPORT_CONTROL_ONLY", "A_TIMEOUT_B_200", fmt.Sprintf("A_ERROR=%t_B_STATUS=%d", errA != nil && errB == nil, codeB), errA != nil && errB == nil && codeB == 200)
	_, body, _ := request("/network", secret)
	var network struct {
		Network string `json:"network"`
	}
	networkErr := json.Unmarshal([]byte(body), &network)
	add("B_WRONG_NETWORK", "TRANSPORT_CONTROL_ONLY", "NON_MAINNET_RESPONSE", network.Network, networkErr == nil && network.Network != "TRON_MAINNET")
	code, _, _ := request("/rate", secret)
	add("RATE_LIMIT_429", "TRANSPORT_CONTROL_ONLY", "429", fmt.Sprint(code), code == 429)
	code, _, _ = request("/error", secret)
	add("SERVER_5XX", "TRANSPORT_CONTROL_ONLY", "503", fmt.Sprint(code), code == 503)
	code, _, _ = request("/auth", "wrong-key-material-32-bytes-long")
	add("API_KEY_REJECT", "TRANSPORT_CONTROL_ONLY", "401", fmt.Sprint(code), code == 401)
	var ids []string
	for _, p := range []string{"/page/1", "/page/2"} {
		_, b, _ := request(p, secret)
		var page []string
		_ = json.Unmarshal([]byte(b), &page)
		ids = append(ids, page...)
	}
	unique := map[string]bool{}
	for _, id := range ids {
		unique[id] = true
	}
	add("DUPLICATE_PAGINATION", "HARNESS_DEDUP_CONTROL_ONLY", "3_UNIQUE", fmt.Sprintf("%d_UNIQUE", len(unique)), len(unique) == 3)
	drillAt := time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)
	baseA, baseB := observations(false, false)
	_, compareErr := chainscanner.CompareDualObservations(drillAt, baseA, baseB)
	add("MATCHING_BLOCKS", "CHAINSCANNER_COMPARE_DUAL_OBSERVATIONS", "AGREED", errorName(compareErr), compareErr == nil)
	hashA, hashB := observations(true, false)
	_, compareErr = chainscanner.CompareDualObservations(drillAt, hashA, hashB)
	add("DIFFERENT_BLOCK_HASH", "CHAINSCANNER_COMPARE_DUAL_OBSERVATIONS", "CONFLICT", errorName(compareErr), errors.Is(compareErr, chainscanner.ErrDiscoveryConflict))
	parentA, parentB := observations(false, true)
	_, compareErr = chainscanner.CompareDualObservations(drillAt, parentA, parentB)
	add("PARENT_HASH_CONFLICT", "CHAINSCANNER_COMPARE_DUAL_OBSERVATIONS", "CONFLICT", errorName(compareErr), errors.Is(compareErr, chainscanner.ErrDiscoveryConflict))
	sort.Slice(scenarios, func(i, j int) bool { return scenarios[i].Name < scenarios[j].Name })
	report := Report{Schema: "w2cpay.provider-failure-drill.v1", Disclaimer: Disclaimer, Passed: true, Scenarios: scenarios}
	for _, s := range scenarios {
		report.Passed = report.Passed && s.Passed
	}
	payload, _ := json.Marshal(report)
	digest := sha256.Sum256(payload)
	return Envelope{Report: report, SHA256: hex.EncodeToString(digest[:])}, nil
}

func errorName(err error) string {
	if err == nil {
		return "AGREED"
	}
	if errors.Is(err, chainscanner.ErrDiscoveryConflict) {
		return "CONFLICT"
	}
	return "ERROR"
}
func hash(number uint64, fill byte) string {
	return fmt.Sprintf("%016x", number) + strings.Repeat(fmt.Sprintf("%02x", fill), 24)
}
func digest(fill byte) (d [32]byte) {
	for i := range d {
		d[i] = fill
	}
	return
}
func observations(hashConflict, parentConflict bool) (chainscanner.SourceObservation, chainscanner.SourceObservation) {
	now := time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)
	makeOne := func(group, provider, endpoint string, fill byte) chainscanner.SourceObservation {
		claim := chainscanner.Claim{ScannerName: chainscanner.ScannerNameTRONUSDTMainnet, CursorID: "00000000-0000-4000-8000-000000000001", ChainAssetID: "00000000-0000-4000-8000-000000000002", LeaseOwner: "00000000-0000-4000-8000-000000000003", LeaseGeneration: 1, LeaseExpiresAt: now.Add(time.Minute), ScanFromBlock: 100, ScanThroughBlock: 100, NextBlockNumber: 100, ProviderGroupID: group, ProviderGroupConfigVersion: 1, ProviderID: provider, ProviderConfigVersion: 1, EndpointID: endpoint, EndpointConfigVersion: 1, EndpointURL: "https://api.trongrid.io", ConnectTimeout: time.Second, RequestTimeout: 2 * time.Second, MaxResponseBytes: 1 << 20, AuthScheme: "NONE", ExpectedNetworkIdentity: tron.MainnetCheckpointIdentity}
		head := chainscanner.Head{Number: 120, Hash: hash(120, 1), Timestamp: now, NetworkIdentity: tron.MainnetCheckpointIdentity, NetworkResponseSHA256: digest(1), HeadResponseSHA256: digest(2)}
		solid := head
		solid.Number = 110
		solid.Hash = hash(110, 2)
		block := chainscanner.Block{Number: 100, Hash: hash(100, fill), ParentHash: hash(99, 3), Timestamp: now.Add(-time.Minute), PageCount: 1, Complete: true, NetworkIdentity: tron.MainnetCheckpointIdentity, NetworkResponseSHA256: digest(3), HeaderResponseSHA256: digest(4), TransactionCountResponseSHA256: digest(5), ReceiptsResponseSHA256: digest(6)}
		batch := chainscanner.Batch{BatchID: "00000000-0000-4000-8000-000000000010", LatestHead: head, SolidifiedHead: solid, ScanFromBlock: 100, ScanThroughBlock: 100, Blocks: []chainscanner.Block{block}}
		return chainscanner.SourceObservation{Claim: claim, Batch: batch}
	}
	a := makeOne("00000000-0000-4000-8000-000000000004", "00000000-0000-4000-8000-000000000005", "00000000-0000-4000-8000-000000000006", 7)
	b := makeOne("00000000-0000-4000-8000-000000000014", "00000000-0000-4000-8000-000000000015", "00000000-0000-4000-8000-000000000016", 7)
	if hashConflict {
		b.Batch.Blocks[0].Hash = hash(100, 8)
	}
	if parentConflict {
		b.Batch.Blocks[0].ParentHash = hash(99, 9)
	}
	return a, b
}
