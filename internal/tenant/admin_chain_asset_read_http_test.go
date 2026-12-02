package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

type adminChainAssetReaderFake struct {
	page        Page[ChainAsset]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminChainAssetReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[ChainAsset], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminChainAssetReadTestHandler(t *testing.T, reader AdminChainAssetReader, principals auth.AdminRequestPrincipalProvider) *AdminChainAssetReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminChainAssetReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct chain asset read handler: %v", err)
	}
	return handler
}

// adminChainAssetReadSample 返回一个通过 validChainAsset 的样例链上资产。
func adminChainAssetReadSample() ChainAsset {
	return ChainAsset{
		CurrencyCode:    "USDT",
		Network:         "ETHEREUM",
		ChainID:         "eip155:1",
		AssetCode:       "USDT",
		TokenStandard:   "ERC20",
		ContractAddress: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
		Decimals:        6,
		FinalityPolicy:  "CONFIRMATIONS_12",
		Status:          "ACTIVE",
		ConfigVersion:   1,
		CreatedAt:       time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:       time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / currency_id）或规范化地址材料。
func assertChainAssetResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "currency_id", "contract_address_canonical",
		"canonical", "merchant_id", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminChainAssetReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeChainAssetCursor("0123456789abcdef0123456789abcdef"[:8] + "-0000-7000-8000-000000000000")
	reader := &adminChainAssetReaderFake{page: Page[ChainAsset]{
		Items:      []ChainAsset{adminChainAssetReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminChainAssetReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/chain-assets?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListChainAssets(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertChainAssetResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				CurrencyCode    string `json:"currency_code"`
				Network         string `json:"network"`
				ChainID         string `json:"chain_id"`
				AssetCode       string `json:"asset_code"`
				TokenStandard   string `json:"token_standard"`
				ContractAddress string `json:"contract_address"`
				Decimals        int    `json:"decimals"`
				FinalityPolicy  string `json:"finality_policy"`
				Status          string `json:"status"`
				ConfigVersion   int    `json:"config_version"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	item := envelope.Data.Items[0]
	if item.CurrencyCode != "USDT" || item.Network != "ETHEREUM" ||
		item.ChainID != "eip155:1" || item.AssetCode != "USDT" ||
		item.TokenStandard != "ERC20" ||
		item.ContractAddress != "0xdAC17F958D2ee523a2206206994597C13D831ec7" ||
		item.Decimals != 6 || item.FinalityPolicy != "CONFIRMATIONS_12" ||
		item.Status != "ACTIVE" || item.ConfigVersion != 1 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// contract_address 为空（native 资产）时应被 omitempty 剔除。
func TestAdminChainAssetReadHTTPListOmitsAbsentContractAddress(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	sample := adminChainAssetReadSample()
	sample.ContractAddress = ""
	sample.TokenStandard = "NATIVE"
	reader := &adminChainAssetReaderFake{page: Page[ChainAsset]{Items: []ChainAsset{sample}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminChainAssetReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/chain-assets", nil)
	recorder := httptest.NewRecorder()
	handler.ListChainAssets(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "contract_address") {
		t.Fatalf("omitempty field contract_address present when empty: %s", recorder.Body.String())
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminChainAssetReadHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminChainAssetReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminChainAssetReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/chain-assets", nil)
			recorder := httptest.NewRecorder()
			handler.ListChainAssets(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝（无路径参数，仅方法一维）。
func TestAdminChainAssetReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminChainAssetReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminChainAssetReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/chain-assets", nil)
	recorder := httptest.NewRecorder()
	handler.ListChainAssets(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusMethodNotAllowed, recorder.Body.String())
	}
	if recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
	}
	if reader.calls != 0 || principals.calls != 0 {
		t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
	}
}

// 未知查询参数须在服务层之前被拒为 400（链上资产列表只接受 limit / cursor）。
func TestAdminChainAssetReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"network=ETHEREUM", "status=ACTIVE", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminChainAssetReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminChainAssetReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/chain-assets?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListChainAssets(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
