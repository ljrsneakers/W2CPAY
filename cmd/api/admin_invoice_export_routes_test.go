package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
)

type adminInvoiceExportRouteRecorder struct {
	name       string
	order      *[]string
	calls      int
	invoiceNo  string
	rawQuery   string
	method     string
	statusCode int
}

func (handler *adminInvoiceExportRouteRecorder) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	*handler.order = append(*handler.order, handler.name)
	handler.calls++
	handler.invoiceNo = request.PathValue("invoice_no")
	handler.rawQuery = request.URL.RawQuery
	handler.method = request.Method
	code := handler.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	writer.WriteHeader(code)
}

// TestRegisterAdminInvoiceExportRoutesCoexistsWithInvoiceDetailRoute 是本端点的关键
// 保护：/api/admin/v1/invoices/export（静态）与 /api/admin/v1/invoices/:invoice_no
// （命名参数）处于同一路由树位置。gin/httprouter 允许静态段与命名参数作为兄弟共存，
// 但路由冲突在【注册期】panic（非请求期），普通处理器单测捕获不到。此测试在同一真实
// gin engine 上同时注册两者，断言注册不 panic，且随后两条路径各自分派到正确处理器
// （静态 export 优先、其余落到 :invoice_no 详情）。
func TestRegisterAdminInvoiceExportRoutesCoexistsWithInvoiceDetailRoute(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}

	listInvoices := &adminInvoiceExportRouteRecorder{
		name:  "list-invoices",
		order: &order,
	}
	getInvoice := &adminInvoiceExportRouteRecorder{
		name:  "get-invoice",
		order: &order,
	}
	listStatusHistory := &adminInvoiceExportRouteRecorder{
		name:  "list-status-history",
		order: &order,
	}
	exportInvoices := &adminInvoiceExportRouteRecorder{
		name:  "export-invoices",
		order: &order,
	}

	// 先注册携带 :invoice_no 命名参数的发票详情路由族，再注册静态 /export——即最容易
	// 触发注册期树冲突 panic 的顺序（param 子节点先占位，随后加入静态兄弟）。若 gin
	// 版本或路径设计回退到不支持共存，本行会 panic 使测试失败。
	if err := RegisterAdminInvoiceRoutes(router, AdminInvoiceHTTPHandlers{
		Authenticate:      authenticate,
		ListInvoices:      listInvoices,
		GetInvoice:        getInvoice,
		ListStatusHistory: listStatusHistory,
	}); err != nil {
		t.Fatalf("register invoice detail routes: %v", err)
	}
	if err := RegisterAdminInvoiceExportRoutes(
		router,
		AdminInvoiceExportHTTPHandlers{
			Authenticate:   authenticate,
			ExportInvoices: exportInvoices,
		},
	); err != nil {
		t.Fatalf("register invoice export route: %v", err)
	}

	tests := []struct {
		name       string
		path       string
		wantName   string
		wantParam  string
		wantRecord *adminInvoiceExportRouteRecorder
	}{
		{
			name:       "static export wins over param sibling",
			path:       AdminInvoicesExportPath,
			wantName:   "export-invoices",
			wantParam:  "",
			wantRecord: exportInvoices,
		},
		{
			name:       "detail still routes to param handler",
			path:       "/api/admin/v1/invoices/inv_abc123",
			wantName:   "get-invoice",
			wantParam:  "inv_abc123",
			wantRecord: getInvoice,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			order = order[:0]
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf(
					"status=%d body=%q",
					response.Code,
					response.Body.String(),
				)
			}
			if !reflect.DeepEqual(
				order,
				[]string{"authenticate", test.wantName},
			) {
				t.Fatalf("middleware/handler order=%v", order)
			}
			if got := test.wantRecord.invoiceNo; got != test.wantParam {
				t.Fatalf("PathValue(invoice_no)=%q; want %q", got, test.wantParam)
			}
		})
	}
}

// TestRegisterAdminInvoiceExportRoutesInjectsAuthenticateAndReadAdapter 验证导出路由
// 仅注册 GET、先经 Authenticate 中间件、经只读适配器（不注入路径参数、无 step-up
// 上下文），且查询参数原样透传（服务端过滤在处理器内解析）。
func TestRegisterAdminInvoiceExportRoutesInjectsAuthenticateAndReadAdapter(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}
	exportInvoices := &adminInvoiceExportRouteRecorder{
		name:  "export-invoices",
		order: &order,
	}
	if err := RegisterAdminInvoiceExportRoutes(
		router,
		AdminInvoiceExportHTTPHandlers{
			Authenticate:   authenticate,
			ExportInvoices: exportInvoices,
		},
	); err != nil {
		t.Fatalf("register invoice export route: %v", err)
	}

	request := httptest.NewRequest(
		http.MethodGet,
		AdminInvoicesExportPath+"?status=confirmed&funding_outcome=EXACT",
		nil,
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	if !reflect.DeepEqual(order, []string{"authenticate", "export-invoices"}) {
		t.Fatalf("middleware order=%v", order)
	}
	if exportInvoices.invoiceNo != "" {
		t.Fatalf(
			"read adapter unexpectedly injected path parameter: %q",
			exportInvoices.invoiceNo,
		)
	}
	if exportInvoices.rawQuery != "status=confirmed&funding_outcome=EXACT" {
		t.Fatalf("query not passed through verbatim: %q", exportInvoices.rawQuery)
	}

	// 仅 GET：其它方法不应命中导出处理器。
	beforeCalls := exportInvoices.calls
	postResponse := httptest.NewRecorder()
	router.ServeHTTP(
		postResponse,
		httptest.NewRequest(http.MethodPost, AdminInvoicesExportPath, nil),
	)
	if postResponse.Code != http.StatusNotFound &&
		postResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST unexpectedly accepted: status=%d", postResponse.Code)
	}
	if exportInvoices.calls != beforeCalls {
		t.Fatalf("POST reached export handler: calls=%d", exportInvoices.calls)
	}
}

func TestRegisterAdminInvoiceExportRoutesRejectsInvalidComposition(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	authenticate := func(context *gin.Context) { context.Next() }
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := AdminInvoiceExportHTTPHandlers{
		Authenticate:   authenticate,
		ExportInvoices: handler,
	}
	var typedNil *adminInvoiceExportRouteRecorder

	tests := []struct {
		name    string
		prepare func(*AdminInvoiceExportHTTPHandlers)
	}{
		{
			name: "nil authenticate",
			prepare: func(value *AdminInvoiceExportHTTPHandlers) {
				value.Authenticate = nil
			},
		},
		{
			name: "nil export handler",
			prepare: func(value *AdminInvoiceExportHTTPHandlers) {
				value.ExportInvoices = nil
			},
		},
		{
			name: "typed nil export handler",
			prepare: func(value *AdminInvoiceExportHTTPHandlers) {
				value.ExportInvoices = typedNil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			handlers := valid
			test.prepare(&handlers)
			err := RegisterAdminInvoiceExportRoutes(router, handlers)
			if !errors.Is(err, ErrInvalidAdminInvoiceExportRoutes) {
				t.Fatalf("error=%v", err)
			}
			if routes := router.Routes(); len(routes) != 0 {
				t.Fatalf("invalid composition registered routes: %#v", routes)
			}
		})
	}

	if err := RegisterAdminInvoiceExportRoutes(nil, valid); !errors.Is(
		err,
		ErrInvalidAdminInvoiceExportRoutes,
	) {
		t.Fatalf("nil router error=%v", err)
	}
}
