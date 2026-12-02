package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
)

type adminAuditExportRouteRecorder struct {
	name       string
	order      *[]string
	calls      int
	rawQuery   string
	method     string
	statusCode int
}

func (handler *adminAuditExportRouteRecorder) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	*handler.order = append(*handler.order, handler.name)
	handler.calls++
	handler.rawQuery = request.URL.RawQuery
	handler.method = request.Method
	code := handler.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	writer.WriteHeader(code)
}

// TestRegisterAdminAuditExportRoutesCoexistsWithListRoute 验证
// /api/admin/v1/audit-logs/export（静态深路径）与 /api/admin/v1/audit-logs（静态列表
// 路径）在同一真实 gin engine 上共注册不 panic，且两条路径各自分派到正确处理器。两者
// 均为静态路径、无命名参数，httprouter 下作为不同静态节点天然共存（比发票导出与
// :invoice_no 命名参数兄弟共存更无冲突风险），此测试为回归护栏。
func TestRegisterAdminAuditExportRoutesCoexistsWithListRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}

	listAudit := &adminAuditExportRouteRecorder{name: "list-audit", order: &order}
	exportAudit := &adminAuditExportRouteRecorder{name: "export-audit", order: &order}

	// 先注册列表路由，再注册更深的静态 /export——即最容易触发注册期树冲突 panic 的顺序。
	if err := RegisterAdminAuditRoutes(router, AdminAuditHTTPHandlers{
		Authenticate:  authenticate,
		ListAuditLogs: listAudit,
	}); err != nil {
		t.Fatalf("register audit list route: %v", err)
	}
	if err := RegisterAdminAuditExportRoutes(router, AdminAuditExportHTTPHandlers{
		Authenticate:    authenticate,
		ExportAuditLogs: exportAudit,
	}); err != nil {
		t.Fatalf("register audit export route: %v", err)
	}

	tests := []struct {
		name     string
		path     string
		wantName string
	}{
		{"static export dispatches to export handler", AdminAuditLogsExportPath, "export-audit"},
		{"list still dispatches to list handler", AdminAuditLogsPath, "list-audit"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			order = order[:0]
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
			if !reflect.DeepEqual(order, []string{"authenticate", test.wantName}) {
				t.Fatalf("middleware/handler order=%v", order)
			}
		})
	}
}

// TestRegisterAdminAuditExportRoutesInjectsAuthenticateAndReadAdapter 验证导出路由仅
// 注册 GET、先经 Authenticate 中间件、经只读适配器（无 step-up 上下文），且查询串原样
// 透传给处理器（由处理器的传输校验负责拒绝任何查询参数）。
func TestRegisterAdminAuditExportRoutesInjectsAuthenticateAndReadAdapter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}
	exportAudit := &adminAuditExportRouteRecorder{name: "export-audit", order: &order}
	if err := RegisterAdminAuditExportRoutes(router, AdminAuditExportHTTPHandlers{
		Authenticate:    authenticate,
		ExportAuditLogs: exportAudit,
	}); err != nil {
		t.Fatalf("register audit export route: %v", err)
	}

	request := httptest.NewRequest(
		http.MethodGet,
		AdminAuditLogsExportPath+"?foo=bar",
		nil,
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	if !reflect.DeepEqual(order, []string{"authenticate", "export-audit"}) {
		t.Fatalf("middleware order=%v", order)
	}
	if exportAudit.rawQuery != "foo=bar" {
		t.Fatalf("query not passed through verbatim: %q", exportAudit.rawQuery)
	}

	// 仅 GET：其它方法不应命中导出处理器。
	beforeCalls := exportAudit.calls
	postResponse := httptest.NewRecorder()
	router.ServeHTTP(
		postResponse,
		httptest.NewRequest(http.MethodPost, AdminAuditLogsExportPath, nil),
	)
	if postResponse.Code != http.StatusNotFound &&
		postResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST unexpectedly accepted: status=%d", postResponse.Code)
	}
	if exportAudit.calls != beforeCalls {
		t.Fatalf("POST reached export handler: calls=%d", exportAudit.calls)
	}
}

func TestRegisterAdminAuditExportRoutesRejectsInvalidComposition(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authenticate := func(context *gin.Context) { context.Next() }
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := AdminAuditExportHTTPHandlers{
		Authenticate:    authenticate,
		ExportAuditLogs: handler,
	}
	var typedNil *adminAuditExportRouteRecorder

	tests := []struct {
		name    string
		prepare func(*AdminAuditExportHTTPHandlers)
	}{
		{
			name:    "nil authenticate",
			prepare: func(value *AdminAuditExportHTTPHandlers) { value.Authenticate = nil },
		},
		{
			name:    "nil export handler",
			prepare: func(value *AdminAuditExportHTTPHandlers) { value.ExportAuditLogs = nil },
		},
		{
			name:    "typed nil export handler",
			prepare: func(value *AdminAuditExportHTTPHandlers) { value.ExportAuditLogs = typedNil },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			handlers := valid
			test.prepare(&handlers)
			err := RegisterAdminAuditExportRoutes(router, handlers)
			if !errors.Is(err, ErrInvalidAdminAuditExportRoutes) {
				t.Fatalf("error=%v", err)
			}
			if routes := router.Routes(); len(routes) != 0 {
				t.Fatalf("invalid composition registered routes: %#v", routes)
			}
		})
	}

	if err := RegisterAdminAuditExportRoutes(nil, valid); !errors.Is(
		err,
		ErrInvalidAdminAuditExportRoutes,
	) {
		t.Fatalf("nil router error=%v", err)
	}
}
