package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
)

type adminManualReviewExportRouteRecorder struct {
	name       string
	order      *[]string
	calls      int
	caseNo     string
	rawQuery   string
	method     string
	statusCode int
}

func (handler *adminManualReviewExportRouteRecorder) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	*handler.order = append(*handler.order, handler.name)
	handler.calls++
	handler.caseNo = request.PathValue("case_no")
	handler.rawQuery = request.URL.RawQuery
	handler.method = request.Method
	code := handler.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	writer.WriteHeader(code)
}

// TestRegisterAdminManualReviewExportRoutesCoexistsWithCaseDetailRoute 是本端点的关键
// 保护：/api/admin/v1/manual-review-cases/export（静态）与
// /api/admin/v1/manual-review-cases/:case_no（命名参数）处于同一路由树位置。gin/httprouter
// 允许静态段与命名参数作为兄弟共存，但路由冲突在【注册期】panic（非请求期），普通处理器
// 单测捕获不到。此测试在同一真实 gin engine 上同时注册两者，断言注册不 panic，且随后两条
// 路径各自分派到正确处理器（静态 export 优先、其余落到 :case_no 详情）。
func TestRegisterAdminManualReviewExportRoutesCoexistsWithCaseDetailRoute(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}

	listCases := &adminManualReviewExportRouteRecorder{
		name:  "list-cases",
		order: &order,
	}
	getCase := &adminManualReviewExportRouteRecorder{
		name:  "get-case",
		order: &order,
	}
	exportCases := &adminManualReviewExportRouteRecorder{
		name:  "export-cases",
		order: &order,
	}

	// 先注册携带 :case_no 命名参数的详情路由族，再注册静态 /export——即最容易触发注册期
	// 树冲突 panic 的顺序（param 子节点先占位，随后加入静态兄弟）。若 gin 版本或路径设计
	// 回退到不支持共存，本行会 panic 使测试失败。
	if err := RegisterAdminManualReviewRoutes(router, AdminManualReviewHTTPHandlers{
		Authenticate: authenticate,
		List:         listCases,
		Get:          getCase,
	}); err != nil {
		t.Fatalf("register manual review detail routes: %v", err)
	}
	if err := RegisterAdminManualReviewExportRoutes(
		router,
		AdminManualReviewExportHTTPHandlers{
			Authenticate:            authenticate,
			ExportManualReviewCases: exportCases,
		},
	); err != nil {
		t.Fatalf("register manual review export route: %v", err)
	}

	tests := []struct {
		name       string
		path       string
		wantName   string
		wantParam  string
		wantRecord *adminManualReviewExportRouteRecorder
	}{
		{
			name:       "static export wins over param sibling",
			path:       AdminManualReviewCasesExportPath,
			wantName:   "export-cases",
			wantParam:  "",
			wantRecord: exportCases,
		},
		{
			name:       "detail still routes to param handler",
			path:       "/api/admin/v1/manual-review-cases/case_0123456789abcdef0123456789abcdef",
			wantName:   "get-case",
			wantParam:  "case_0123456789abcdef0123456789abcdef",
			wantRecord: getCase,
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
			if got := test.wantRecord.caseNo; got != test.wantParam {
				t.Fatalf("PathValue(case_no)=%q; want %q", got, test.wantParam)
			}
		})
	}
}

// TestRegisterAdminManualReviewExportRoutesInjectsAuthenticateAndReadAdapter 验证导出
// 路由仅注册 GET、先经 Authenticate 中间件、经只读适配器（不注入路径参数、无 step-up
// 上下文），且查询参数原样透传（服务端过滤在处理器内解析）。
func TestRegisterAdminManualReviewExportRoutesInjectsAuthenticateAndReadAdapter(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	order := make([]string, 0, 2)
	authenticate := func(context *gin.Context) {
		order = append(order, "authenticate")
		context.Next()
	}
	exportCases := &adminManualReviewExportRouteRecorder{
		name:  "export-cases",
		order: &order,
	}
	if err := RegisterAdminManualReviewExportRoutes(
		router,
		AdminManualReviewExportHTTPHandlers{
			Authenticate:            authenticate,
			ExportManualReviewCases: exportCases,
		},
	); err != nil {
		t.Fatalf("register manual review export route: %v", err)
	}

	request := httptest.NewRequest(
		http.MethodGet,
		AdminManualReviewCasesExportPath+"?status=OPEN&pending_chain_work=true",
		nil,
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
	if !reflect.DeepEqual(order, []string{"authenticate", "export-cases"}) {
		t.Fatalf("middleware order=%v", order)
	}
	if exportCases.caseNo != "" {
		t.Fatalf(
			"read adapter unexpectedly injected path parameter: %q",
			exportCases.caseNo,
		)
	}
	if exportCases.rawQuery != "status=OPEN&pending_chain_work=true" {
		t.Fatalf("query not passed through verbatim: %q", exportCases.rawQuery)
	}

	// 仅 GET：其它方法不应命中导出处理器。
	beforeCalls := exportCases.calls
	postResponse := httptest.NewRecorder()
	router.ServeHTTP(
		postResponse,
		httptest.NewRequest(http.MethodPost, AdminManualReviewCasesExportPath, nil),
	)
	if postResponse.Code != http.StatusNotFound &&
		postResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST unexpectedly accepted: status=%d", postResponse.Code)
	}
	if exportCases.calls != beforeCalls {
		t.Fatalf("POST reached export handler: calls=%d", exportCases.calls)
	}
}

func TestRegisterAdminManualReviewExportRoutesRejectsInvalidComposition(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	authenticate := func(context *gin.Context) { context.Next() }
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := AdminManualReviewExportHTTPHandlers{
		Authenticate:            authenticate,
		ExportManualReviewCases: handler,
	}
	var typedNil *adminManualReviewExportRouteRecorder

	tests := []struct {
		name    string
		prepare func(*AdminManualReviewExportHTTPHandlers)
	}{
		{
			name: "nil authenticate",
			prepare: func(value *AdminManualReviewExportHTTPHandlers) {
				value.Authenticate = nil
			},
		},
		{
			name: "nil export handler",
			prepare: func(value *AdminManualReviewExportHTTPHandlers) {
				value.ExportManualReviewCases = nil
			},
		},
		{
			name: "typed nil export handler",
			prepare: func(value *AdminManualReviewExportHTTPHandlers) {
				value.ExportManualReviewCases = typedNil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			handlers := valid
			test.prepare(&handlers)
			err := RegisterAdminManualReviewExportRoutes(router, handlers)
			if !errors.Is(err, ErrInvalidAdminManualReviewExportRoutes) {
				t.Fatalf("error=%v", err)
			}
			if routes := router.Routes(); len(routes) != 0 {
				t.Fatalf("invalid composition registered routes: %#v", routes)
			}
		})
	}

	if err := RegisterAdminManualReviewExportRoutes(nil, valid); !errors.Is(
		err,
		ErrInvalidAdminManualReviewExportRoutes,
	) {
		t.Fatalf("nil router error=%v", err)
	}
}
