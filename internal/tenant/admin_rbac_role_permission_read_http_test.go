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

// adminRbacRolePermissionTestUUID 是一个既通过 auth.isCanonicalRFCUUID(version 7 /
// variant 0x80)又通过 validCanonicalUUID(小写 hex + dash 定位)的规范 RFC UUID,
// 用于合成 merchant 范围授权与游标 id。
const adminRbacRolePermissionTestUUID = "018f0a1b-2c3d-7e4f-8a9b-0c1d2e3f4a5b"

type adminRbacRolePermissionReaderFake struct {
	page        Page[RbacRolePermission]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRbacRolePermissionReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RbacRolePermission], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

// rbacRolePermissionRepositoryFake 记录服务层派生的 AuthorizationScope 与分页输入,
// 用于验证 setting.read + 平台范围如何流入仓储。
type rbacRolePermissionRepositoryFake struct {
	rows      []rbacRolePermissionRow
	err       error
	calls     int
	gotScope  AuthorizationScope
	gotCursor rbacRolePermissionCursor
	gotLimit  int
}

func (f *rbacRolePermissionRepositoryFake) ListRbacRolePermissions(
	_ context.Context,
	scope AuthorizationScope,
	cursor rbacRolePermissionCursor,
	fetchLimit int,
) ([]rbacRolePermissionRow, error) {
	f.calls++
	f.gotScope = scope
	f.gotCursor = cursor
	f.gotLimit = fetchLimit
	return f.rows, f.err
}

func newAdminRbacRolePermissionReadTestHandler(t *testing.T, reader AdminRbacRolePermissionReader, principals auth.AdminRequestPrincipalProvider) *AdminRbacRolePermissionReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRbacRolePermissionReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rbac role permission read handler: %v", err)
	}
	return handler
}

// adminRbacRolePermissionPlatformAuthorization 授予平台范围的 setting.read。
func adminRbacRolePermissionPlatformAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct platform authorization: %v", err)
	}
	return authorization
}

// adminRbacRolePermissionMerchantAuthorization 授予 merchant 范围的 setting.read——
// RBAC 定义模型是全局平台数据,服务层对 merchant-only 授予须 fail-closed 为 403。
func adminRbacRolePermissionMerchantAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminRbacRolePermissionTestUUID,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct merchant authorization: %v", err)
	}
	return authorization
}

// adminRbacRolePermissionReadSample 返回一条规范样例:一个平台系统角色 SUPER_ADMIN,
// 授予两条权限(所有公共标识刻意非 UUID 形态,以满足 bare-uuid 泄漏断言)。
func adminRbacRolePermissionReadSample() RbacRolePermission {
	return RbacRolePermission{
		RoleCode:        "SUPER_ADMIN",
		RoleName:        "Super Admin",
		ScopeType:       "PLATFORM",
		IsSystem:        true,
		PermissionCount: 2,
		Permissions: []RbacRolePermissionGrant{
			{PermissionCode: "invoice.read", PermissionDescription: "View payment intents, invoices, and allocated transactions"},
			{PermissionCode: "setting.read", PermissionDescription: "View platform system settings"},
		},
		CreatedAt: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段:绝不出现任何内部 UUID(roles.id / permissions.id /
// role_permissions 的 role_id / permission_id),也绝不出现任何用户 -> 角色绑定 / 用户身份
// 字段(user_id / user_role_bindings / username / email)。
func assertRbacRolePermissionResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "role_id", "permission_id",
		"user_id", "user_role_binding", "username", "email",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
	if bucketBareUUIDPattern.MatchString(body) {
		t.Fatalf("response leaked a bare uuid: %s", body)
	}
}

func TestAdminRbacRolePermissionReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminRbacRolePermissionPlatformAuthorization(t)
	nextCursor := encodeRbacRolePermissionCursor("018f0a1b-0000-7000-8000-000000000001")
	reader := &adminRbacRolePermissionReaderFake{page: Page[RbacRolePermission]{
		Items:      []RbacRolePermission{adminRbacRolePermissionReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRbacRolePermissionReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rbac-role-permissions?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRbacRolePermissions(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRbacRolePermissionResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				RoleCode        string `json:"role_code"`
				RoleName        string `json:"role_name"`
				ScopeType       string `json:"scope_type"`
				IsSystem        bool   `json:"is_system"`
				PermissionCount int    `json:"permission_count"`
				Permissions     []struct {
					PermissionCode        string `json:"permission_code"`
					PermissionDescription string `json:"permission_description"`
				} `json:"permissions"`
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
	if item.RoleCode != "SUPER_ADMIN" ||
		item.RoleName != "Super Admin" ||
		item.ScopeType != "PLATFORM" ||
		!item.IsSystem ||
		item.PermissionCount != 2 ||
		len(item.Permissions) != 2 ||
		item.Permissions[0].PermissionCode != "invoice.read" ||
		item.Permissions[1].PermissionCode != "setting.read" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封(403/404/400/503)。
func TestAdminRbacRolePermissionReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRbacRolePermissionReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRbacRolePermissionPlatformAuthorization(t)}}
			handler := newAdminRbacRolePermissionReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rbac-role-permissions", nil)
			recorder := httptest.NewRecorder()
			handler.ListRbacRolePermissions(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝(无路径参数,仅方法一维)。
func TestAdminRbacRolePermissionReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRbacRolePermissionReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRbacRolePermissionPlatformAuthorization(t)}}
	handler := newAdminRbacRolePermissionReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rbac-role-permissions", nil)
	recorder := httptest.NewRecorder()
	handler.ListRbacRolePermissions(recorder, request)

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

// 未知查询参数与非法游标须在服务层之前被拒为 400(RBAC 定义模型只接受 limit / cursor)。
func TestAdminRbacRolePermissionReadHTTPListRejectsBadQueryBeforeService(t *testing.T) {
	for _, query := range []string{
		"role_code=SUPER_ADMIN",
		"scope_type=PLATFORM",
		"foo=bar",
		"cursor=%20notbase64%20",
		"cursor=" + strings.Repeat("A", 129),
		"limit=0",
		"limit=abc",
	} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRbacRolePermissionReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminRbacRolePermissionPlatformAuthorization(t)}}
			handler := newAdminRbacRolePermissionReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rbac-role-permissions?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRbacRolePermissions(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 服务层从平台范围鉴权快照派生 PlatformAllowed 范围,把 limit+1 透传给仓储;
// 范围绝不来自查询参数。
func TestAdminRbacRolePermissionServiceListPlatformScope(t *testing.T) {
	repository := &rbacRolePermissionRepositoryFake{
		rows: []rbacRolePermissionRow{{
			entry:  adminRbacRolePermissionReadSample(),
			cursor: encodeRbacRolePermissionCursor("018f0a1b-0000-7000-8000-000000000009"),
		}},
	}
	service, err := NewAdminRbacRolePermissionService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	page, err := service.List(
		context.Background(),
		adminRbacRolePermissionPlatformAuthorization(t),
		ListOptions{Limit: 25},
	)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if repository.calls != 1 {
		t.Fatalf("repository calls=%d want 1", repository.calls)
	}
	if !repository.gotScope.PlatformAllowed {
		t.Fatalf("platform scope not derived: %#v", repository.gotScope)
	}
	if repository.gotLimit != 26 {
		t.Fatalf("fetch limit=%d want limit+1=26", repository.gotLimit)
	}
	if len(page.Items) != 1 {
		t.Fatalf("page items=%d want 1", len(page.Items))
	}
}

// 仅持 merchant 范围 setting.read 时,RBAC 定义模型是全局平台数据,服务层须 fail-closed
// 为 403,绝不查询仓储(与 store.read merchant-scoped 端点相反)。
func TestAdminRbacRolePermissionServiceListForbidsMerchantScope(t *testing.T) {
	repository := &rbacRolePermissionRepositoryFake{}
	service, err := NewAdminRbacRolePermissionService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	if _, err := service.List(
		context.Background(),
		adminRbacRolePermissionMerchantAuthorization(t),
		ListOptions{Limit: 10},
	); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on merchant-only scope: calls=%d", repository.calls)
	}
}

// 无 setting.read 授权时服务层 fail-closed 为 403,绝不查询仓储。
func TestAdminRbacRolePermissionServiceListForbidsWithoutGrant(t *testing.T) {
	repository := &rbacRolePermissionRepositoryFake{}
	service, err := NewAdminRbacRolePermissionService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization, err := auth.NewAuthorization(nil, nil)
	if err != nil {
		t.Fatalf("construct empty authorization: %v", err)
	}
	if _, err := service.List(context.Background(), authorization, ListOptions{}); err != ErrForbidden {
		t.Fatalf("err=%v want ErrForbidden", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository must not be queried on forbidden: calls=%d", repository.calls)
	}
}

// rbacRolePermissionEmptyRows 是 postgresRows 的空替身:Next() 恒 false,用于观测仓储实际
// 传给 Query 的 SQL 与参数,无需构造真实结果集。
type rbacRolePermissionEmptyRows struct{}

func (rbacRolePermissionEmptyRows) Next() bool          { return false }
func (rbacRolePermissionEmptyRows) Scan(_ ...any) error { return nil }
func (rbacRolePermissionEmptyRows) Err() error          { return nil }
func (rbacRolePermissionEmptyRows) Close()              {}

// 仓储在首页(无游标)把 noCursor(true)、keyset 哨兵与 fetchLimit 原样绑给直读 SQL 的三个
// 占位参数:$1 noCursor(true)、$2 哨兵 id、$3 fetchLimit。
func TestAdminRbacRolePermissionRepositoryFirstPageArgs(t *testing.T) {
	var gotSQL string
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, sql string, args ...any) (postgresRows, error) {
			gotSQL = sql
			gotArgs = append([]any(nil), args...)
			return rbacRolePermissionEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRbacRolePermissionRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	rows, err := repository.ListRbacRolePermissions(context.Background(), scope, rbacRolePermissionCursor{}, 10)
	if err != nil {
		t.Fatalf("ListRbacRolePermissions: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty rows expected, got %d", len(rows))
	}
	if gotSQL != listRbacRolePermissionsSQL {
		t.Fatalf("unexpected SQL passed to Query")
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || !noCursor {
		t.Fatalf("arg $1=%v want true (no cursor)", gotArgs[0])
	}
	if gotArgs[1] != rbacRolePermissionCursorSentinelID {
		t.Fatalf("arg $2=%v want sentinel id", gotArgs[1])
	}
	if gotArgs[2] != 10 {
		t.Fatalf("arg $3=%v want fetchLimit 10", gotArgs[2])
	}
}

// 仓储在有游标时把 noCursor(false) 与游标 id 原样绑给直读 SQL 的占位参数。
func TestAdminRbacRolePermissionRepositoryCursorArgs(t *testing.T) {
	var gotArgs []any
	stub := &postgresQueryerStub{
		query: func(_ context.Context, _ string, args ...any) (postgresRows, error) {
			gotArgs = append([]any(nil), args...)
			return rbacRolePermissionEmptyRows{}, nil
		},
	}
	repository, err := newPostgresRbacRolePermissionRepository(stub)
	if err != nil {
		t.Fatalf("construct repository: %v", err)
	}
	scope := AuthorizationScope{PlatformAllowed: true, trusted: true}
	cursor := rbacRolePermissionCursor{present: true, id: adminRbacRolePermissionTestUUID}
	if _, err := repository.ListRbacRolePermissions(context.Background(), scope, cursor, 5); err != nil {
		t.Fatalf("ListRbacRolePermissions: %v", err)
	}
	if len(gotArgs) != 3 {
		t.Fatalf("arg count=%d want 3: %#v", len(gotArgs), gotArgs)
	}
	if noCursor, ok := gotArgs[0].(bool); !ok || noCursor {
		t.Fatalf("arg $1=%v want false (has cursor)", gotArgs[0])
	}
	if gotArgs[1] != adminRbacRolePermissionTestUUID {
		t.Fatalf("arg $2=%v want cursor id", gotArgs[1])
	}
	if gotArgs[2] != 5 {
		t.Fatalf("arg $3=%v want fetchLimit 5", gotArgs[2])
	}
}

// v54-live 直读契约:SQL 直读三张 RBAC 目录表(net-state 坐实 w2cpay_api 对其持 SELECT),
// 投影限于白名单 jsonb 键(role/permission 的公共 code 与描述),内部 id 仅以 ::text 用作不透明
// 游标——绝不把任何内部 UUID 投进 item,绝不 SELECT 通配符、绝不触及用户绑定 / 用户身份表,
// 也不再经 STAGED 000065 的 definer 函数(live 变体直读表即可,零迁移零新授权)。
func TestAdminRbacRolePermissionReadSQLDirectCuratedNoBindings(t *testing.T) {
	normalized := strings.Join(strings.Fields(listRbacRolePermissionsSQL), " ")

	// 直读三张 RBAC 目录表。
	for _, required := range []string{
		"FROM auth.roles",
		"auth.role_permissions",
		"auth.permissions",
	} {
		if !strings.Contains(normalized, required) {
			t.Fatalf("SQL must read the RBAC catalog table %q directly (v54-live):\n%s", required, listRbacRolePermissionsSQL)
		}
	}
	// 白名单 jsonb 投影键 + 不透明游标列。
	for _, required := range []string{
		"'role_code'",
		"'permission_code'",
		"role_row.id::text AS cursor_id",
	} {
		if !strings.Contains(normalized, required) {
			t.Fatalf("SQL missing curated projection element %q:\n%s", required, listRbacRolePermissionsSQL)
		}
	}
	// 绝不:通配、用户绑定 / 用户身份、把内部链接 UUID 投成 jsonb 键、或回落到 definer 函数。
	for _, forbidden := range []string{
		"SELECT *",
		"user_role_bindings",
		"auth.users",
		"'role_id'",
		"'permission_id'",
		"admin_list_rbac_role_permissions_v1",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("SQL must not reference %q (wildcard / binding leak / internal-UUID projection / definer fallback):\n%s", forbidden, listRbacRolePermissionsSQL)
		}
	}
}

// validRbacRolePermission 接受规范样例(含空权限数组的角色),拒绝越界 / 非法枚举 /
// count 与数组长度不一致 / 权限 code 越界 / 强制时间戳零值。
func TestValidRbacRolePermission(t *testing.T) {
	if !validRbacRolePermission(adminRbacRolePermissionReadSample()) {
		t.Fatalf("valid sample rejected")
	}
	// 一个无任何授予的角色:空数组 + count 0,合法。
	empty := adminRbacRolePermissionReadSample()
	empty.RoleCode = "MERCHANT_VIEWER"
	empty.ScopeType = "MERCHANT"
	empty.IsSystem = true
	empty.PermissionCount = 0
	empty.Permissions = []RbacRolePermissionGrant{}
	if !validRbacRolePermission(empty) {
		t.Fatalf("valid empty-permission role rejected")
	}
	// 描述为空串合法(varchar(255) DEFAULT '')。
	emptyDesc := adminRbacRolePermissionReadSample()
	emptyDesc.PermissionCount = 1
	emptyDesc.Permissions = []RbacRolePermissionGrant{{PermissionCode: "audit.read", PermissionDescription: ""}}
	if !validRbacRolePermission(emptyDesc) {
		t.Fatalf("valid empty-description grant rejected")
	}

	mutate := func(f func(*RbacRolePermission)) RbacRolePermission {
		item := adminRbacRolePermissionReadSample()
		f(&item)
		return item
	}
	zero := time.Time{}
	invalid := map[string]RbacRolePermission{
		"empty role code":    mutate(func(p *RbacRolePermission) { p.RoleCode = "" }),
		"role code too long": mutate(func(p *RbacRolePermission) { p.RoleCode = strings.Repeat("x", 65) }),
		"empty role name":    mutate(func(p *RbacRolePermission) { p.RoleName = "" }),
		"role name too long": mutate(func(p *RbacRolePermission) { p.RoleName = strings.Repeat("x", 101) }),
		"unknown scope type": mutate(func(p *RbacRolePermission) { p.ScopeType = "GLOBAL" }),
		"count mismatch high": mutate(func(p *RbacRolePermission) { p.PermissionCount = 3 }),
		"count negative":      mutate(func(p *RbacRolePermission) { p.PermissionCount = -1 }),
		"empty permission code": mutate(func(p *RbacRolePermission) {
			p.PermissionCount = 1
			p.Permissions = []RbacRolePermissionGrant{{PermissionCode: "", PermissionDescription: "x"}}
		}),
		"permission code too long": mutate(func(p *RbacRolePermission) {
			p.PermissionCount = 1
			p.Permissions = []RbacRolePermissionGrant{{PermissionCode: strings.Repeat("x", 97), PermissionDescription: "x"}}
		}),
		"permission desc too long": mutate(func(p *RbacRolePermission) {
			p.PermissionCount = 1
			p.Permissions = []RbacRolePermissionGrant{{PermissionCode: "audit.read", PermissionDescription: strings.Repeat("x", 256)}}
		}),
		"zero created at": mutate(func(p *RbacRolePermission) { p.CreatedAt = zero }),
		"zero updated at": mutate(func(p *RbacRolePermission) { p.UpdatedAt = zero }),
	}
	for name, item := range invalid {
		if validRbacRolePermission(item) {
			t.Fatalf("invalid rbac role permission accepted (%s): %#v", name, item)
		}
	}
}
