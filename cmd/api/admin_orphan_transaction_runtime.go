package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
)

var ErrInvalidAdminOrphanTransactionRuntime = errors.New(
	"invalid administrator orphan transaction runtime",
)

type adminOrphanTransactionRuntime struct {
	handlers AdminOrphanTransactionHTTPHandlers
}

// newAdminOrphanTransactionRuntime 组装只读全局孤儿链上交易台账端点:Postgres 仓储
// (经 SECURITY DEFINER 函数,不直读原始表)→ 服务(setting.read 权限范围 + 平台
// 范围断言)→ 只读 HTTP 处理器,使用与其它管理端读接口一致的主体解析器与操作超时。
//
// **传入 app 池(w2cpay_api),而非只读池**。读经 app 池调用 SECURITY DEFINER 函数
// chain.admin_list_orphan_transactions_v1(migrations/000067)完成,该函数内的角色校验要求
// session_user 须为 w2cpay_api 成员、对 w2cpay_api 授 EXECUTE、对 w2cpay_readonly 被 REVOKE。
// app 池对 schema chain 早已持有 USAGE(000004:16)。这与 quote / observation /
// reconciliation-finding / webhook-delivery 既定的 "app 池调 definer 函数" 池范式一致。
//
// **诚实说明**:与 000062 等不同,w2cpay_api 本就持有 chain.blockchain_transactions 的直接
// SELECT(000004:48),故此 definer 不构成权限边界,而是 curation 与一致性收口(读路径只调
// 这一个函数,由它排除 raw_payload / 规范化地址 / 内部 UUID)。
//
// **全局范围**:孤儿交易(match_status='UNMATCHED')无发票 → 无商户,SQL 内不可能施加租户
// 谓词。它是仅限平台管理员的取证面,唯一授权闸是服务层的平台范围断言。
//
// **STAGED 能力**:migrations/000067 只能在不可逆的 000055-000057 cutover 之后、且
// ReleaseSchemaMax 抬过 54 之后才可 apply。故本 runtime 只在
// W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED 显式开启时才构造并注册路由(默认关、fail-closed,
// 对镜 checkout / invoice-cancel / rate-observation / quote-candidate /
// reconciliation-finding / webhook-delivery 门):函数不存在时开启会 42883/42501,默认关可保
// API 启动永不被其阻塞。它不新增迁移以外的数据依赖、复用已种子的 setting.read(不新增 RBAC)。
func newAdminOrphanTransactionRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	operationTimeout time.Duration,
) (*adminOrphanTransactionRuntime, error) {
	if pool == nil || authenticate == nil || operationTimeout <= 0 {
		return nil, ErrInvalidAdminOrphanTransactionRuntime
	}
	repository, err := tenant.NewPostgresOrphanTransactionRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminOrphanTransactionRuntime,
			err,
		)
	}
	service, err := tenant.NewAdminOrphanTransactionService(repository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminOrphanTransactionRuntime,
			err,
		)
	}
	handler, err := tenant.NewAdminOrphanTransactionReadHTTPHandler(
		service,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{OperationTimeout: operationTimeout},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminOrphanTransactionRuntime,
			err,
		)
	}
	return &adminOrphanTransactionRuntime{
		handlers: AdminOrphanTransactionHTTPHandlers{
			Authenticate:           authenticate,
			ListOrphanTransactions: http.HandlerFunc(handler.ListOrphanTransactions),
		},
	}, nil
}
