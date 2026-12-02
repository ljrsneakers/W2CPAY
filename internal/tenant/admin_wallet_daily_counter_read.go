package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读钱包每日计数器（按业务日的预留 / 已确认到账原子金额与发票计数，供每日限额
// 准入判定）观测复用 wallet.read 权限：计数器是钱包的子资源，能读钱包即能读其每日
// 计数器历史，无需新增任何权限或迁移（见 migrations/000005_rbac_seed 中的
// 'wallet.read'）。

// WalletDailyCounter 仅包含面向管理员的公共、非密每日计数器字段：业务日、时区快照、
// 预留与已确认到账的原子金额（numeric(78,0)，以十进制文本原样返回以保精度）、发票
// 计数、乐观锁版本与更新时间。所有内部数据库标识（wallet_id）一律被排除在本传输
// 模型之外。
//
// 与 Wallet / WalletComplianceCheck 一致：类型定义本身即白名单——结构体根本不含
// 任何敏感字段，仓储层也从不 SELECT 这些列，双重保证不泄露。business_date 为业务
// 公开性质（父钱包主键的一部分），可安全投影并用作分页游标。
//
// 金额列（reserved_amount_atomic / confirmed_received_amount_atomic）一律以数据库
// numeric(78,0) 的十进制文本原样返回（SQL 中 ::text 转换），避免任何浮点或整型
// 精度损失。
type WalletDailyCounter struct {
	BusinessDate                  string    `json:"business_date"`
	TimezoneSnapshot              string    `json:"timezone_snapshot"`
	ReservedAmountAtomic          string    `json:"reserved_amount_atomic"`
	ConfirmedReceivedAmountAtomic string    `json:"confirmed_received_amount_atomic"`
	InvoiceCount                  int64     `json:"invoice_count"`
	Version                       int64     `json:"version"`
	UpdatedAt                     time.Time `json:"updated_at"`
}

// walletDailyCounterCursor 是每日计数器历史列表的稳定 keyset 游标位置。
// wallet.wallet_daily_counters 的主键为 (wallet_id, business_date)，故在单个已解析
// 钱包之内 business_date 单列即唯一、构成确定性全序，单列即足以稳定分页。台账天然
// 按时间倒序观测，故 keyset 降序（最新业务日优先）。present 为 false 表示“从最新
// 一条开始”（首页）。
type walletDailyCounterCursor struct {
	present bool
	date    string
}

// walletDailyCounterRow 把一条只读每日计数器投影与其不透明游标令牌配对，仅在包内
// 流转。借此使 WalletDailyCounter 保持纯白名单（不把游标位置混入传输模型）。
type walletDailyCounterRow struct {
	entry  WalletDailyCounter
	cursor string
}

// WalletDailyCounterRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且每日计数器按其
// 父钱包所归属 merchant 作用域过滤（wallet_id → wallet.wallets.merchant_id）。
type WalletDailyCounterRepository interface {
	ListDailyCounters(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		address string,
		cursor walletDailyCounterCursor,
		fetchLimit int,
	) ([]walletDailyCounterRow, error)
}

// AdminWalletDailyCounterReader 是每日计数器历史只读 HTTP 处理器所依赖的窄边界。
type AdminWalletDailyCounterReader interface {
	ListDailyCounters(
		ctx context.Context,
		authorization *auth.Authorization,
		merchantNo string,
		address string,
		options ListOptions,
	) (Page[WalletDailyCounter], error)
}

// AdminWalletDailyCounterService 从 Authorization 中精确提取一个 wallet.read 权限
// 范围，只把已授权的只读请求委派给 WalletDailyCounterRepository。调用方自行拥有
// context 截止时间；本服务从不新建或延长它。
type AdminWalletDailyCounterService struct {
	repository WalletDailyCounterRepository
}

func NewAdminWalletDailyCounterService(
	repository WalletDailyCounterRepository,
) (*AdminWalletDailyCounterService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminWalletDailyCounterService{repository: repository}, nil
}

// ListDailyCounters 在 wallet.read 授权范围内、指定父钱包（merchant_no + address）
// 之下按 keyset 游标分页列出每日计数器历史，按 business_date 降序（最新业务日优先）。
// 钱包存在但零计数器 → 空列表 200；钱包不存在 / 越权 / 地址歧义 → 404（由仓储层
// resolved CTE + LEFT JOIN 父存在判别，杜绝跨租户枚举）。
func (service *AdminWalletDailyCounterService) ListDailyCounters(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	address string,
	options ListOptions,
) (Page[WalletDailyCounter], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[WalletDailyCounter]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[WalletDailyCounter]{}, err
	}
	if !validateMerchantNo(merchantNo) || !validateWalletAddress(address) {
		return Page[WalletDailyCounter]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validWalletDailyCounterCursor)
	if err != nil {
		return Page[WalletDailyCounter]{}, err
	}
	cursor, err := decodeWalletDailyCounterCursorOptional(options.After)
	if err != nil {
		return Page[WalletDailyCounter]{}, err
	}
	scope, err := permissionScope(authorization, permissionWalletRead)
	if err != nil {
		return Page[WalletDailyCounter]{}, err
	}
	rows, err := service.repository.ListDailyCounters(
		ctx,
		scope,
		merchantNo,
		address,
		cursor,
		limit+1,
	)
	if err != nil {
		return Page[WalletDailyCounter]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validWalletDailyCounter(row.entry) {
			return Page[WalletDailyCounter]{}, ErrUnavailable
		}
	}
	return walletDailyCounterPage(rows, limit), nil
}

func walletDailyCounterPage(rows []walletDailyCounterRow, limit int) Page[WalletDailyCounter] {
	page := Page[WalletDailyCounter]{Items: make([]WalletDailyCounter, 0, min(len(rows), limit))}
	for index, row := range rows {
		if index == limit {
			break
		}
		page.Items = append(page.Items, row.entry)
	}
	if len(rows) > limit && len(page.Items) > 0 {
		page.NextCursor = rows[limit-1].cursor
	}
	return page
}

// encodeWalletDailyCounterCursor 把最后一条返回行的 keyset 位置（business_date）编码
// 为 base64url 不透明分页令牌。它是分页位置而非保密边界：base64url 可逆，客户端必须
// 把它当作不透明串处理，不得据此推断或复用任何资源身份。business_date 本已作为公共
// 字段返回（父钱包主键的一部分），故编码此位置不引入任何新的可寻址性或身份暴露面；
// 采用不透明令牌以与既有只读端点游标风格一致。
func encodeWalletDailyCounterCursor(date string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(date))
}

// decodeWalletDailyCounterCursorOptional 允许空游标（present=false，表示从最新一条
// 开始）。
func decodeWalletDailyCounterCursorOptional(token string) (walletDailyCounterCursor, error) {
	if token == "" {
		return walletDailyCounterCursor{}, nil
	}
	return decodeWalletDailyCounterCursor(token)
}

// decodeWalletDailyCounterCursor 解析并严格校验不透明游标令牌，还原 business_date。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeWalletDailyCounterCursor(token string) (walletDailyCounterCursor, error) {
	if token == "" || len(token) > 64 {
		return walletDailyCounterCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return walletDailyCounterCursor{}, ErrInvalidRequest
	}
	date := string(decoded)
	if !validBusinessDate(date) {
		return walletDailyCounterCursor{}, ErrInvalidRequest
	}
	return walletDailyCounterCursor{present: true, date: date}, nil
}

// validWalletDailyCounterCursor 是 normalizeListOptions 使用的游标格式校验器。
func validWalletDailyCounterCursor(value string) bool {
	_, err := decodeWalletDailyCounterCursor(value)
	return err == nil
}

// validBusinessDate 校验业务日的规范 ISO-8601 date-only 形态（严格 YYYY-MM-DD）。
// 长度锁定为 10 以拒绝非零填充变体（如 "2026-1-2"），再经 time.Parse 的日历有效性
// 与 round-trip 一致性双重校验（拒绝 "2026-13-40" 一类越界日期）。这既覆盖
// wallet.wallet_daily_counters.business_date（date 列），又保证可安全用作稳定游标。
func validBusinessDate(value string) bool {
	if len(value) != 10 {
		return false
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return false
	}
	return parsed.Format("2006-01-02") == value
}

// validWalletDailyCounter 仅断言由数据库 CHECK 约束背书或形态可确定的不变量，避免对
// 合法但少见的数据误判为 503。timezone_snapshot 有 char_length BETWEEN 1 AND 64 的
// CHECK 背书；两项原子金额有 >= 0 的 CHECK 背书、仅做 numeric::text 的格式校验
// （validAmountText，numeric(78,0) 无小数点、纯数字，长度 <= 78 < 80）；invoice_count
// 有 >= 0 的 CHECK 背书；version 有 >= 1 的 CHECK 背书。business_date 须为规范
// date-only，updated_at（NOT NULL）须非零。
func validWalletDailyCounter(item WalletDailyCounter) bool {
	if !validBusinessDate(item.BusinessDate) ||
		!validBoundedText(item.TimezoneSnapshot, 1, 64) ||
		!validAmountText(item.ReservedAmountAtomic) ||
		!validAmountText(item.ConfirmedReceivedAmountAtomic) ||
		item.InvoiceCount < 0 ||
		item.Version < 1 ||
		item.UpdatedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminWalletDailyCounterReader = (*AdminWalletDailyCounterService)(nil)
