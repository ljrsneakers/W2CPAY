package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// 只读 store→wallet 绑定（收款钱包挂载到门店）复用与只读钱包完全一致的权限：
// wallet.read（RBAC 种子已播种 "wallet.read"：“View public wallet addresses,
// assignments, and health”，assignments 即本资源）。因此本能力无需新增任何
// 权限或迁移。绑定是 merchant 归属资源：wallet.store_wallets 无 merchant_id 列，
// 经 store_id → merchant.stores.merchant_id 派生 merchant 范围。
//
// permissionWalletRead 常量定义于 admin_wallet_read.go，本文件直接复用。

// StoreWallet 仅包含面向管理员的公共、非密绑定观测字段：绑定归属的门店公开
// 引用（store_no）、被挂载钱包的链上公开观测（network / asset / address）、绑定
// 状态与创建时间。所有内部数据库标识（store_id / wallet_id / merchant_id）一律
// 被排除在本传输模型之外——类型定义本身即白名单，仓储层也从不 SELECT 这些列，
// 双重保证不泄露。收款地址（address）本身是链上公开性质，可安全投影。
//
// 说明：wallet.store_wallets 的主键为 (store_id, wallet_id)（均为内部 UUID），
// 无任何公开单列业务键。故绑定在 merchant 作用域内以 (store_no, wallet_id) 的
// keyset 不透明令牌分页：store_no 为门店公开引用（同一 merchant 下唯一），
// wallet_id 为 wallet.wallets 内部主键 uuid（仅活在游标内部、绝不作为响应字段
// 暴露），见 encodeStoreWalletCursor。merchant_no 作为父级公开引用随附返回
// （与 Store / Wallet 一致）。store_wallets 表仅有 created_at（无 updated_at）。
type StoreWallet struct {
	MerchantNo string    `json:"merchant_no"`
	StoreNo    string    `json:"store_no"`
	Network    string    `json:"network"`
	Asset      string    `json:"asset"`
	Address    string    `json:"address"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// storeWalletCursor 是绑定列表的稳定 keyset 游标位置，由 (storeNo, walletID)
// 组成。wallet.store_wallets 无任何非 UUID 的公开单列唯一键（主键为
// (store_id, wallet_id)，均含内部 UUID）；store_no 在同一 merchant 下唯一
// （merchant.stores 唯一约束 (merchant_id, store_no)），映射到唯一 store，其下
// wallet_id 作为绑定主键唯一，故 (store_no, wallet_id) 在单个 merchant 内构成
// 确定性全序。walletID 仅作为游标的内部字段存在，绝不作为响应字段暴露。
// present 为 false 表示“从最前一条开始”（首页）。
type storeWalletCursor struct {
	present  bool
	storeNo  string
	walletID string
}

// storeWalletRow 把一条只读绑定投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 StoreWallet 保持纯白名单（不含任何内部 id 字段）。
type storeWalletRow struct {
	entry  StoreWallet
	cursor string
}

// StoreWalletRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。方法为只读 SELECT，且绑定按其
// 归属 merchant 作用域（经 store_id → merchant.stores.merchant_id 派生）过滤。
type StoreWalletRepository interface {
	ListStoreWallets(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		cursor storeWalletCursor,
		fetchLimit int,
	) ([]storeWalletRow, error)
}

// AdminStoreWalletReader 是绑定只读 HTTP 处理器所依赖的窄边界。
type AdminStoreWalletReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		merchantNo string,
		options ListOptions,
	) (Page[StoreWallet], error)
}

// AdminStoreWalletService 从 Authorization 中精确提取一个 wallet.read 权限范围，
// 只把已授权的只读请求委派给 StoreWalletRepository。调用方自行拥有 context
// 截止时间；本服务从不新建或延长它。
type AdminStoreWalletService struct {
	repository StoreWalletRepository
}

func NewAdminStoreWalletService(
	repository StoreWalletRepository,
) (*AdminStoreWalletService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminStoreWalletService{repository: repository}, nil
}

// List 在 wallet.read 授权范围内、指定 merchant 之下按 keyset 游标分页列出
// store→wallet 绑定，按 (store_no, wallet_id) 升序（ORDER BY store_no, wallet_id）。
// 游标为 (store_no, wallet_id) 组合编码而成的不透明令牌：wallet.store_wallets 无
// 非 UUID 公开单列唯一键，以 store_no 单列不足以稳定分页（同一 store 下可挂载
// 多个钱包），故以内部 wallet_id 作为 tiebreak，但 wallet_id 仅活在游标内部、
// 绝不作为响应字段暴露。
func (service *AdminStoreWalletService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	options ListOptions,
) (Page[StoreWallet], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[StoreWallet]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[StoreWallet]{}, err
	}
	if !validateMerchantNo(merchantNo) {
		return Page[StoreWallet]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validStoreWalletCursor)
	if err != nil {
		return Page[StoreWallet]{}, err
	}
	cursor, err := decodeStoreWalletCursorOptional(options.After)
	if err != nil {
		return Page[StoreWallet]{}, err
	}
	scope, err := permissionScope(authorization, permissionWalletRead)
	if err != nil {
		return Page[StoreWallet]{}, err
	}
	rows, err := service.repository.ListStoreWallets(
		ctx,
		scope,
		merchantNo,
		cursor,
		limit+1,
	)
	if err != nil {
		return Page[StoreWallet]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validStoreWallet(row.entry) {
			return Page[StoreWallet]{}, ErrUnavailable
		}
	}
	return storeWalletPage(rows, limit), nil
}

func storeWalletPage(rows []storeWalletRow, limit int) Page[StoreWallet] {
	page := Page[StoreWallet]{
		Items: make([]StoreWallet, 0, min(len(rows), limit)),
	}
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

// encodeStoreWalletCursor 把最后一条返回行的 keyset 位置 (store_no, wallet_id)
// 编码为 base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非
// 保密边界：base64url 可逆，客户端解码即可还原其中的 (store_no, wallet_id)，故
// 客户端必须把它当作不透明串处理，不得据此推断或复用任何资源身份。在游标中内嵌
// 该 keyset wallet_id 属于标准 keyset 分页实践——本端点刻意不提供任何按 wallet_id
// 寻址的接口；store_no 本已作为公开字段返回，故编码此 (store_no, wallet_id) 位置
// 不引入任何新的可寻址性或身份暴露面。store_no 经 validateStoreNo 保证不含 "."，
// wallet_id 为规范 UUID（不含 "."），故以第一个 "." 分隔无歧义，round-trip 精确。
func encodeStoreWalletCursor(storeNo string, walletID string) string {
	raw := storeNo + "." + walletID
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeStoreWalletCursorOptional 允许空游标（present=false，表示从最前一条开始）。
func decodeStoreWalletCursorOptional(token string) (storeWalletCursor, error) {
	if token == "" {
		return storeWalletCursor{}, nil
	}
	return decodeStoreWalletCursor(token)
}

// decodeStoreWalletCursor 解析并严格校验不透明游标令牌，还原 (store_no, wallet_id)。
// 任何形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeStoreWalletCursor(token string) (storeWalletCursor, error) {
	if token == "" || len(token) > 192 {
		return storeWalletCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return storeWalletCursor{}, ErrInvalidRequest
	}
	raw := string(decoded)
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot >= len(raw)-1 {
		return storeWalletCursor{}, ErrInvalidRequest
	}
	storeNoPart, walletIDPart := raw[:dot], raw[dot+1:]
	if !validateStoreNo(storeNoPart) {
		return storeWalletCursor{}, ErrInvalidRequest
	}
	if !validCanonicalUUID(walletIDPart) {
		return storeWalletCursor{}, ErrInvalidRequest
	}
	return storeWalletCursor{
		present:  true,
		storeNo:  storeNoPart,
		walletID: walletIDPart,
	}, nil
}

// validStoreWalletCursor 是 normalizeListOptions 使用的游标格式校验器。
func validStoreWalletCursor(value string) bool {
	_, err := decodeStoreWalletCursor(value)
	return err == nil
}

// validStoreWallet 仅断言由数据库 CHECK / 类型约束背书的不变量，避免对合法但
// 少见的数据误判为 503。status 有 CHECK 枚举背书（ACTIVE / DISABLED）；network /
// asset 有 varchar(20) 长度约束；address 对齐 wallet.wallets.address varchar(96)。
// store_wallets 仅有 created_at（无 updated_at），故仅断言其非零。
func validStoreWallet(item StoreWallet) bool {
	return validateMerchantNo(item.MerchantNo) &&
		validateStoreNo(item.StoreNo) &&
		validBoundedText(item.Network, 1, 20) &&
		validBoundedText(item.Asset, 1, 20) &&
		validateWalletAddress(item.Address) &&
		validStatus(item.Status, "ACTIVE", "DISABLED") &&
		!item.CreatedAt.IsZero()
}

var _ AdminStoreWalletReader = (*AdminStoreWalletService)(nil)
