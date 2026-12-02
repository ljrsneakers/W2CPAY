package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// AmountAllocationBucket 仅包含面向管理员的公共、非密"每店铺·每钱包·每结算资产·
// 每名义基础金额"的唯一金额后缀分配桶容量占用字段。它是排障视角的只读观测：披露某
// 一分配桶的后缀窗口（min/max/step）、理论容量、软/硬准入上限、当前活跃预留计数、
// 游标进度与版本，以便定位"后缀桶耗尽 → 新发票拿不到唯一金额 → 收款失败"类故障
// （active_reservation_count 逼近 theoretical_capacity / hard_limit）。
//
// 内部数据库标识一律被排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 形式取出用于构造不透明游标，绝不进入响应）、
//     store_id（改以关联的公共 store_no 暴露）、wallet_id（改以关联钱包的公共
//     链上地址暴露）、chain_asset_id（改以关联链上资产的公共 network + asset_code
//     暴露）。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。store_no 经 INNER JOIN merchant.stores 暴露，
// wallet 地址经 INNER JOIN wallet.wallets 暴露，network / asset_code 经 INNER JOIN
// chain.chain_assets 暴露（store_id / wallet_id / chain_asset_id 均为 NOT NULL FK，
// ON DELETE RESTRICT，故三处关联必命中）。全部金额为 numeric(78,0)，一律以数据库
// numeric 的十进制文本原样返回（SQL 中 ::text 转换），避免精度损失。
type AmountAllocationBucket struct {
	StoreNo                string    `json:"store_no"`
	WalletAddress          string    `json:"wallet_address"`
	Network                string    `json:"network"`
	AssetCode              string    `json:"asset_code"`
	BaseAmountAtomic       string    `json:"base_amount_atomic"`
	SuffixConfigVersion    int64     `json:"suffix_config_version"`
	SuffixMinAtomic        string    `json:"suffix_min_atomic"`
	SuffixMaxAtomic        string    `json:"suffix_max_atomic"`
	SuffixStepAtomic       string    `json:"suffix_step_atomic"`
	TheoreticalCapacity    int32     `json:"theoretical_capacity"`
	SoftLimit              int32     `json:"soft_limit"`
	HardLimit              int32     `json:"hard_limit"`
	ActiveReservationCount int32     `json:"active_reservation_count"`
	NextCursor             int32     `json:"next_cursor"`
	Version                int64     `json:"version"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// amountAllocationBucketCursor 是分配桶列表的稳定 keyset 游标位置，由内部 id
// （uuid_v7，时间单调、唯一）构成。桶的唯一自然键是复合五元组 (store_id, wallet_id,
// chain_asset_id, base_amount_atomic, suffix_config_version)，其中含多个内部 UUID——把
// 该五元组编入游标令牌会泄露内部标识且长度不定。故本端点改用内部 id 作为单列 keyset
// （照 chain-assets / audit / amount-suffix-policy 端点以内部 id 作单列全序的同一实践）：
// id 仅活在不透明游标内部，绝不作为响应字段暴露。present 为 false 表示"从第一条开始"。
type amountAllocationBucketCursor struct {
	present bool
	id      string
}

// amountAllocationBucketRow 把一条只读分配桶投影与其不透明游标令牌配对，仅在包内
// 流转。借此使 AmountAllocationBucket 保持纯白名单（不含任何内部 id 字段）。
type amountAllocationBucketRow struct {
	entry  AmountAllocationBucket
	cursor string
}

// AmountAllocationBucketRepository 在每一条 PostgreSQL 语句内部施加 AuthorizationScope，
// 绝不先加载未受范围约束的资源再在应用层过滤。分配桶是店铺（商户）维度资源，故 scope
// 同时承载 Platform 标志与授权 merchant UUID 集合，SQL 内施加 merchant 范围谓词。
// 方法为只读 SELECT。
type AmountAllocationBucketRepository interface {
	ListAmountAllocationBuckets(
		ctx context.Context,
		scope AuthorizationScope,
		cursor amountAllocationBucketCursor,
		fetchLimit int,
	) ([]amountAllocationBucketRow, error)
}

// AdminAmountAllocationBucketReader 是分配桶只读 HTTP 处理器所依赖的窄边界。
type AdminAmountAllocationBucketReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[AmountAllocationBucket], error)
}

// AdminAmountAllocationBucketService 从 Authorization 中精确提取一个 store.read 权限
// 范围（商户维度：既可能是平台范围，也可能是若干 merchant 范围），只把已授权的
// 只读请求委派给 AmountAllocationBucketRepository。调用方自行拥有 context 截止时间；
// 本服务从不新建或延长它。
type AdminAmountAllocationBucketService struct {
	repository AmountAllocationBucketRepository
}

func NewAdminAmountAllocationBucketService(
	repository AmountAllocationBucketRepository,
) (*AdminAmountAllocationBucketService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminAmountAllocationBucketService{repository: repository}, nil
}

// List 在 store.read 授权范围内按 keyset 游标（内部 id 升序）分页列出分配桶。
// store.read 是商户维度权限：持平台范围者见全量，仅持 merchant 范围者由 SQL 内
// 的 merchant 谓词收窄到授权商户的店铺——与 payment-intent / allocation /
// amount-suffix-policy 只读端点完全同一范式（既传 scope.PlatformAllowed 也传
// scope.MerchantIDs 进 SQL，绝不做仅平台的断言）。游标为不透明令牌（见
// encodeAmountAllocationBucketCursor）。
func (service *AdminAmountAllocationBucketService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[AmountAllocationBucket], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[AmountAllocationBucket]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[AmountAllocationBucket]{}, err
	}
	limit, err := normalizeListOptions(options, validAmountAllocationBucketCursor)
	if err != nil {
		return Page[AmountAllocationBucket]{}, err
	}
	cursor, err := decodeAmountAllocationBucketCursorOptional(options.After)
	if err != nil {
		return Page[AmountAllocationBucket]{}, err
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Page[AmountAllocationBucket]{}, err
	}
	rows, err := service.repository.ListAmountAllocationBuckets(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[AmountAllocationBucket]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validAmountAllocationBucket(row.entry) {
			return Page[AmountAllocationBucket]{}, ErrUnavailable
		}
	}
	return amountAllocationBucketPage(rows, limit), nil
}

func amountAllocationBucketPage(rows []amountAllocationBucketRow, limit int) Page[AmountAllocationBucket] {
	page := Page[AmountAllocationBucket]{
		Items: make([]AmountAllocationBucket, 0, min(len(rows), limit)),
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

// encodeAmountAllocationBucketCursor 把最后一条返回行的 keyset 位置（内部 id）编码为
// base64url 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：
// base64url 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，
// 不得据此推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践——
// 本端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此位置
// 不引入任何新的可寻址性或身份暴露面。
func encodeAmountAllocationBucketCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeAmountAllocationBucketCursorOptional 允许空游标（present=false，表示从第一条
// 开始）。
func decodeAmountAllocationBucketCursorOptional(token string) (amountAllocationBucketCursor, error) {
	if token == "" {
		return amountAllocationBucketCursor{}, nil
	}
	return decodeAmountAllocationBucketCursor(token)
}

// decodeAmountAllocationBucketCursor 解析并严格校验不透明游标令牌，还原内部 id。任何
// 形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeAmountAllocationBucketCursor(token string) (amountAllocationBucketCursor, error) {
	if token == "" || len(token) > 128 {
		return amountAllocationBucketCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return amountAllocationBucketCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return amountAllocationBucketCursor{}, ErrInvalidRequest
	}
	return amountAllocationBucketCursor{present: true, id: id}, nil
}

// validAmountAllocationBucketCursor 是 normalizeListOptions 使用的游标格式校验器。
func validAmountAllocationBucketCursor(value string) bool {
	_, err := decodeAmountAllocationBucketCursor(value)
	return err == nil
}

// validAmountAllocationBucket 只断言由数据库约束背书或形态可确定的不变量，避免对合法
// 数据误判为 503。suffix_config_version 与 version 下界（>=1）、容量/计数非负均由 DDL
// CHECK 背书（DDL 另有 capacity>0 与 soft/hard/count BETWEEN 上界约束，此处刻意宽松以
// 免对合法数据误判）；全部金额来自 numeric(78,0)::text，仅做十进制文本形态校验；
// network / asset_code 来自 chain_assets（DDL CHECK 大写）；wallet 地址对齐
// wallet.wallets.address varchar(96)。
func validAmountAllocationBucket(item AmountAllocationBucket) bool {
	if !validateStoreNo(item.StoreNo) ||
		!validateWalletAddress(item.WalletAddress) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validBoundedText(item.AssetCode, 1, 20) ||
		!validAmountText(item.BaseAmountAtomic) ||
		item.SuffixConfigVersion < 1 ||
		!validAmountText(item.SuffixMinAtomic) ||
		!validAmountText(item.SuffixMaxAtomic) ||
		!validAmountText(item.SuffixStepAtomic) ||
		item.TheoreticalCapacity < 0 ||
		item.SoftLimit < 0 ||
		item.HardLimit < 0 ||
		item.ActiveReservationCount < 0 ||
		item.NextCursor < 0 ||
		item.Version < 1 ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	// DDL CHECK 背书 chain_assets 的 network / asset_code 为大写。
	if item.Network != strings.ToUpper(item.Network) ||
		item.AssetCode != strings.ToUpper(item.AssetCode) {
		return false
	}
	return true
}

var _ AdminAmountAllocationBucketReader = (*AdminAmountAllocationBucketService)(nil)
