package tenant

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// ChainAsset 仅包含面向管理员的公共、非密受信链上资产字段。内部数据库标识与派生
// 材料一律被排除在本传输模型之外：
//   - 内部 UUID：id（仅以 ::text 形式取出用于构造不透明游标，绝不进入响应）、
//     currency_id（改以关联的公共 currency_code 暴露）。
//   - 规范化材料：contract_address_canonical（bytea，链地址的内部规范二进制形式，
//     仅用于唯一约束，绝不回传）。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何敏感字段，仓储层
// 也从不 SELECT 这些列，双重保证不泄露。currency_code 经 INNER JOIN
// pricing.currencies 暴露（currency_id 为 NOT NULL FK，ON DELETE RESTRICT，故币种
// 必存在）。contract_address 是链上公共地址（native 资产可能为空，omitempty 剔除）。
type ChainAsset struct {
	CurrencyCode    string    `json:"currency_code"`
	Network         string    `json:"network"`
	ChainID         string    `json:"chain_id"`
	AssetCode       string    `json:"asset_code"`
	TokenStandard   string    `json:"token_standard"`
	ContractAddress string    `json:"contract_address,omitempty"`
	Decimals        int       `json:"decimals"`
	FinalityPolicy  string    `json:"finality_policy"`
	Status          string    `json:"status"`
	ConfigVersion   int       `json:"config_version"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// chainAssetCursor 是链上资产列表的稳定 keyset 游标位置，由内部 id（uuid_v7，
// 时间单调、唯一）构成。链上资产的唯一自然键是复合三元组 (network, chain_id,
// asset_code)，其中 chain_id 为任意 varchar(64)——把该三元组编入游标令牌后，
// base64url 最坏可超出共享传输层 128 字符的 cursor 上限，产出客户端无法回传的
// next_cursor。故本端点改用内部 id 作为单列 keyset（照 audit 端点以内部 id 作
// tiebreak 的同一实践）：id 仅活在不透明游标内部，绝不作为响应字段暴露。
// present 为 false 表示"从第一条开始"。
type chainAssetCursor struct {
	present bool
	id      string
}

// chainAssetRow 把一条只读链上资产投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 ChainAsset 保持纯白名单（不含任何内部 id 字段）。
type chainAssetRow struct {
	entry  ChainAsset
	cursor string
}

// ChainAssetRepository 是只读受信链上资产注册表的仓储边界。方法为只读 SELECT。
// 链上资产是全局引用数据（无 merchant 维度），scope 仅用于承载可信标记与执行
// 上下限校验，SQL 内不施加 merchant 过滤（授权由服务层的 setting.read +
// PlatformAllowed 断言完成）。
type ChainAssetRepository interface {
	ListChainAssets(
		ctx context.Context,
		scope AuthorizationScope,
		cursor chainAssetCursor,
		fetchLimit int,
	) ([]chainAssetRow, error)
}

// AdminChainAssetReader 是链上资产只读 HTTP 处理器所依赖的窄边界。
type AdminChainAssetReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[ChainAsset], error)
}

// AdminChainAssetService 从 Authorization 中精确提取一个 setting.read 权限范围，
// 断言其为平台范围后，只把已授权的只读请求委派给 ChainAssetRepository。调用方
// 自行拥有 context 截止时间；本服务从不新建或延长它。
type AdminChainAssetService struct {
	repository ChainAssetRepository
}

func NewAdminChainAssetService(
	repository ChainAssetRepository,
) (*AdminChainAssetService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminChainAssetService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部 id 升序）分页列出
// 受信链上资产。游标为不透明令牌（见 encodeChainAssetCursor）。
func (service *AdminChainAssetService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[ChainAsset], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[ChainAsset]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[ChainAsset]{}, err
	}
	limit, err := normalizeListOptions(options, validChainAssetCursor)
	if err != nil {
		return Page[ChainAsset]{}, err
	}
	cursor, err := decodeChainAssetCursorOptional(options.After)
	if err != nil {
		return Page[ChainAsset]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[ChainAsset]{}, err
	}
	// 全局平台引用数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围的
	// 授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站链上资产注册表。
	if !scope.PlatformAllowed {
		return Page[ChainAsset]{}, ErrForbidden
	}
	rows, err := service.repository.ListChainAssets(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[ChainAsset]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validChainAsset(row.entry) {
			return Page[ChainAsset]{}, ErrUnavailable
		}
	}
	return chainAssetPage(rows, limit), nil
}

func chainAssetPage(rows []chainAssetRow, limit int) Page[ChainAsset] {
	page := Page[ChainAsset]{Items: make([]ChainAsset, 0, min(len(rows), limit))}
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

// encodeChainAssetCursor 把最后一条返回行的 keyset 位置（内部 id）编码为 base64url
// 不透明分页令牌，作为 next_cursor 回传。它是一个分页位置、而非保密边界：base64url
// 可逆，客户端解码即可还原其中的内部 id，故客户端必须把它当作不透明串处理，不得据此
// 推断或复用任何资源身份。在游标中内嵌该 keyset id 属于标准 keyset 分页实践——本
// 端点刻意不提供任何按 id 寻址的接口，内部 id 也绝不作为响应字段暴露，故编码此位置
// 不引入任何新的可寻址性或身份暴露面。
func encodeChainAssetCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeChainAssetCursorOptional 允许空游标（present=false，表示从第一条开始）。
func decodeChainAssetCursorOptional(token string) (chainAssetCursor, error) {
	if token == "" {
		return chainAssetCursor{}, nil
	}
	return decodeChainAssetCursor(token)
}

// decodeChainAssetCursor 解析并严格校验不透明游标令牌，还原内部 id。任何形态非法
// 一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeChainAssetCursor(token string) (chainAssetCursor, error) {
	if token == "" || len(token) > 128 {
		return chainAssetCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return chainAssetCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return chainAssetCursor{}, ErrInvalidRequest
	}
	return chainAssetCursor{present: true, id: id}, nil
}

// validChainAssetCursor 是 normalizeListOptions 使用的游标格式校验器。
func validChainAssetCursor(value string) bool {
	_, err := decodeChainAssetCursor(value)
	return err == nil
}

// validChainAsset 只断言由数据库约束背书或形态可确定的不变量，避免对合法数据误判
// 为 503。枚举（status）、十进制位数范围、config_version 下界、network/asset_code
// 的大写不变量均由 DDL CHECK 背书，故断言安全；其余自由字段只做形态与边界校验。
// finality_policy / token_standard 无 DDL 枚举约束（随链演进增长），故只做边界校验、
// 不做枚举白名单。contract_address 允许为空（native 资产）。
func validChainAsset(item ChainAsset) bool {
	if !validPricingCurrencyCode(item.CurrencyCode) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validBoundedText(item.ChainID, 1, 64) ||
		!validBoundedText(item.AssetCode, 1, 20) ||
		!validBoundedText(item.TokenStandard, 1, 20) ||
		!validBoundedText(item.FinalityPolicy, 1, 24) ||
		!validStatus(item.Status, "ACTIVE", "DISABLED") ||
		!validRecordTimes(item.CreatedAt, item.UpdatedAt) {
		return false
	}
	if item.ContractAddress != "" && !validBoundedText(item.ContractAddress, 1, 96) {
		return false
	}
	if item.Decimals < 0 || item.Decimals > 36 {
		return false
	}
	if item.ConfigVersion < 1 {
		return false
	}
	// DDL CHECK 背书 network / asset_code 为大写。
	if item.Network != strings.ToUpper(item.Network) ||
		item.AssetCode != strings.ToUpper(item.AssetCode) {
		return false
	}
	return true
}

var _ AdminChainAssetReader = (*AdminChainAssetService)(nil)
