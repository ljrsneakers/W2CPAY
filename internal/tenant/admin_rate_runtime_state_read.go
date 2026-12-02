package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// RateRuntimeState 仅包含面向管理员的公共、非敏感的"每(受信来源 × 汇率对配置)运行时/
// 健康"状态字段。运行时状态（pricing.rate_provider_runtime_states）是**平台级全局
// 运营视图**——它以 provider_pair_config_id 为主键（1:1 于 rate_provider_pair_configs），
// 记录熔断器状态、连续失败退避计数、下次轮询排期，以及最近一次成功/失败/时延遥测。
// 它没有 merchant_id 列（全站共享），故其读授权归属 setting.read（见
// admin_currency_read.go 的 permissionSettingRead），与受信来源端点 / 受信来源 / 币种
// / 链上资产同属"平台引用/配置/健康"一类。
//
// w2cpay_readonly 对 pricing.rate_provider_runtime_states 持**全表** SELECT
// （见 migrations/000024:2247-2249，非列级白名单），故数据库层【不会】拦住任何列泄露
// ——本传输模型（及仓储层投影）本身即唯一的泄露边界。据此，以下列一律排除、绝不
// SELECT / 投影：
//   - provider_pair_config_id：内部 UUID / 主键，仅以 ::text 取出用于构造不透明游标，
//     绝不进入响应模型（照端点模板对 endpoint.id 的处理）。
//   - lease_owner / lease_generation / lease_expires_at：租约内部状态（谁持有采集租约、
//     租约代际、到期时刻），属采集运行时私有，绝不暴露给只读管理面。
//
// 与其它只读端点一致：类型定义本身即白名单——结构体根本不含任何内部标识或租约字段，
// 仓储层也从不 SELECT 这些列，双重保证不泄露。公共标签经 INNER JOIN 暴露：
// provider_code / display_name 来自 pricing.rate_providers（FK NOT NULL、
// ON DELETE CASCADE/RESTRICT），source_name 来自 pricing.rate_provider_pair_configs
// （FK NOT NULL、ON DELETE CASCADE），三处 JOIN 皆必命中。
//
// 可空遥测列：last_claimed_at / last_success_at / last_failure_at / last_observation_at
// 为可空 timestamptz，直接 scan 进 *time.Time（NULL → nil，omitempty 省略）；
// last_error_code / last_http_status / last_latency_ms 为可空列，以 COALESCE(...,'')
// / COALESCE(...,0) 折叠（NULL → 空串 / 0，其零值语义即"该维度尚无遥测"）。
// next_poll_at / updated_at 为 NOT NULL。
type RateRuntimeState struct {
	ProviderCode              string     `json:"provider_code"`
	DisplayName               string     `json:"display_name"`
	SourceName                string     `json:"source_name"`
	SourceStatus              string     `json:"source_status"`
	ConsecutiveFailures       int        `json:"consecutive_failures"`
	ProviderPairConfigVersion int        `json:"provider_pair_config_version"`
	NextPollAt                time.Time  `json:"next_poll_at"`
	LastClaimedAt             *time.Time `json:"last_claimed_at,omitempty"`
	LastSuccessAt             *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt             *time.Time `json:"last_failure_at,omitempty"`
	LastObservationAt         *time.Time `json:"last_observation_at,omitempty"`
	LastErrorCode             string     `json:"last_error_code,omitempty"`
	LastHttpStatus            int        `json:"last_http_status"`
	LastLatencyMs             int        `json:"last_latency_ms"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// rateRuntimeStateCursor 是运行时状态列表的稳定 keyset 游标位置，由内部主键
// provider_pair_config_id（uuid_v7，时间单调、唯一）构成。该表以 provider_pair_config_id
// 为主键、1:1 于 rate_provider_pair_configs，故内部主键即天然的单列 keyset：它仅活在
// 不透明游标内部，绝不作为响应字段暴露（照端点/汇率对配置端点同一实践）。present 为
// false 表示"从第一条开始"。
type rateRuntimeStateCursor struct {
	present bool
	id      string
}

// rateRuntimeStateRow 把一条只读运行时状态投影与其不透明游标令牌配对，仅在包内流转。
// 借此使 RateRuntimeState 保持纯白名单（不含任何内部主键字段）。
type rateRuntimeStateRow struct {
	entry  RateRuntimeState
	cursor string
}

// RateRuntimeStateRepository 是只读运行时/健康状态的仓储边界。方法为只读 SELECT。
// 运行时状态是全局引用/健康数据（无 merchant 维度），scope 仅用于承载可信标记与执行
// 上下限校验，SQL 内不施加 merchant 过滤（授权由服务层的 setting.read + PlatformAllowed
// 断言完成）。
type RateRuntimeStateRepository interface {
	ListRateRuntimeStates(
		ctx context.Context,
		scope AuthorizationScope,
		cursor rateRuntimeStateCursor,
		fetchLimit int,
	) ([]rateRuntimeStateRow, error)
}

// AdminRateRuntimeStateReader 是运行时状态只读 HTTP 处理器所依赖的窄边界。
type AdminRateRuntimeStateReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[RateRuntimeState], error)
}

// AdminRateRuntimeStateService 从 Authorization 中精确提取一个 setting.read 权限
// 范围，断言其为平台范围后，只把已授权的只读请求委派给 RateRuntimeStateRepository。
// 调用方自行拥有 context 截止时间；本服务从不新建或延长它。
type AdminRateRuntimeStateService struct {
	repository RateRuntimeStateRepository
}

func NewAdminRateRuntimeStateService(
	repository RateRuntimeStateRepository,
) (*AdminRateRuntimeStateService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminRateRuntimeStateService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标（内部主键升序）分页列出每个
// 受信来源汇率对配置的运行时/健康状态。游标为不透明令牌（见
// encodeRateRuntimeStateCursor）。
func (service *AdminRateRuntimeStateService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[RateRuntimeState], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[RateRuntimeState]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[RateRuntimeState]{}, err
	}
	limit, err := normalizeListOptions(options, validRateRuntimeStateCursor)
	if err != nil {
		return Page[RateRuntimeState]{}, err
	}
	cursor, err := decodeRateRuntimeStateCursorOptional(options.After)
	if err != nil {
		return Page[RateRuntimeState]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[RateRuntimeState]{}, err
	}
	// 全局平台健康/配置数据只应由平台范围的 setting.read 读取：对任何仅 merchant 范围
	// 的授予 fail-closed（ErrForbidden），绝不因持有 merchant 范围 setting.read 而
	// 泄露全站来源采集健康/熔断/退避/遥测状态。
	if !scope.PlatformAllowed {
		return Page[RateRuntimeState]{}, ErrForbidden
	}
	rows, err := service.repository.ListRateRuntimeStates(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[RateRuntimeState]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validRateRuntimeState(row.entry) {
			return Page[RateRuntimeState]{}, ErrUnavailable
		}
	}
	return rateRuntimeStatePage(rows, limit), nil
}

func rateRuntimeStatePage(rows []rateRuntimeStateRow, limit int) Page[RateRuntimeState] {
	page := Page[RateRuntimeState]{Items: make([]RateRuntimeState, 0, min(len(rows), limit))}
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

// encodeRateRuntimeStateCursor 把最后一条返回行的 keyset 位置（内部主键
// provider_pair_config_id）编码为 base64url 不透明分页令牌，作为 next_cursor 回传。
// 它是一个分页位置、而非保密边界：base64url 可逆，客户端解码即可还原其中的内部 id，
// 故客户端必须把它当作不透明串处理，不得据此推断或复用任何资源身份。在游标中内嵌该
// keyset id 属于标准 keyset 分页实践——本端点刻意不提供任何按 id 寻址的接口，内部
// id 也绝不作为响应字段暴露，故编码此位置不引入任何新的可寻址性或身份暴露面。
func encodeRateRuntimeStateCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeRateRuntimeStateCursorOptional 允许空游标（present=false，表示从第一条开始）。
func decodeRateRuntimeStateCursorOptional(token string) (rateRuntimeStateCursor, error) {
	if token == "" {
		return rateRuntimeStateCursor{}, nil
	}
	return decodeRateRuntimeStateCursor(token)
}

// decodeRateRuntimeStateCursor 解析并严格校验不透明游标令牌，还原内部主键。任何
// 形态非法一律 ErrInvalidRequest（映射为 400），绝不 panic 或静默降级。
func decodeRateRuntimeStateCursor(token string) (rateRuntimeStateCursor, error) {
	if token == "" || len(token) > 128 {
		return rateRuntimeStateCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return rateRuntimeStateCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return rateRuntimeStateCursor{}, ErrInvalidRequest
	}
	return rateRuntimeStateCursor{present: true, id: id}, nil
}

// validRateRuntimeStateCursor 是 normalizeListOptions 使用的游标格式校验器。
func validRateRuntimeStateCursor(value string) bool {
	_, err := decodeRateRuntimeStateCursor(value)
	return err == nil
}

// validRateRuntimeState 只断言由数据库约束背书或形态可确定的不变量，避免对合法数据
// 误判为 503。provider_code 复用 validRateSourceCode（DDL ck_rate_providers_code：
// ^[A-Z0-9][A-Z0-9_.:-]{1,39}$）；display_name 复用 validBoundedText(1,120)
// （ck_rate_providers_display_name：btrim 且 char_length 1..120）；source_name 复用
// validRateProviderPairSourceName（ck_rate_provider_pair_source：upper(btrim) 且
// ^[A-Z0-9][A-Z0-9_.:-]{1,79}$）；source_status 枚举、connective/http/latency 数值区间、
// config_version 下界、last_error_code 形态，均由 pricing.rate_provider_runtime_states
// 的 DDL CHECK 背书（见 migrations/000024:556-598），故断言安全。
func validRateRuntimeState(item RateRuntimeState) bool {
	if !validRateSourceCode(item.ProviderCode) ||
		!validBoundedText(item.DisplayName, 1, 120) ||
		!validRateProviderPairSourceName(item.SourceName) ||
		!validStatus(
			item.SourceStatus,
			"READY",
			"HEALTHY",
			"DEGRADED",
			"CIRCUIT_OPEN",
			"PROBING",
			"DISABLED",
			"STALE_CONFIG",
		) {
		return false
	}
	// DDL CHECK ck_rate_provider_runtime_version：provider_pair_config_version >= 1。
	if item.ProviderPairConfigVersion < 1 {
		return false
	}
	// DDL CHECK ck_rate_provider_runtime_failures：consecutive_failures 0..1000000。
	if item.ConsecutiveFailures < 0 || item.ConsecutiveFailures > 1000000 {
		return false
	}
	// DDL CHECK ck_rate_provider_runtime_http：last_http_status 为 NULL（COALESCE→0）
	// 或 100..599。0 即"尚无 HTTP 遥测"，合法。
	if item.LastHttpStatus != 0 &&
		(item.LastHttpStatus < 100 || item.LastHttpStatus > 599) {
		return false
	}
	// DDL CHECK ck_rate_provider_runtime_latency：last_latency_ms 为 NULL（COALESCE→0）
	// 或 0..600000。0 既可能是 NULL 折叠、也可能是真实零时延，均合法。
	if item.LastLatencyMs < 0 || item.LastLatencyMs > 600000 {
		return false
	}
	// DDL CHECK ck_rate_provider_runtime_error：last_error_code 为 NULL（COALESCE→""）
	// 或匹配 ^[A-Z0-9][A-Z0-9_.:-]{0,63}$（复用 validRateSourceReasonCode，长度 1..64）。
	if item.LastErrorCode != "" && !validRateSourceReasonCode(item.LastErrorCode) {
		return false
	}
	// next_poll_at / updated_at 为 NOT NULL（DDL DEFAULT clock_timestamp()），故非零。
	if item.NextPollAt.IsZero() || item.UpdatedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminRateRuntimeStateReader = (*AdminRateRuntimeStateService)(nil)
