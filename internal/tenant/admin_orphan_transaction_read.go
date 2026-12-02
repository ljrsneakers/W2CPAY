package tenant

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

// OrphanTransaction 仅包含面向管理员的公共、非密**孤儿链上交易取证**字段。链上交易账本
// chain.blockchain_transactions(migrations/000002:854)是链监听器在受监控收款地址上观测到的
// 每一笔转账事件的台账:对每一条观测,它记录链上身份(network / txid / event_index /
// block_number / block_hash / token_contract / from_address / to_address)、观测到的金额
// (amount / amount_atomic)、观测生命周期(transaction_status / confirmation_status /
// finality_status),以及关键的 match_status —— 该笔观测是否被绑定到某张发票。本 reader
// **只返回孤儿尾部**:match_status = 'UNMATCHED' 的行 —— 链上到账、却从未被分配给任何发票的
// 支付。这是"钱到了链上、却没有入账/贷记"的取证面。
//
// **全局范围(务必知悉)**:一笔 UNMATCHED 交易按定义没有发票,因而没有店铺、没有商户 ——
// 它**无法**按 merchant 范围收窄。本 reader 是对原始链上到账的裸的、全局的、跨租户视图,
// SQL 内不可能施加任何租户谓词。它是**仅限平台管理员**的取证面:唯一授权闸是服务层的平台
// 范围断言(permissionScope(setting.read) + scope.PlatformAllowed),对任何 merchant 范围
// 授予 fail-closed。这与币种 / 链上资产 / 汇率对 / rate provider / 报价台账 / 原始观测 /
// 定价快照 / 对账发现 / webhook 投递同属"平台引用/配置/取证"一类,但爆炸半径更平:它暴露的
// 是不属于任何已识别租户的收款地址与金额。
//
// **机密边界**:读经 app 池调用 SECURITY DEFINER 只读函数
// chain.admin_list_orphan_transactions_v1(migrations/000067),由该函数以 curated 投影暴露
// 合法取证列,函数内部**排除**原始节点 RPC 载荷(raw_payload jsonb blob)、规范化地址 bytea
// (from_address_canonical / to_address_canonical)与全部内部 UUID。这与 000058 观测 reader、
// 000060 报价候选 reader、000061 对账发现 reader、000062 webhook 投递 reader 定的
// app-pool-calls-definer 边界一致。
//
// **诚实说明(此处非权限边界)**:与 000059/000060/000062 不同 —— 那些表 w2cpay_api 根本无
// 直接 SELECT,故 definer 是真正的权限边界 —— w2cpay_api **本就**持有
// chain.blockchain_transactions 的直接 SELECT(000004:48)。故此 definer 并不拒绝 app 池它本
// 已拥有的任何东西,它是**curation 与一致性**的收口:读路径只调这**一个**函数,由它作为排除
// raw_payload / 规范化地址 / 内部 UUID 的唯一处所,使投影契约与各姊妹 STAGED reader 保持一致。
//
// 内部数据库标识与未授权载荷一律排除在本传输模型之外:
//   - 内部 UUID:id(仅以 ::text 取出用于构造不透明游标,绝不进入响应)、chain_asset_id。
//   - 原始载荷:raw_payload(完整节点 RPC 响应 jsonb,CHECK 限 <=256KiB、自由形态,可能携带
//     curated 列以外的材料)—— 函数从不投影。
//   - 规范化地址:from_address_canonical / to_address_canonical(内部规范化 bytea 形态;已投影
//     人类可读的 from_address / to_address)。
//
// 金额一律以数据库 numeric::text 的十进制文本原样返回(函数内 ::text),绝不做 Number() 或任何
// 算术转换,避免精度损失。txid / 地址同样以 ::text 逐字返回。confirmed_at(确认时刻)可空:
// 未确认的观测以指针 + omitempty 表达缺失,绝不误判为 503。
type OrphanTransaction struct {
	Network            string     `json:"network"`
	TxID               string     `json:"txid"`
	EventIndex         int        `json:"event_index"`
	BlockNumber        int64      `json:"block_number"`
	BlockHash          string     `json:"block_hash"`
	TokenContract      string     `json:"token_contract"`
	FromAddress        string     `json:"from_address"`
	ToAddress          string     `json:"to_address"`
	Amount             string     `json:"amount"`
	AmountAtomic       string     `json:"amount_atomic"`
	TransactionStatus  string     `json:"transaction_status"`
	ConfirmationStatus string     `json:"confirmation_status"`
	FinalityStatus     string     `json:"finality_status"`
	MatchStatus        string     `json:"match_status"`
	BlockTimestamp     time.Time  `json:"block_timestamp"`
	FirstSeenAt        time.Time  `json:"first_seen_at"`
	ConfirmedAt        *time.Time `json:"confirmed_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

// orphanTransactionCursor 是孤儿链上交易列表的稳定 keyset 游标位置,由内部 id(uuid,主键)
// 构成。交易天然按落库时间访问,故用主键 id 作单列 keyset 并**降序**(最新优先);id 仅活在
// 不透明游标内部,绝不作为响应字段暴露。present 为 false 表示"从最新一条开始"。
type orphanTransactionCursor struct {
	present bool
	id      string
}

// orphanTransactionRow 把一条只读孤儿交易投影与其不透明游标令牌配对,仅在包内流转。借此使
// OrphanTransaction 保持纯白名单(不含任何内部 id 字段)。
type orphanTransactionRow struct {
	entry  OrphanTransaction
	cursor string
}

// OrphanTransactionRepository 是只读全局孤儿链上交易台账的仓储边界。方法为只读:它不直读
// 原始表,而是经 app 池调用 SECURITY DEFINER 函数(migrations/000067)。孤儿交易是全局取证
// 数据(无面向租户的公共寻址维度),scope 仅用于承载可信标记与执行上下限校验,SQL 内不施加
// merchant 过滤(授权由服务层的 setting.read + PlatformAllowed 断言完成)。
type OrphanTransactionRepository interface {
	ListOrphanTransactions(
		ctx context.Context,
		scope AuthorizationScope,
		cursor orphanTransactionCursor,
		fetchLimit int,
	) ([]orphanTransactionRow, error)
}

// AdminOrphanTransactionReader 是孤儿链上交易台账只读 HTTP 处理器所依赖的窄边界。
type AdminOrphanTransactionReader interface {
	List(
		ctx context.Context,
		authorization *auth.Authorization,
		options ListOptions,
	) (Page[OrphanTransaction], error)
}

// AdminOrphanTransactionService 从 Authorization 中精确提取一个 setting.read 权限范围,
// 断言其为平台范围后,只把已授权的只读请求委派给 OrphanTransactionRepository。调用方
// 自行拥有 context 截止时间;本服务从不新建或延长它。
type AdminOrphanTransactionService struct {
	repository OrphanTransactionRepository
}

func NewAdminOrphanTransactionService(
	repository OrphanTransactionRepository,
) (*AdminOrphanTransactionService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &AdminOrphanTransactionService{repository: repository}, nil
}

// List 在平台范围的 setting.read 授权下按 keyset 游标(内部 id 降序、最新优先)分页列出
// 全局孤儿链上交易台账。游标为不透明令牌(见 encodeOrphanTransactionCursor)。
func (service *AdminOrphanTransactionService) List(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[OrphanTransaction], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[OrphanTransaction]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[OrphanTransaction]{}, err
	}
	limit, err := normalizeListOptions(options, validOrphanTransactionCursor)
	if err != nil {
		return Page[OrphanTransaction]{}, err
	}
	cursor, err := decodeOrphanTransactionCursorOptional(options.After)
	if err != nil {
		return Page[OrphanTransaction]{}, err
	}
	scope, err := permissionScope(authorization, permissionSettingRead)
	if err != nil {
		return Page[OrphanTransaction]{}, err
	}
	// 全局平台取证数据只应由平台范围的 setting.read 读取:对任何仅 merchant 范围的授予
	// fail-closed(ErrForbidden),绝不因持有 merchant 范围 setting.read 而泄露全站孤儿链上
	// 交易台账。孤儿交易无发票 → 无商户,SQL 内无从收窄,平台范围断言是唯一授权闸。
	if !scope.PlatformAllowed {
		return Page[OrphanTransaction]{}, ErrForbidden
	}
	rows, err := service.repository.ListOrphanTransactions(ctx, scope, cursor, limit+1)
	if err != nil {
		return Page[OrphanTransaction]{}, normalizeRepositoryError(ctx, err)
	}
	for _, row := range rows {
		if !validOrphanTransaction(row.entry) {
			return Page[OrphanTransaction]{}, ErrUnavailable
		}
	}
	return orphanTransactionPage(rows, limit), nil
}

func orphanTransactionPage(
	rows []orphanTransactionRow,
	limit int,
) Page[OrphanTransaction] {
	page := Page[OrphanTransaction]{
		Items: make([]OrphanTransaction, 0, min(len(rows), limit)),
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

// encodeOrphanTransactionCursor 把最后一条返回行的 keyset 位置(内部 id)编码为 base64url
// 不透明分页令牌。它是一个分页位置、而非保密边界:base64url 可逆,客户端解码即可还原其中的
// 内部 id,故客户端必须把它当作不透明串处理,不得据此推断或复用任何资源身份。本端点刻意不
// 提供任何按 id 寻址的接口,内部 id 也绝不作为响应字段暴露。
func encodeOrphanTransactionCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

// decodeOrphanTransactionCursorOptional 允许空游标(present=false,表示从最新一条开始)。
func decodeOrphanTransactionCursorOptional(
	token string,
) (orphanTransactionCursor, error) {
	if token == "" {
		return orphanTransactionCursor{}, nil
	}
	return decodeOrphanTransactionCursor(token)
}

// decodeOrphanTransactionCursor 解析并严格校验不透明游标令牌,还原内部 id。任何形态非法一律
// ErrInvalidRequest(映射为 400),绝不 panic 或静默降级。
func decodeOrphanTransactionCursor(
	token string,
) (orphanTransactionCursor, error) {
	if token == "" || len(token) > 128 {
		return orphanTransactionCursor{}, ErrInvalidRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return orphanTransactionCursor{}, ErrInvalidRequest
	}
	id := string(decoded)
	if !validCanonicalUUID(id) {
		return orphanTransactionCursor{}, ErrInvalidRequest
	}
	return orphanTransactionCursor{present: true, id: id}, nil
}

// validOrphanTransactionCursor 是 normalizeListOptions 使用的游标格式校验器。
func validOrphanTransactionCursor(value string) bool {
	_, err := decodeOrphanTransactionCursor(value)
	return err == nil
}

// validLowerHexTxid 校验来自 char(64) 的交易哈希:严格 64 个小写十六进制字符,
// 由 ck_blockchain_transactions_txid(txid ~ '^[0-9a-f]{64}$',000002:879)背书。
func validLowerHexTxid(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range []byte(value) {
		switch {
		case character >= '0' && character <= '9':
		case character >= 'a' && character <= 'f':
		default:
			return false
		}
	}
	return true
}

// validOrphanTransaction 仅断言由数据库 CHECK 约束背书或形态可确定的不变量,避免对合法但
// 少见的数据误判为 503。所有断言均**只使用被投影的列**并有 migrations/000002:878-894 的
// CHECK 背书:txid 为 64 位小写 hex(ck_blockchain_transactions_txid);event_index >= 0、
// block_number >= 0(ck_blockchain_transactions_numbers);各状态枚举
// (ck_blockchain_transactions_status);match_status 恒为 'UNMATCHED'(函数过滤契约)。
// 金额仅做 numeric::text 格式校验(validAmountText),不做数值范围断言(照 000058/000060 的
// 取舍,数值区间由 DB CHECK amount > 0 / amount_atomic > 0 背书)。confirmed_at 可空,仅当
// 存在(非 nil)时才断言非零。raw_payload 与规范化地址不投影,故其相关约束不断言。
func validOrphanTransaction(item OrphanTransaction) bool {
	if !validLowerHexTxid(item.TxID) ||
		!validBoundedText(item.Network, 1, 20) ||
		!validBoundedText(item.BlockHash, 1, 128) ||
		!validBoundedText(item.TokenContract, 1, 96) ||
		!validBoundedText(item.FromAddress, 1, 96) ||
		!validBoundedText(item.ToAddress, 1, 96) ||
		!validAmountText(item.Amount) ||
		!validAmountText(item.AmountAtomic) {
		return false
	}
	// 数字形态(ck_blockchain_transactions_numbers 背书):event_index >= 0、
	// block_number >= 0。
	if item.EventIndex < 0 || item.BlockNumber < 0 {
		return false
	}
	// 状态枚举(ck_blockchain_transactions_status 背书)。
	if !validStatus(item.TransactionStatus, "SUCCESS", "FAILED") ||
		!validStatus(
			item.ConfirmationStatus,
			"OBSERVED", "CONFIRMING", "CONFIRMED", "REORGED",
		) ||
		!validStatus(
			item.FinalityStatus,
			"PENDING", "SATISFIED", "CONFLICT", "REVOKED",
		) {
		return false
	}
	// match_status 恒为 'UNMATCHED':函数以 WHERE match_status = 'UNMATCHED' 过滤,故返回的
	// 每一行都必然是孤儿。任何其它值都说明投影或过滤被破坏,fail-closed。
	if item.MatchStatus != "UNMATCHED" {
		return false
	}
	// 强制时间戳(NOT NULL 列)非零。
	if item.BlockTimestamp.IsZero() ||
		item.FirstSeenAt.IsZero() ||
		item.CreatedAt.IsZero() {
		return false
	}
	// 可空 confirmed_at:存在(非 nil)时不得为零值。
	if item.ConfirmedAt != nil && item.ConfirmedAt.IsZero() {
		return false
	}
	return true
}

var _ AdminOrphanTransactionReader = (*AdminOrphanTransactionService)(nil)
