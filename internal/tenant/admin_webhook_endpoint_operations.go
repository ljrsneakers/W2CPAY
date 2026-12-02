package tenant

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookchallenge"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
	"github.com/w2cpay/w2c-crypto-pay/pkg/secureid"
)

type AdminWebhookEndpointParent struct{ MerchantID, StoreID, MerchantNo, StoreNo, MerchantStatus, StoreStatus string }
type AdminWebhookVerificationEvidence struct {
	AttemptID, EndpointNo string
	ProofHash, URLHash    [32]byte
	EndpointVersion       int64
	VerifiedAt, ExpiresAt time.Time
}
type AdminWebhookVerificationRequest struct {
	Security                                   AdminWebhookEndpointSecurity
	AttemptID, EndpointNo, MerchantID, StoreID string
	Reason                                     string
	EndpointVersion                            int64
	URLDigest, ChallengeDigest                 [32]byte
	Ciphertext, Nonce                          []byte
	KeyVersion                                 uint32
	TTL                                        time.Duration
}
type AdminWebhookEndpointSupport interface {
	ResolveParent(context.Context, AuthorizationScope, string, string) (AdminWebhookEndpointParent, error)
	RequestVerification(context.Context, AdminWebhookVerificationRequest) (AdminWebhookVerificationResult, error)
	ResolveVerification(context.Context, string, string, string, string, int64) (AdminWebhookVerificationEvidence, error)
}
type adminWebhookEndpointDomain interface {
	Create(context.Context, webhookendpoint.CreateCommand) (webhookendpoint.SecretResult, error)
	RotateSecret(context.Context, webhookendpoint.MutationCommand) (webhookendpoint.SecretResult, error)
	Activate(context.Context, webhookendpoint.ActivateCommand) (webhookendpoint.Endpoint, error)
	Disable(context.Context, webhookendpoint.MutationCommand) (webhookendpoint.Endpoint, error)
	Resolve(context.Context, string, string, string) (webhookendpoint.Endpoint, error)
}
type adminWebhookChallengeSealer interface {
	Seal([]byte, webhookchallenge.Binding) (webhookchallenge.Envelope, error)
}

type AdminWebhookEndpointService struct {
	domain   adminWebhookEndpointDomain
	support  AdminWebhookEndpointSupport
	sealer   adminWebhookChallengeSealer
	entropy  io.Reader
	uuid     func() (string, error)
	publicID func(string) (string, error)
}

func NewAdminWebhookEndpointService(d adminWebhookEndpointDomain, s AdminWebhookEndpointSupport, sealer adminWebhookChallengeSealer) (*AdminWebhookEndpointService, error) {
	if isNilDependency(d) || isNilDependency(s) || isNilDependency(sealer) {
		return nil, ErrInvalidAdminWebhookEndpointHTTPConfig
	}
	return &AdminWebhookEndpointService{domain: d, support: s, sealer: sealer, entropy: rand.Reader, uuid: id.NewUUIDv7, publicID: secureid.New().PublicID}, nil
}

func (s *AdminWebhookEndpointService) parent(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookEndpointParent, error) {
	scope, e := permissionScope(a, permissionWebhookEndpointWrite)
	if e != nil {
		return AdminWebhookEndpointParent{}, e
	}
	p, e := s.support.ResolveParent(ctx, scope, c.MerchantNo, c.StoreNo)
	if e != nil {
		return p, e
	}
	if p.MerchantNo != c.MerchantNo || p.StoreNo != c.StoreNo || p.MerchantID == "" || p.StoreID == "" {
		return p, ErrUnavailable
	}
	if p.MerchantStatus != "ACTIVE" || p.StoreStatus != "ACTIVE" {
		return p, ErrAdminAPIKeyParentInactive
	}
	return p, nil
}
func endpointSecurity(c AdminWebhookEndpointCommand) webhookendpoint.SecurityContext {
	return webhookendpoint.SecurityContext{ActorID: c.Security.UserID, SessionID: c.Security.SessionID, RequestID: c.Security.RequestID, StepUpProofHash: c.Security.StepUpProofHash, StepUpBindingHash: c.Security.StepUpBindingHash, RawBodyHash: c.Security.RawBodyHash, IdempotencyKeyHash: c.Security.IdempotencyKeyHash, ClientIP: c.Security.ClientIP, UserAgent: c.Security.UserAgent}
}
func (s *AdminWebhookEndpointService) Create(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error) {
	p, e := s.parent(ctx, a, c)
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	no, e := s.publicID("whep_")
	if e != nil {
		return AdminWebhookEndpointResult{}, webhookendpoint.ErrUnavailable
	}
	r, e := s.domain.Create(ctx, webhookendpoint.CreateCommand{Security: endpointSecurity(c), MerchantID: p.MerchantID, StoreID: p.StoreID, EndpointNo: no, URL: c.URL, Description: c.Description, Reason: c.Reason})
	defer r.Wipe()
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	return secretEndpointResult(r), nil
}
func (s *AdminWebhookEndpointService) RotateSecret(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error) {
	p, e := s.parent(ctx, a, c)
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	r, e := s.domain.RotateSecret(ctx, mutation(c, p))
	defer r.Wipe()
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	return secretEndpointResult(r), nil
}
func (s *AdminWebhookEndpointService) Disable(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error) {
	p, e := s.parent(ctx, a, c)
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	ep, e := s.domain.Disable(ctx, mutation(c, p))
	return AdminWebhookEndpointResult{Endpoint: ep}, e
}
func mutation(c AdminWebhookEndpointCommand, p AdminWebhookEndpointParent) webhookendpoint.MutationCommand {
	return webhookendpoint.MutationCommand{Security: endpointSecurity(c), MerchantID: p.MerchantID, StoreID: p.StoreID, EndpointNo: c.EndpointNo, ExpectedVersion: c.ExpectedVersion, Reason: c.Reason, GraceSeconds: c.GraceSeconds}
}
func secretEndpointResult(r webhookendpoint.SecretResult) AdminWebhookEndpointResult {
	return AdminWebhookEndpointResult{Endpoint: r.Endpoint, Secret: append([]byte(nil), r.Secret...), SecretDisclosed: r.SecretDisclosed, Replayed: r.Replayed, RecoveryAction: r.RecoveryAction}
}

func (s *AdminWebhookEndpointService) RequestVerification(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookVerificationResult, error) {
	p, e := s.parent(ctx, a, c)
	if e != nil {
		return AdminWebhookVerificationResult{}, e
	}
	ep, e := s.domain.Resolve(ctx, p.MerchantID, p.StoreID, c.EndpointNo)
	if e != nil {
		return AdminWebhookVerificationResult{}, e
	}
	if ep.ID == "" || ep.EndpointNo != c.EndpointNo || ep.Version != c.ExpectedVersion || ep.Status != webhookendpoint.StatusPendingVerify {
		return AdminWebhookVerificationResult{}, webhookendpoint.ErrConflict
	}
	attempt, e := s.uuid()
	if e != nil {
		return AdminWebhookVerificationResult{}, webhookendpoint.ErrUnavailable
	}
	challenge := make([]byte, 32)
	defer wipeAdminWriteBytes(challenge)
	if _, e = io.ReadFull(s.entropy, challenge); e != nil {
		return AdminWebhookVerificationResult{}, webhookendpoint.ErrUnavailable
	}
	uh := sha256.Sum256([]byte(ep.URL))
	ch := sha256.Sum256(challenge)
	binding := webhookchallenge.Binding{AttemptID: attempt, EndpointID: ep.ID, EndpointConfigVersion: ep.Version, KeyVersion: 1}
	env, e := s.sealer.Seal(challenge, binding)
	if e != nil {
		return AdminWebhookVerificationResult{}, webhookendpoint.ErrUnavailable
	}
	defer wipeAdminWriteBytes(env.Ciphertext)
	defer wipeAdminWriteBytes(env.Nonce)
	return s.support.RequestVerification(ctx, AdminWebhookVerificationRequest{Security: c.Security, Reason: c.Reason, AttemptID: attempt, EndpointNo: ep.EndpointNo, MerchantID: p.MerchantID, StoreID: p.StoreID, EndpointVersion: ep.Version, URLDigest: uh, ChallengeDigest: ch, Ciphertext: env.Ciphertext, Nonce: env.Nonce, KeyVersion: env.KeyVersion, TTL: 10 * time.Minute})
}
func (s *AdminWebhookEndpointService) Activate(ctx context.Context, a *auth.Authorization, c AdminWebhookEndpointCommand) (AdminWebhookEndpointResult, error) {
	p, e := s.parent(ctx, a, c)
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	v, e := s.support.ResolveVerification(ctx, p.MerchantID, p.StoreID, c.EndpointNo, c.VerificationID, c.ExpectedVersion)
	if e != nil {
		return AdminWebhookEndpointResult{}, e
	}
	if v.AttemptID != c.VerificationID || v.EndpointNo != c.EndpointNo {
		return AdminWebhookEndpointResult{}, webhookendpoint.ErrConflict
	}
	ep, e := s.domain.Activate(ctx, webhookendpoint.ActivateCommand{MutationCommand: mutation(c, p), VerificationID: v.AttemptID, VerificationEndpointNo: v.EndpointNo, VerificationProofHash: v.ProofHash, VerifiedURLHash: v.URLHash, VerifiedEndpointVersion: v.EndpointVersion, VerifiedAt: v.VerifiedAt, VerificationExpiresAt: v.ExpiresAt})
	return AdminWebhookEndpointResult{Endpoint: ep}, e
}

// permissionWebhookEndpointRead 是只读单个 Webhook 端点所需的权限。
// 它与写生命周期使用的 store.write 刻意分离：只读仅要求 RBAC 中已播种的
// webhook.read（见 migrations/000005_rbac_seed），无需新增任何权限或迁移。
const permissionWebhookEndpointRead = "webhook.read"

// AdminWebhookEndpointReader 是单个 Webhook 端点的只读投影边界。
// 它复用与写生命周期完全相同、且已审阅的数据库函数链
// （ResolveParent → webhook.resolve_endpoint_v2），只做读取，
// 绝不返回明文 webhook 密钥或任何内部数据库标识。
//
// 单独定义窄接口（而非扩展 AdminWebhookEndpointOperations），
// 是为了不改动既有写路径接口，避免波及其大量已有的 mock 与测试。
type AdminWebhookEndpointReader interface {
	Resolve(ctx context.Context, a *auth.Authorization, merchantNo, storeNo, endpointNo string) (webhookendpoint.Endpoint, error)
}

// Resolve 在 webhook.read 授权范围内解析单个 Webhook 端点。
// 复用既有链路：permissionScope(webhook.read) → support.ResolveParent
// （把 merchant_no/store_no 翻译为受范围约束的内部 UUID）→ domain.Resolve
// （最终落到已 GRANT 给 w2cpay_api 的 webhook.resolve_endpoint_v2）。
// 全程不新增任何 SQL、不新增迁移，也不触碰任何资金/终局/schema 相关代码。
func (s *AdminWebhookEndpointService) Resolve(ctx context.Context, a *auth.Authorization, merchantNo, storeNo, endpointNo string) (webhookendpoint.Endpoint, error) {
	scope, e := permissionScope(a, permissionWebhookEndpointRead)
	if e != nil {
		return webhookendpoint.Endpoint{}, e
	}
	p, e := s.support.ResolveParent(ctx, scope, merchantNo, storeNo)
	if e != nil {
		return webhookendpoint.Endpoint{}, e
	}
	// 只读语义：仅做租户归属校验，刻意不施加写路径 parent() 的 ACTIVE 状态闸门，
	// 以便已停用（DISABLED）或待验证（PENDING_VERIFY）的端点仍可被查询。
	if p.MerchantNo != merchantNo || p.StoreNo != storeNo || p.MerchantID == "" || p.StoreID == "" {
		return webhookendpoint.Endpoint{}, ErrNotFound
	}
	ep, e := s.domain.Resolve(ctx, p.MerchantID, p.StoreID, endpointNo)
	if e != nil {
		return webhookendpoint.Endpoint{}, translateAdminWebhookEndpointReadError(e)
	}
	if ep.EndpointNo != endpointNo {
		return webhookendpoint.Endpoint{}, ErrNotFound
	}
	return ep, nil
}

// translateAdminWebhookEndpointReadError 把领域层错误规整为租户只读语义，
// 以便复用既有的 writeAdminReadServiceError 错误映射：
// 无匹配行（domain 层 ErrConflict，源自 resolve_endpoint_v2 的 no-rows）
// 在只读语义下等同资源不存在，统一映射为 ErrNotFound（404），
// 既符合直觉又避免跨租户枚举泄露。
func translateAdminWebhookEndpointReadError(err error) error {
	switch {
	case errors.Is(err, webhookendpoint.ErrInvalidRequest):
		return ErrInvalidRequest
	case errors.Is(err, webhookendpoint.ErrConflict):
		return ErrNotFound
	default:
		return ErrUnavailable
	}
}

var (
	_ AdminWebhookEndpointOperations = (*AdminWebhookEndpointService)(nil)
	_ AdminWebhookEndpointReader     = (*AdminWebhookEndpointService)(nil)
)
