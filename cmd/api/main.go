package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/health"
	"github.com/w2cpay/w2c-crypto-pay/internal/metrics"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/httpserver"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/process"
	redisplatform "github.com/w2cpay/w2c-crypto-pay/internal/platform/redis"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

func main() {
	if err := run(); err != nil {
		logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		logger.Error("api stopped")
		os.Exit(1)
	}
}

func run() error {
	if err := process.Harden(); err != nil {
		return err
	}

	cfg, err := config.Load(config.ComponentAPI)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()
	logger := logging.New(os.Stdout, cfg.LogLevel, cfg.Component, cfg.Environment)
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	connectCtx, cancelConnect := context.WithTimeout(ctx, cfg.DependencyTimeout)
	pool, err := postgres.Open(connectCtx, cfg.Database)
	cancelConnect()
	if err != nil {
		return err
	}
	defer pool.Close()

	connectCtx, cancelConnect = context.WithTimeout(ctx, cfg.DependencyTimeout)
	authPool, err := postgres.Open(connectCtx, cfg.AuthDatabase)
	cancelConnect()
	if err != nil {
		return err
	}
	defer authPool.Close()

	connectCtx, cancelConnect = context.WithTimeout(ctx, cfg.DependencyTimeout)
	readonlyPool, err := postgres.Open(connectCtx, cfg.ReadonlyDatabase)
	cancelConnect()
	if err != nil {
		return err
	}
	defer readonlyPool.Close()

	apiKeySecretKeyring, err := apikey.NewSecretKeyring(
		cfg.Secrets.APIKeyKEKs,
		cfg.APIKeySecrets.ActiveKEKVersion,
	)
	if err != nil {
		return err
	}
	defer func() { _ = apiKeySecretKeyring.Close() }()
	coverageCtx, cancelCoverage := context.WithTimeout(
		ctx,
		cfg.DependencyTimeout,
	)
	err = verifyAdminAPIKeySecretKeyringCoverage(
		coverageCtx,
		pool,
		apiKeySecretKeyring,
	)
	cancelCoverage()
	if err != nil {
		return err
	}

	connectCtx, cancelConnect = context.WithTimeout(ctx, cfg.DependencyTimeout)
	redisClient, err := redisplatform.Open(connectCtx, cfg.Redis)
	cancelConnect()
	if err != nil {
		return err
	}
	defer func() { _ = redisClient.Close() }()

	authRuntime, err := newAdminAuthRuntime(
		cfg,
		pool,
		authPool,
		redisClient,
		// Route only the step-up invoice-resolution read to the read-only pool
		// (payments.invoices SELECT was revoked from w2cpay_api by 000022).
		readonlyPool,
	)
	if err != nil {
		return err
	}
	defer func() { _ = authRuntime.Close() }()
	tenantRuntime, err := newAdminTenantRuntime(
		pool,
		authRuntime.protected.Authenticate,
		authRuntime.browser,
		cfg.DependencyTimeout,
		apiKeySecretKeyring,
	)
	if err != nil {
		return err
	}
	webhookEndpointRuntime, err := newAdminWebhookEndpointRuntime(pool, authRuntime.protected.Authenticate, tenantRuntime.writeBoundary, cfg.Secrets.ConfigEncryptionKey, cfg.DependencyTimeout)
	if err != nil {
		return err
	}
	defer webhookEndpointRuntime.Close()
	// 只读发票观测端点（列表 / 详情 / 状态历史），权限 invoice.read。
	invoiceRuntime, err := newAdminInvoiceRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读钱包（收款地址）观测端点（列表 / 详情），权限 wallet.read。
	walletRuntime, err := newAdminWalletRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读支付意图（订单）观测端点（列表），权限 invoice.read。必须走只读池
	// （w2cpay_readonly）——000022 已从 w2cpay_api 撤销 payments.payment_intents
	// 的 SELECT。变量名 paymentIntentReadRuntime 与商户建单路径的 paymentRuntime
	// （:164 newPaymentIntentRuntime）刻意区分。
	paymentIntentReadRuntime, err := newAdminPaymentIntentRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读支付意图（订单）批量流式导出端点（NDJSON），权限 invoice.read。必须走只读池
	// （w2cpay_readonly）——000022 已从 w2cpay_api 撤销 payments.payment_intents 的
	// SELECT。纯 SELECT、无客户端参数、范围只从主体授权快照推导；只读故无 kill-switch
	// flag，无条件注册（对镜列表端点）。
	paymentIntentExportRuntime, err := newAdminPaymentIntentExportRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读发票批量流式导出端点（NDJSON），权限 invoice.read。必须走只读池
	// （w2cpay_readonly）——invoices 对 readonly 为列级 SELECT（000004:120-131），且导出
	// 经 JOIN payments.payment_intents 暴露 payment_id / 匹配 external_order_id，而
	// payment_intents 的 SELECT 仅 readonly 持有（000022 已从 w2cpay_api 撤销）。纯
	// SELECT、无客户端分页参数、范围只从主体授权快照推导；只读故无 kill-switch flag，
	// 无条件注册（对镜支付意图导出端点）。
	invoiceExportRuntime, err := newAdminInvoiceExportRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读支付分配（matcher 结果 + 链上确认）观测端点（父发票之下列表），权限
	// invoice.read。必须走只读池——000022 已从 w2cpay_api 撤销
	// payments.payment_allocations 的 SELECT。
	allocationRuntime, err := newAdminAllocationRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读人工审查案观测端点（列表 / 详情），权限 invoice.read。必须走只读池
	// （w2cpay_readonly）——它保有 payments.manual_review_cases 全表 SELECT
	// （000004:116），000022 的 REVOKE 只 FROM w2cpay_api、从不动 readonly，
	// 故零迁移零新授权。纯 SELECT、范围只从主体授权快照推导；只读故无 kill-switch
	// flag，无条件注册（对镜其它只读端点）。
	manualReviewRuntime, err := newAdminManualReviewRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读钱包合规检查历史观测端点（父钱包之下列表），权限 wallet.read。必须走只读池
	// （w2cpay_readonly）——它保有 wallet.wallet_compliance_checks 全表 SELECT
	// （000004:113），000026 的 REVOKE 只 FROM watcher、从不动 readonly，故零迁移零
	// 新授权。纯 SELECT、范围只从主体授权快照推导；只读故无 kill-switch flag，无条件
	// 注册（对镜其它只读端点）。
	walletComplianceRuntime, err := newAdminWalletComplianceRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读发票金额预留观测端点（单对象，invoice_id NOT NULL UNIQUE=1:1），权限
	// invoice.read。必须走只读池——它保有 payments.invoice_amount_reservations 全表
	// SELECT（000004:114），从未被撤。纯 SELECT、范围只从主体授权快照推导；只读故无
	// kill-switch flag，无条件注册。
	reservationRuntime, err := newAdminReservationRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读发票汇率报价观测端点（单对象，经 invoices.exchange_rate_quote_id NOT NULL
	// UNIQUE 关联=1:1），权限 invoice.read。必须走只读池——pricing.exchange_rate_quotes
	// 对 readonly 是列级 SELECT（000004:136-143，刻意排除 source_rates jsonb），从未被撤。
	// 纯 SELECT、范围只从主体授权快照推导；只读故无 kill-switch flag，无条件注册。
	quoteRuntime, err := newAdminQuoteRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读审计日志观测端点（列表），权限 audit.read。
	auditRuntime, err := newAdminAuditRuntime(
		pool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读审计日志批量流式导出端点（NDJSON），权限 audit.read。走只读池
	// （w2cpay_readonly）以贯彻最小权限——该池对 audit.audit_logs 持 SELECT
	// （000004:118），SELECT-only 角色结构上不可变更状态。复用既有审计只读仓储的 keyset
	// 分批原语，零新 SQL、零迁移、零新授权；纯 SELECT、无客户端分页 / 过滤参数、范围只从
	// 主体授权快照推导；只读故无 kill-switch flag，无条件注册（对镜其它只读导出端点）。
	auditExportRuntime, err := newAdminAuditExportRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读人工审查案批量流式导出端点（NDJSON），权限 invoice.read（人工审查复用发票读
	// 权限，无独立权限）。走只读池（w2cpay_readonly）以贯彻最小权限——该池对
	// payments.manual_review_cases 持 SELECT（000004:116），SELECT-only 角色结构上不可
	// 变更状态；000022 的 REVOKE 只 FROM w2cpay_api、从不动 readonly。复用既有人工审查
	// 只读仓储的 keyset 分批原语，零新 SQL、零迁移、零新授权；纯 SELECT、无客户端分页、
	// 接受可选服务端过滤（只收窄）、范围只从主体授权快照推导；只读故无 kill-switch flag，
	// 无条件注册（对镜其它只读导出端点）。
	manualReviewExportRuntime, err := newAdminManualReviewExportRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读受信币种注册表观测端点（列表），权限 setting.read。走只读池
	// （w2cpay_readonly）——该池对 pricing.currencies 持全表 SELECT（000004:112）。
	// 币种是全局平台引用数据（无 merchant 维度），故服务层在 setting.read 基础上
	// 追加平台范围断言（对仅 merchant 范围的授予 fail-closed），SQL 不施加 merchant
	// 过滤。零迁移、零新授权（复用已种子的 setting.read）；纯 SELECT、只接受标准
	// limit/cursor、范围只从主体授权快照推导；只读故无 kill-switch flag。
	currencyReadRuntime, err := newAdminCurrencyRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读受信链上资产注册表观测端点（列表），权限 setting.read。走只读池
	// （w2cpay_readonly）——该池对 chain.chain_assets 持全表 SELECT（000004:117）、
	// 对 pricing.currencies 持全表 SELECT（000004:112，用于 INNER JOIN 暴露公共
	// currency_code）。链上资产同为全局平台引用数据（无 merchant 维度），服务层同样
	// 在 setting.read 基础上追加平台范围断言。keyset 游标以内部 id 构造不透明令牌
	// （复合自然键 chain_id 可超 128 字符 cursor 上限，故不入游标）。零迁移、零新
	// 授权；纯 SELECT、只接受标准 limit/cursor；只读故无 kill-switch flag。
	chainAssetReadRuntime, err := newAdminChainAssetRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读汇率对配置观测端点（列表），权限 setting.read。走只读池
	// （w2cpay_readonly）——该池对 pricing.exchange_rate_pairs 持全表 SELECT
	// （000004:112），并对 pricing.currencies / chain.chain_assets 持全表 SELECT
	// （000004:112 / 117，用于 INNER JOIN 暴露公共 pricing_currency_code 与支付链上
	// 资产的 network/chain_id/asset_code）。汇率对是平台级全局定价/风控配置（无
	// merchant 维度、无新权限——它与币种/链上资产同属"平台引用/配置表"，读授权归属
	// 平台范围的 setting.read），服务层同样在 setting.read 基础上追加平台范围断言。
	// keyset 游标以内部 id 构造不透明令牌（复合自然键为两个内部 UUID，不应暴露、故
	// 不入响应亦不入游标）。零迁移、零新授权；纯 SELECT、只接受标准 limit/cursor；
	// 只读故无 kill-switch flag。
	ratePairReadRuntime, err := newAdminRatePairRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读受信汇率来源（rate provider）注册表端点。走只读池（w2cpay_readonly
	// 保有 pricing.rate_providers 列级 SELECT，000024:2185-2198，不含任何密钥列）；
	// 复用平台级 setting.read + 平台范围断言（rate_providers 无 merchant_id），
	// 零迁移、零新权限。live 健康快照另属运行时态，不在本免迁移只读投影内。
	rateSourceReadRuntime, err := newAdminRateSourceRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读全局汇率报价台账端点。走只读池（w2cpay_readonly 保有
	// pricing.exchange_rate_quotes 列级 SELECT，000004:136-143，不含 source_rates
	// jsonb；currencies/chain_assets 全表 SELECT）；复用平台级 setting.read + 平台
	// 范围断言（报价台账无 merchant_id），零迁移、零新权限。keyset 游标以内部 id
	// 构造不透明令牌并按 id 降序（uuid_v7 时间单调 → 最新优先），区别于按发票
	// invoice.read 1:1 解析的报价详情端点。纯 SELECT、只接受标准 limit/cursor。
	rateQuoteReadRuntime, err := newAdminRateQuoteRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读全局汇率报价台账 NDJSON 流式导出端点。复用只读报价仓储既有的 keyset 分批
	// 原语（无新 SQL），走同一只读池与同一 setting.read + 平台范围断言，服务端在硬性
	// 行数上界内分批流式导出，支持与列表端点同款的可选服务端过滤（只收窄、绝不参与
	// 授权范围），零迁移、零新权限。
	rateQuoteExportRuntime, err := newAdminRateQuoteExportRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读"受信来源 × 汇率对"采集策略配置端点（列表），权限 setting.read。走只读池
	// （w2cpay_readonly 对 pricing.rate_provider_pair_configs 持列级 SELECT，000024，并对
	// pricing.rate_providers / exchange_rate_pairs / currencies / chain.chain_assets 持
	// SELECT 用于 INNER JOIN 暴露公共 provider_code / pricing_currency_code / 支付资产
	// network/chain_id/asset_code）。它是"某受信来源针对某汇率对"的平台级采集策略配置
	// （无 merchant 维度、无新权限——与受信来源 / 汇率对同属平台引用/配置表，读授权归
	// 平台范围的 setting.read），服务层在 setting.read 基础上追加平台范围断言。keyset
	// 游标以内部 id 构造不透明令牌（复合自然键为多个内部 UUID，不入响应亦不入游标）。
	// 零迁移、零新授权；纯 SELECT、只接受标准 limit/cursor；只读故无 kill-switch flag。
	rateProviderPairReadRuntime, err := newAdminRateProviderPairRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读受信来源端点（rate provider endpoint）配置端点（列表），权限 setting.read。走
	// 只读池（w2cpay_readonly 对 pricing.rate_provider_endpoints / rate_providers 持列级
	// SELECT，000024，均不含密列——凭证引用 / TLS SPKI 指纹 / 凭证指纹在 GRANT 层被排除）；
	// 复用平台级 setting.read + 平台范围断言（端点配置无 merchant_id），零迁移、零新权限。
	// keyset 游标以内部 id 构造不透明令牌。纯 SELECT、只接受标准 limit/cursor。
	rateProviderEndpointReadRuntime, err := newAdminRateProviderEndpointRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读 store→wallet 绑定列表（嵌于 merchant 之下），权限 wallet.read（商户维度）。
	// 走只读池（w2cpay_readonly 对 merchant.stores / wallet.store_wallets / wallet.wallets
	// 持全表 SELECT，000004:110-119），零迁移、零新权限；(store_no, wallet_id) keyset
	// 游标，wallet_id 仅入游标不入投影。
	storeWalletReadRuntime, err := newAdminStoreWalletRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读受信来源运行时/健康状态列表，权限 setting.read + 平台范围断言（运行时状态是
	// 平台采集运营视图，无 merchant_id）。走只读池（w2cpay_readonly 对
	// pricing.rate_provider_runtime_states 持全表 SELECT，000024:2247-2249；对
	// rate_providers / rate_provider_pair_configs 持列级 SELECT，均不含密列），零迁移、
	// 零新权限；以内部 pair-config id 构造不透明 keyset 游标。
	rateRuntimeStateReadRuntime, err := newAdminRateRuntimeStateRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读"每店铺·每结算资产"金额后缀策略列表，权限 store.read（商户维度）。走只读池
	// （w2cpay_readonly 对 payments.store_amount_suffix_policies 持全表 SELECT，
	// 000022:194-197；merchant.stores / chain.chain_assets 全表 SELECT，000004），零迁移、
	// 零新权限；后缀金额 ::text 保精度，以内部 id 构造不透明 keyset 游标。
	amountSuffixPolicyReadRuntime, err := newAdminAmountSuffixPolicyRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读钱包每日计数器历史列表（嵌于父钱包 merchant_no + address 之下），权限
	// wallet.read（商户维度）。走只读池（w2cpay_readonly 对 wallet.wallet_daily_counters
	// 持全表 SELECT，000022:194-197，从未撤销），零迁移、零新权限；预留/已确认金额 ::text
	// 保精度，business_date 降序 keyset 游标，wallet_id 仅作 JOIN 键不入投影。
	walletDailyCounterReadRuntime, err := newAdminWalletDailyCounterRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读"店铺 checkout 跨域来源白名单"列表，权限 store.read（商户维度）。走只读池
	// （w2cpay_readonly 对 merchant.store_allowed_origins 与 merchant.stores 持全表 SELECT，
	// 000004:110-111；000017 的 REVOKE 仅作用于 w2cpay_api，readonly 全程无 REVOKE），零
	// 迁移、零新权限；origin.id 仅入不透明游标不进响应，verified_at 可空。
	storeAllowedOriginReadRuntime, err := newAdminStoreAllowedOriginRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读"每店铺 API 调用来源 IP 允许规则"列表，权限 store.read（商户维度）。走只读池
	// （w2cpay_readonly 对 merchant.store_ip_rules 与 merchant.stores 持全表 SELECT，
	// 000004:110-111，全程无 REVOKE），零迁移、零新权限；cidr 以 ::text 规范文本输出，
	// rule.id 仅入不透明游标不进响应。
	storeIPRuleReadRuntime, err := newAdminStoreIPRuleRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	// 只读"每店铺·每钱包·每结算资产·每名义基础金额"金额后缀分配桶容量占用列表，权限
	// store.read（商户维度），用于排障"后缀桶耗尽→新发票拿不到唯一金额→收款失败"。走
	// 只读池（w2cpay_readonly 对 payments.amount_allocation_buckets（000004:115）、
	// merchant.stores（:110）、wallet.wallets（:113）、chain.chain_assets（:117）均持全表
	// SELECT；000022 的 REVOKE 仅作用于 w2cpay_api，readonly 全程无 REVOKE），零迁移、零新
	// 权限；四内部 UUID 全排除、金额 ::text 保精度，bucket.id 仅入不透明游标不进响应。
	amountAllocationBucketReadRuntime, err := newAdminAmountAllocationBucketRuntime(
		readonlyPool,
		authRuntime.protected.Authenticate,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	merchantRuntime, err := newMerchantAuthRuntime(
		pool,
		redisClient,
		apiKeySecretKeyring,
		cfg.DependencyTimeout,
	)
	if err != nil {
		return err
	}
	paymentRuntime, err := newPaymentIntentRuntime(
		pool,
		cfg.PaymentIntent,
		cfg.Secrets.ConfigEncryptionKey,
	)
	if err != nil {
		return err
	}
	defer func() { _ = paymentRuntime.Close() }()
	fulfillmentAckHandler, err := newFulfillmentAckRuntime(
		pool,
		cfg.PaymentIntent.RequestTimeout,
	)
	if err != nil {
		return err
	}
	// F1 gate: the public checkout view route is disabled by default because
	// its read path currently fails with 42501 (payments.invoices SELECT was
	// revoked from w2cpay_api by migration 000022). Construct and mount it only
	// when explicitly enabled via W2CPAY_CHECKOUT_ENABLED, so a disabled or
	// still-broken checkout can never block API startup. Close tolerates nil.
	var checkout *checkoutRuntime
	if cfg.CheckoutEnabled {
		checkout, err = newCheckoutRuntime(
			pool, redisClient, cfg.Secrets.AuthRateLimitKey,
			cfg.PaymentIntent.RequestTimeout,
		)
		if err != nil {
			return err
		}
	}
	defer func() { _ = checkout.Close() }()
	// 取消未入账发票（invoice.cancel）是一条 live 资金路径 mutation：默认关闭，
	// 仅当 W2CPAY_INVOICE_CANCEL_ENABLED 显式开启时才构造并注册路由（fail-closed，
	// 对镜收银台门）。写走 app 池（w2cpay_api 对 payments.cancel_unfunded_invoice
	// 持 EXECUTE），scope 解析走只读池（000022 已从 w2cpay_api 撤销 invoices SELECT）。
	var invoiceCancel *adminInvoiceCancelRuntime
	if cfg.InvoiceCancelEnabled {
		invoiceCancel, err = newAdminInvoiceCancelRuntime(
			pool,
			readonlyPool,
			authRuntime.protected.Authenticate,
			authRuntime.browser,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// 只读 curated 原始汇率观测台账(setting.read + 平台范围)依赖 STAGED 迁移 000058
	// 的 SECURITY DEFINER 函数(post-cutover、ReleaseSchemaMax > 54 才存在),默认关闭,
	// 仅当 W2CPAY_RATE_OBSERVATION_READ_ENABLED 显式开启时才构造并注册路由(fail-closed,
	// 对镜 checkout / invoice-cancel 门)。读走 **app 池**(w2cpay_api 对该函数持 EXECUTE、
	// 对只读池被 REVOKE),函数内 curated 投影排除全部机密载荷与内部 UUID。
	var rateObservationRead *adminRateObservationRuntime
	if cfg.RateObservationReadEnabled {
		rateObservationRead, err = newAdminRateObservationRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED (post-cutover) curated pricing-quote-candidate reader, mounted only
	// when W2CPAY_QUOTE_CANDIDATE_READ_ENABLED is set. Reads through the SECURITY
	// DEFINER function pricing.admin_list_payment_quote_candidates_v1
	// (migrations/000060, post-cutover, ReleaseSchemaMax > 54); default-off and
	// fail-closed, mirroring the checkout / invoice-cancel / rate-observation gates.
	// Reads via the **app pool** (w2cpay_api holds EXECUTE on the function, readonly
	// is REVOKEd), and the definer performs the curated projection excluding every
	// raw evidence payload and internal UUID.
	var quoteCandidateRead *adminQuoteCandidateRuntime
	if cfg.QuoteCandidateReadEnabled {
		quoteCandidateRead, err = newAdminQuoteCandidateRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED (post-cutover) curated payment-reconciliation-finding reader, mounted
	// only when W2CPAY_RECONCILIATION_FINDING_READ_ENABLED is set. Reads through the
	// SECURITY DEFINER function
	// payments.admin_list_payment_reconciliation_findings_v1 (migrations/000061,
	// post-cutover, ReleaseSchemaMax > 54); default-off and fail-closed, mirroring
	// the checkout / invoice-cancel / rate-observation / quote-candidate gates. Reads
	// via the **app pool** (w2cpay_api holds EXECUTE on the function, readonly is
	// REVOKEd), and the definer performs the curated projection excluding every raw
	// evidence payload, sha256 fingerprint and internal UUID.
	var reconciliationFindingRead *adminReconciliationFindingRuntime
	if cfg.ReconciliationFindingReadEnabled {
		reconciliationFindingRead, err = newAdminReconciliationFindingRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED webhook-delivery forensics reader. Reads webhook.deliveries JOIN events
	// JOIN invoices through a SECURITY DEFINER function (migrations/000062) on the
	// app pool: no admin runtime role can read any webhook table directly (readonly
	// lacks even schema webhook USAGE), and the definer performs the curated
	// projection excluding every raw payload, secret_version, lease/lock detail,
	// network IP and internal UUID. Fail-closed: constructed only when explicitly
	// enabled (the function is absent until the post-cutover migration is live).
	var webhookDeliveryRead *adminWebhookDeliveryRuntime
	if cfg.WebhookDeliveryReadEnabled {
		webhookDeliveryRead, err = newAdminWebhookDeliveryRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// Attempt-level drill down of the webhook-delivery ledger, read through the
	// STAGED SECURITY DEFINER function
	// webhook.admin_list_webhook_delivery_attempts_v1 (migrations/000063) on the
	// app pool (no admin runtime role can directly read any webhook table), with
	// the curated projection excluding the raw response body slice, secret_version,
	// lease/lock detail and internal UUIDs. Fail-closed: constructed only when
	// explicitly enabled (the function is absent until the post-cutover migration
	// is live).
	var webhookDeliveryAttemptRead *adminWebhookDeliveryAttemptRuntime
	if cfg.WebhookDeliveryAttemptReadEnabled {
		webhookDeliveryAttemptRead, err = newAdminWebhookDeliveryAttemptRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED webhook-endpoint verification-attempt forensics reader. Reads
	// webhook.verification_attempts JOIN endpoints through a SECURITY DEFINER
	// function (migrations/000064) on the app pool: schema webhook is REVOKE ALL
	// FROM PUBLIC (000030) so no admin runtime role can read any webhook table
	// directly (readonly lacks even schema webhook USAGE), and the definer performs
	// the curated projection excluding the challenge ciphertext/nonce/key-version,
	// URL digest, lease plumbing and internal UUIDs. Fail-closed: constructed only
	// when explicitly enabled (the function is absent until the post-cutover
	// migration is live).
	var verificationAttemptRead *adminWebhookVerificationAttemptRuntime
	if cfg.VerificationAttemptReadEnabled {
		verificationAttemptRead, err = newAdminWebhookVerificationAttemptRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED RBAC role->permission definition reader. Reads auth.roles /
	// auth.permissions / auth.role_permissions through a SECURITY DEFINER function
	// (migrations/000065) on the app pool. Unlike 000058-000064, w2cpay_api can read
	// these three RBAC tables directly (000004:33-37); the definer is a
	// curation/consistency choke point (role-grain, no user->role bindings, no PII,
	// no internal UUID) rather than a privilege barrier. Fail-closed: constructed
	// only when explicitly enabled (the function is absent until the post-cutover
	// migration is live).
	var rbacRolePermissionRead *adminRbacRolePermissionRuntime
	if cfg.RbacRolePermissionReadEnabled {
		rbacRolePermissionRead, err = newAdminRbacRolePermissionRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED system-setting reader. Reads infra.system_settings through a SECURITY
	// DEFINER function (migrations/000066) on the app pool. The definer masks every
	// encrypted value (setting_value -> NULL when is_encrypted or the key matches the
	// credential/URL denylist) at the database boundary so no ciphertext can leave
	// the process. Fail-closed: constructed only when explicitly enabled (the
	// function is absent until the post-cutover migration is live).
	var systemSettingRead *adminSystemSettingRuntime
	if cfg.SystemSettingReadEnabled {
		systemSettingRead, err = newAdminSystemSettingRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// STAGED orphan (UNMATCHED) on-chain-transaction forensics reader. Reads
	// chain.blockchain_transactions filtered to match_status='UNMATCHED' through a
	// SECURITY DEFINER function (migrations/000067) on the app pool. w2cpay_api can
	// read the table directly (000004:48) so the definer is a curation/consistency
	// choke point (excluding raw_payload, canonical addresses and internal UUIDs)
	// rather than a privilege barrier; orphan transactions have no invoice hence no
	// merchant, so the service-layer platform-scope assertion is the sole
	// authorization gate. Fail-closed: constructed only when explicitly enabled (the
	// function is absent until the post-cutover migration is live).
	var orphanTransactionRead *adminOrphanTransactionRuntime
	if cfg.OrphanTransactionReadEnabled {
		orphanTransactionRead, err = newAdminOrphanTransactionRuntime(
			pool,
			authRuntime.protected.Authenticate,
			cfg.DependencyTimeout,
		)
		if err != nil {
			return err
		}
	}
	// Each authentication manager owns a private key copy or a derived key.
	// Wipe the configuration buffers as soon as runtime construction succeeds
	// instead of retaining root secrets for the process lifetime.
	cfg.WipeSecrets()

	gin.SetMode(gin.ReleaseMode)

	router := gin.New()
	// Merchant HMAC binds the exact raw request target. Disable every Gin
	// path-cleaning or redirect behavior that could turn one signed target
	// into another before route dispatch.
	router.RedirectTrailingSlash = false
	router.RedirectFixedPath = false
	router.RemoveExtraSlash = false
	router.UseRawPath = true
	router.UnescapePathValues = false
	// Middleware order is load-bearing. metrics.HTTPMiddleware and AccessLog are
	// both installed OUTSIDE Recovery so they observe the final status of a
	// request even when a downstream panic is recovered (500): an access log line
	// is therefore emitted for panicked requests too, not just the panic log.
	// RequestID runs before Recovery so the access log and the panic log carry
	// the same request id. None of these four touch the database (metrics reads
	// only method / route template / status), so they cannot trip a money-path
	// privilege error.
	metricsRegistry := metrics.New()
	router.Use(metricsRegistry.HTTPMiddleware(), httpserver.AccessLog(logger), httpserver.RequestID(), httpserver.Recovery(logger))
	if err := httpserver.ConfigureTrustedProxies(router, cfg.HTTP.TrustedProxies); err != nil {
		return err
	}
	if err := RegisterAdminAuthRoutes(router, authRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminProtectedRoutes(
		router,
		authRuntime.protected,
	); err != nil {
		return err
	}
	if err := RegisterAdminStepUpRoutes(
		router,
		authRuntime.stepUp,
	); err != nil {
		return err
	}
	if err := RegisterAdminTenantRoutes(
		router,
		tenantRuntime.handlers,
	); err != nil {
		return err
	}
	if err := RegisterAdminWebhookEndpointRoutes(router, webhookEndpointRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminInvoiceRoutes(router, invoiceRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminWalletRoutes(router, walletRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminAuditRoutes(router, auditRuntime.handlers); err != nil {
		return err
	}
	// 静态 /api/admin/v1/audit-logs/export 与列表 /api/admin/v1/audit-logs 均为静态路径
	// （无命名参数），httprouter 下作为不同静态节点天然共存。见
	// admin_audit_export_routes_test.go 的注册期共存断言。
	if err := RegisterAdminAuditExportRoutes(router, auditExportRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminPaymentIntentRoutes(router, paymentIntentReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminPaymentIntentExportRoutes(router, paymentIntentExportRuntime.handlers); err != nil {
		return err
	}
	// 静态 /api/admin/v1/invoices/export 与已注册的 /api/admin/v1/invoices/:invoice_no
	// 命名参数路由处于同一树位置，gin v1.11.0 允许二者共存（静态优先匹配）。见
	// admin_invoice_export_routes_test.go 的注册期共存断言。
	if err := RegisterAdminInvoiceExportRoutes(router, invoiceExportRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminAllocationRoutes(router, allocationRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminManualReviewRoutes(router, manualReviewRuntime.handlers); err != nil {
		return err
	}
	// 静态 /api/admin/v1/manual-review-cases/export 与已注册的
	// /api/admin/v1/manual-review-cases/:case_no 命名参数路由处于同一树位置，gin v1.11.0
	// 允许二者共存（静态优先匹配）；须在详情路由之后注册。见
	// admin_manual_review_export_routes_test.go 的注册期共存断言。
	if err := RegisterAdminManualReviewExportRoutes(router, manualReviewExportRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminWalletComplianceRoutes(router, walletComplianceRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminReservationRoutes(router, reservationRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminQuoteRoutes(router, quoteRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminCurrencyRoutes(router, currencyReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminChainAssetRoutes(router, chainAssetReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRatePairRoutes(router, ratePairReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateSourceRoutes(router, rateSourceReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateQuoteRoutes(router, rateQuoteReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateQuoteExportRoutes(router, rateQuoteExportRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateProviderPairRoutes(router, rateProviderPairReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateProviderEndpointRoutes(router, rateProviderEndpointReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminStoreWalletRoutes(router, storeWalletReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminRateRuntimeStateRoutes(router, rateRuntimeStateReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminAmountSuffixPolicyRoutes(router, amountSuffixPolicyReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminWalletDailyCounterRoutes(router, walletDailyCounterReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminStoreAllowedOriginRoutes(router, storeAllowedOriginReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminStoreIPRuleRoutes(router, storeIPRuleReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterAdminAmountAllocationBucketRoutes(router, amountAllocationBucketReadRuntime.handlers); err != nil {
		return err
	}
	if err := RegisterMerchantAuthRoutes(
		router,
		merchantRuntime.handlers,
	); err != nil {
		return err
	}
	if err := RegisterPaymentIntentRoutes(
		router,
		merchantRuntime.authenticator,
		paymentRuntime.handler,
	); err != nil {
		return err
	}
	if err := RegisterFulfillmentAckRoutes(
		router,
		merchantRuntime.authenticator,
		fulfillmentAckHandler,
	); err != nil {
		return err
	}
	if cfg.CheckoutEnabled {
		if err := RegisterCheckoutRoutes(router, checkout.handler); err != nil {
			return err
		}
	}
	if cfg.InvoiceCancelEnabled {
		if err := RegisterAdminInvoiceCancelRoutes(
			router,
			invoiceCancel.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.RateObservationReadEnabled {
		if err := RegisterAdminRateObservationRoutes(
			router,
			rateObservationRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.QuoteCandidateReadEnabled {
		if err := RegisterAdminQuoteCandidateRoutes(
			router,
			quoteCandidateRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.ReconciliationFindingReadEnabled {
		if err := RegisterAdminReconciliationFindingRoutes(
			router,
			reconciliationFindingRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.WebhookDeliveryReadEnabled {
		if err := RegisterAdminWebhookDeliveryRoutes(
			router,
			webhookDeliveryRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.WebhookDeliveryAttemptReadEnabled {
		if err := RegisterAdminWebhookDeliveryAttemptRoutes(
			router,
			webhookDeliveryAttemptRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.VerificationAttemptReadEnabled {
		if err := RegisterAdminWebhookVerificationAttemptRoutes(
			router,
			verificationAttemptRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.RbacRolePermissionReadEnabled {
		if err := RegisterAdminRbacRolePermissionRoutes(
			router,
			rbacRolePermissionRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.SystemSettingReadEnabled {
		if err := RegisterAdminSystemSettingRoutes(
			router,
			systemSettingRead.handlers,
		); err != nil {
			return err
		}
	}
	if cfg.OrphanTransactionReadEnabled {
		if err := RegisterAdminOrphanTransactionRoutes(
			router,
			orphanTransactionRead.handlers,
		); err != nil {
			return err
		}
	}
	health.New(
		func(checkCtx context.Context) error {
			if err := pool.Ping(checkCtx); err != nil {
				return err
			}
			if err := authPool.Ping(checkCtx); err != nil {
				return err
			}
			return readonlyPool.Ping(checkCtx)
		},
		func(checkCtx context.Context) error { return redisClient.Ping(checkCtx).Err() },
		cfg.DependencyTimeout,
	).Register(router)
	// Expose pgxpool saturation gauges for the three pools. The metrics package
	// stays pgx-free: poolStatReader (cmd/api/metrics_pool.go) adapts each pool's
	// live Stat() into the dependency-free metrics.PoolStat at scrape time.
	metricsRegistry.RegisterPoolStats(
		metrics.PoolStatSource{Name: "main", Read: poolStatReader(pool)},
		metrics.PoolStatSource{Name: "auth", Read: poolStatReader(authPool)},
		metrics.PoolStatSource{Name: "readonly", Read: poolStatReader(readonlyPool)},
	)
	metricsRegistry.Register(router)
	router.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error":   gin.H{"code": "NOT_FOUND", "message": "resource not found"},
		})
	})

	server := &http.Server{
		Addr:              cfg.HTTP.Address,
		Handler:           router,
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		MaxHeaderBytes:    cfg.HTTP.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		BaseContext:       func(_ net.Listener) context.Context { return ctx },
	}

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("api listening", slog.String("address", cfg.HTTP.Address))
		serverErrors <- server.ListenAndServe()
	}()

	var listenErr error
	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			listenErr = err
		}
	case <-ctx.Done():
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
		return errors.Join(listenErr, err)
	}
	if listenErr != nil {
		return listenErr
	}
	logger.Info("api stopped gracefully", slog.Duration("shutdown_timeout", cfg.ShutdownTimeout))
	return nil
}
