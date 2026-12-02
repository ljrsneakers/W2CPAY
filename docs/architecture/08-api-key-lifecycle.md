# API Key 生命周期与一次性 Secret 边界

本文定义 v20 管理端 API Key 创建与吊销边界。API Key 属于 Store，但权限
scope 仍以父 Merchant UUID 为授权范围；公开 HTTP 路径只使用
`merchant_no`、`store_no` 和 `key_id`，不暴露内部 UUID。

`Merchant.status=ACTIVE` 和 `Store.status=ACTIVE` 只是创建凭据的行政前置条件，
不是支付就绪证明。Store 仍须分别完成钱包、汇率、链资产、回调和风险配置。
Store 的计价货币可以是 `FIAT` 或 `CRYPTO`，与 API Key 的签名用途无关。

## 1. 管理端接口

两个写接口都必须先完成管理员 Bearer 认证、实时 Session/RBAC、浏览器
Origin/CSRF 校验、绑定原始请求体的 Step-up，以及 `Idempotency-Key` 校验。

| Method | Path | 权限 | Step-up resource |
|---|---|---|---|
| `POST` | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` | Platform 或父 Merchant `api_key.create` | `STORE`，内部 Store UUID |
| `POST` | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke` | Platform 或父 Merchant `api_key.revoke` | `API_KEY`，内部 API Key UUID |

创建请求体是精确对象，不接受未知字段、重复字段、浮点数或宽松类型：

```json
{
  "permissions": ["payment_intent.create"],
  "allowed_ips": ["203.0.113.10/32"],
  "expires_at": "2027-07-30T00:00:00Z",
  "reason": "Issue production checkout credential"
}
```

- v20 只允许规范权限数组 `["payment_intent.create"]`；
- `allowed_ips` 必须是无重复、规范化 CIDR，并按 CIDR 规范文本的字节序
  （PostgreSQL `COLLATE "C"` / Go `sort.Strings`）排序；IPv4-mapped IPv6 和
  完全落在 `::/96` 内的 IPv4-compatible IPv6 prefix 一律 fail closed，避免
  PostgreSQL 与 Go 对同一地址产生不同文本；空数组表示 Key 本身不再缩小来源，
  但未来商户 HMAC 入口仍须与 Store IP 规则取交集；
- `expires_at` 可省略；存在时必须是未来的 UTC canonical RFC 3339Nano（`Z`）
  时间，最多保留 6 位小数且纳秒值必须能被 1000 整除；7 位及以上小数、
  非规范文本、非 UTC 或纳秒余数一律在 HTTP/Service 边界拒绝，避免
  PostgreSQL `timestamptz` 微秒精度提交后使幂等快照比较失配；
- Merchant 和 Store 必须同时为 `ACTIVE`。

首次成功返回 `201`，Secret 只在该响应中出现：

```json
{
  "success": true,
  "data": {
    "api_key": {
      "merchant_no": "m_example",
      "store_no": "s_checkout",
      "key_id": "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567",
      "secret_fingerprint": "0123456789abcdef",
      "permissions": ["payment_intent.create"],
      "allowed_ips": ["203.0.113.10/32"],
      "status": "ACTIVE",
      "version": 1,
      "created_at": "2026-07-30T12:00:00Z",
      "updated_at": "2026-07-30T12:00:00Z"
    },
    "api_secret": "w2c_sk_live_<base64url-no-padding>",
    "secret_disclosed": true
  }
}
```

相同 Store、相同 `Idempotency-Key`、相同原始请求体的重放返回 `200` 和
`X-W2CPay-Idempotent-Replayed: true`，但绝不再次显示、解密或恢复 Secret：

```json
{
  "success": true,
  "data": {
    "api_key": {},
    "secret_disclosed": false,
    "recovery_action": "create_new_key_then_revoke_old"
  }
}
```

首次响应若在网络中丢失，操作者必须创建新的 Key、切换独立站配置，再吊销旧
Key。系统不提供“查看旧 Secret”、下载备份或幂等重放重新显示。

吊销请求体只有 CAS 版本和原因：

```json
{
  "expected_version": 1,
  "reason": "Credential exposure incident"
}
```

吊销不依赖父 Merchant/Store 当前是否 `ACTIVE`，以保证事故响应不会被行政状态
阻塞。首次执行和精确幂等重放都返回 `200`；版本、状态或幂等冲突返回可区分的
`409`。

创建和吊销响应都设置 `Cache-Control: no-store` 与 `Pragma: no-cache`。浏览器
后台不得把 `api_secret` 写入 Local Storage、日志、遥测或错误上报。
`reason` 与 `User-Agent` 会进入持久化 Audit，因此 Go 入口和数据库命令都会
拒绝明显的 API Secret、Authorization/Bearer、compact JWT 及常见
secret/password/token assignment 形态；操作员只能填写不含任何凭据的处置说明。

## 2. 标识符和 Secret

- `api_keys.id`：Go 预生成的 UUIDv7；
- `issuance_id`：Go 为每次创建尝试预生成的 UUIDv7，仅用于一次性披露判定；
- `key_id`：`w2c_pk_live_` 加 20 个随机字节的 RFC 4648 Base32 小写、
  无 padding 编码，共 32 个后缀字符；
- `api_secret`：`w2c_sk_live_` 加 32 个随机字节的 Base64URL 无 padding 编码；
- `secret_hash`：完整 Secret carrier 的 SHA-256；
- `secret_fingerprint`：上述 digest 前 8 字节的小写十六进制，共 16 字符。

创建服务先解析经授权的 Merchant/Store UUID，再生成 API Key UUID、issuance UUID、
公开 key_id 和 Secret。数据库函数在同一事务中重新解析公开引用、锁定父对象、
复核实时 RBAC、消费 Step-up、比较幂等请求并写入 Key、响应快照和 Audit。

只有数据库明确返回 `CREATED`、非 replay，而且返回的 `issuance_id` 与本次尝试
完全相同，HTTP 层才可披露本次内存中的 Secret。数据库错误、超时、客户端取消、
不确定提交、返回字段异常或 issuance 不匹配都必须先擦除明文并返回失败，不能
冒险显示 Secret。重放返回的是最初数据库行的 issuance ID，因此本次新生成的
Secret 必然被擦除。

`issuance_id`、ciphertext、nonce、hash、KEK version 和 envelope version 不进入
公开 metadata、Audit JSON、幂等响应快照、日志或错误响应。

## 3. 密钥信封

API Key 使用独立的外部 KEK keyring，不复用 JWT、管理员 MFA、配置加密或限流
密钥。keyring 文件格式为：

```text
1=<64 lowercase hex characters>
2=<64 lowercase hex characters>
```

环境变量：

```text
W2CPAY_API_KEY_KEK_KEYRING_FILE=/run/secrets/api_key_kek_keyring
W2CPAY_API_KEY_KEK_ACTIVE_VERSION=2
```

直接环境变量 `W2CPAY_API_KEY_KEK_KEYRING` 被禁止。每个 KEK 必须恰好 32 字节，
版本为正整数且材料不得重复；文件必须是非符号链接的普通文件，在 Unix 上不得
允许 group/world 写入。

运行时不保存原始 KEK，只保存按用途和版本派生的 AES-256 key。新 Secret 使用
active version；历史版本只用于解密既有信封。算法为 AES-256-GCM，nonce 固定
12 字节，envelope version 为 1。长度前缀 AAD 同时绑定：

- envelope version；
- KEK version；
- Merchant UUIDv7；
- Store UUIDv7；
- API Key UUIDv7；
- 公开 `key_id`。

因此复制 ciphertext/nonce 到另一 Merchant、Store、API Key 或公开 key_id
上下文会导致认证失败。API 启动时从数据库的窄只读函数取得所有实际使用中的
`secret_key_version`；keyring 缺少任何一个版本时 API 必须拒绝启动。

## 4. v20 轮换模型

v20 不原地替换某一行的 Secret ciphertext。凭据轮换流程是：

1. 创建一条具有新 `key_id` 和新 Secret 的 API Key 行；
2. 把新凭据安全配置到独立站；
3. 验证独立站已切换；
4. 用旧 Key 的 `expected_version` 吊销旧行。

这个模型保留清晰的 Audit、回滚和事故响应轨迹。真正的 grace period、凭据
version table 和批量重新加密属于后续版本，不能用无审计的 ciphertext UPDATE
模拟。

外部 KEK 轮换与凭据轮换不同：先在 keyring 增加新版本并部署到全部 API
实例，再把 active version 指向新版本。删除历史 KEK 前必须确认数据库不再引用
该版本；否则下一次启动会 fail closed。

## 5. 当前能力边界

v20 只开放管理员创建、metadata 查询和 CAS 吊销。商户侧
`X-API-Key/X-Timestamp/X-Nonce/X-Signature` 验签与
`POST /api/v1/payment-intents` 尚未因此自动变为可用。后续 HMAC 入口必须：

- 对未知、撤销、过期和错误签名统一走进程内 dummy HMAC 并返回一致的 `401`；
- 对数据库或 KEK 故障返回 `503`，不得伪装成错误凭据；
- 只有签名正确后才消费 Nonce；
- 再次验证 Store 状态、权限和 Store/Key IP 规则交集。

在上述商户入口、钱包/汇率/链监听和 Webhook 闭环完成前，不得把
`ACTIVE` Store 或已创建 API Key 宣称为生产支付就绪。
