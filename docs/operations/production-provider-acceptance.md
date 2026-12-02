# Production 双 Provider 上线验收（V41）

## 结论边界

V41 验收包是一个短期、双签名的生产启动门禁。它验证 Manifest、Provider Key
fingerprint、外部故障域证据声明和数据库激活快照是否完整、一致、未过期且未被签名后
修改。它不能自行证明供应商法律主体、实际控制人、CNAME 背后的节点、云账户、ASN、
后端实现或网络路径真实独立。相关材料必须由审核人员向供应商、云平台、网络运营方和
内部基础设施系统独立取证。

## 验收包组成

每次生产启动使用一套新的、最长一小时有效的验收包：

1. Collector A/B 独立性 Manifest；
2. A/B 外部证据文件；
3. Migration 42 Verifier 导出的数据库 ACTIVE 激活快照；
4. 绑定上述五个文件 SHA-256 的 Acceptance Report；
5. 两名不同审核人对 Report 的 detached signature。

这些短期文件放在部署主机 `deploy/discovery/attestations/`，该目录不进入 Git 或 Docker
Build Context。任何文件缺失、软链接、空文件、字段重复、额外字段、摘要漂移、过期、
签名错误或 A/B 故障域碰撞都会拒绝启动。审核公钥及 pin 不属于验收包，必须预先
安装到固定 `/etc/w2cpay/discovery-trust/`。

## 外部证据采集

A/B evidence 使用 `verify-provider-independence-attestation.sh` 定义的 canonical
`key=value` 格式，至少包括：

- Endpoint Origin 及当时规范化的 `resolved_ip_set`；
- DNS 解析原始报告摘要；
- ASN 与 RIR/BGP 查询报告摘要；
- 宿主机出口策略、路由或代理策略摘要；
- 云账户/项目/订阅控制面证据摘要；
- Provider 法律运营主体证据摘要；
- 节点或后端实现来源证据摘要；
- 采集时间与不超过 24 小时的有效期。

脚本保守要求 A/B 的 IP 集、ASN 以及上述每类证据摘要都不同。不同值只是“未检测到
碰撞”，不是独立性证明。审核人应另外检查 CNAME 链、Anycast/CDN、同一母公司、相同
云组织、共享 API 网关、共同节点软件供应链和同一宿主机 NAT 等隐藏关联。

证据文件不得包含 API Key、Authorization Header、Cookie、DSN 密码或完整 Provider
响应。只保存经审批的非秘密标识和原始材料 SHA-256；原始材料进入访问受控的外部案件
系统，并由 `case:`/ticket 关联。

## 数据库激活快照

数据库 Attestation 必须来自将要启动的生产数据库，不得手工猜测。Migration 42 的
专用 `w2cpay_activation_verifier_login` 只有
`chain.verify_production_activation_v1` EXECUTE 权限，无底表 SELECT/写权限；实时函数
重新检查 Attestation、Request fingerprint、Failure Drill report digest、Security 与
Operations approval IDs、有效期、A/B 当前配置版本、Slot Binding 和未撤销 Manifest。
查询至少确认：

- schema version 精确为 `40` 且 migration 非 dirty；
- 两个 Collector binding 均为 ACTIVE，Slot、LOGIN、Provider Group、Manifest 版本正确；
- Manifest 未撤销且在有效期内；
- Endpoint 为 ACTIVE `API_KEY_HEADER`；
- Endpoint 的 Credential Ref、fingerprint 和配置版本与对应 Slot 的部署材料一致；
- A/B operator、trust root、infrastructure control、credential fingerprint 不相同；
- Aggregator 与 Promoter binding 仍为各自独立数据库身份。

导出文件固定包含 schema version `42`、Attestation/Request/两个 Approval UUID、
Request fingerprint、Failure Drill report digest、A/B Group/Manifest UUID、当前 Group
config version 和 epoch expiry。Production launcher 不接受超过数据库合同上限
30 天的 Attestation；V43 在剩余 24 小时时进入 `EXPIRING` 告警，到期后数据库 Claim
门禁会 fail closed，必须重新取证和审批。Launcher 先验证其被 Acceptance Report 双签绑定，随后
使用 root-owned `0400/0600` libpq service file 实时调用 Migration 42 verifier，并要求
返回值逐字段相等。数据库密码只由 libpq 从 service file 读取，不进入命令行或环境变量。

## 双人签名

两个审核人应使用不同、受控的离线私钥。Report 中的 reviewer identity 必须不同。
信任公钥和其 SHA-256 pin 必须预先放在 root-owned、`0400/0444` 的固定
`/etc/w2cpay/discovery-trust/` 路径，不能由验收包或环境变量替换。Report 绑定 Manifest、A/B evidence 和 DB
Attestation 的文件 SHA-256，然后分别签名：

```sh
openssl dgst -sha256 -sign reviewer-a-private.pem \
  -out reviewer-a.sig acceptance-report.env
openssl dgst -sha256 -sign reviewer-b-private.pem \
  -out reviewer-b.sig acceptance-report.env
```

私钥不得放入验收目录、仓库、容器、CI Artifact 或部署服务器。签名后修改任一输入时，
必须重新生成 Report、重新人工审核并由两人重新签名。

## 启动和失败处理

### 只读机器验收接口

`deploy/discovery/provider-acceptance-preflight.sh` 将生产拓扑/DSN 隔离、双签外部
独立性证据和实时数据库激活验证组合为一个只读门禁。它不连接 TRON Provider、不生成
证据，也不执行激活。成功只输出一行 `status=PASS` 的 JSON；任何输入缺失、证据过期、
签名/摘要不匹配、A/B 法律/网络/云账户/实现/出口或凭据故障域碰撞、DSN/LOGIN 不隔离，
以及实时激活不一致，均输出一行 `status=BLOCKED` JSON 并返回非零。

Production release gate 强制调用此接口，因此仅有数据库中的 ACTIVE 状态不再足以发布。
脚本的 PASS 只证明提交的、双签且未过期的验收包满足机器合同，不将声明提升为真实世界
独立性事实；原始外部材料仍必须由两名审核人独立取证和保管。

只允许执行：

```sh
./deploy/discovery/start-production-discovery.sh
```

Launcher 依次验证数据库身份/DSN 隔离、Provider Key 文件与 Manifest fingerprint、
Credential Ref、预钉信任根下的 V41 双签名验收包，以及 Migration 42 实时数据库
Attestation。全部通过后，`INDEPENDENCE_REVIEWED` 只存在于
该 launcher 的子进程环境，随后启动 Collector A/B、Aggregator 和 Promoter。
`.env.example` 的验收路径指向不存在的 `BLOCKED-*` 文件，默认 Compose/Profile 和
`W2CPAY_DISCOVERY_PRODUCTION_GATE=BLOCKED` 均保持 fail closed。

验收失败时不得手工导出 Gate、直接运行 profile、复用旧 Report 或放宽脚本。应重新
采集对应材料并重复双人审批。即使验收全部通过，也只表示上线前证据包通过检查；链上
付款仍需 Discovery、Promotion、独立 Finality 和 Matcher 全部满足各自安全合同。
