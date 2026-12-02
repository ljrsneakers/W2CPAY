# W2CPAY 告警处置手册(RUNBOOK · 草案)

> **状态:草案(DRAFT)。** 本手册与 `w2cpay-alerts.rules.yml` 配套消费:告警触发后,
> 值班同学按对应小节排障。**所有阈值仍为占位符,须按基线流量实测后校准 —— 见每条的
> 〈TODO 校准〉。** 建议先接录制规则 + 仪表盘观察一到两周基线,再定死阈值并启用告警,
> 避免首日告警风暴。每个 `##` 小节标题**逐字**等于告警名,`tests/ci/observability-lint.sh`
> 的 Check D 会据此校验"每条告警都有手册条目",增删告警须同步增删本文件小节。

## 系统前提(排障通用背景)

- **非托管 / watch-only(TRON-USDT)**:本系统只做链上观测与对账,**不持有私钥、不发起任何资金转移**。
  因此**任何告警的处置动作里都不包含"动钱/退款/转账"** —— 修复面永远是服务可用性、时延、连接池与运行时,资金链路本身无手动操作项。
- **连接池 pgxpool 分三路**:`pool` ∈ `{main, auth, readonly}`。main=资金/业务主库池,auth=鉴权/会话池,readonly=只读查询池。
  告警多带 `pool` 标签,先看**是哪一路**,三路根因与影响面不同。
- **日志用 `request_id` 串联**:访问日志、panic 日志、慢请求日志均带 `request_id`;
  告警定位到某 `route` 后,用 `request_id` 在日志里下钻单请求。响应头也回写该 id,商户可见。
- **`/metrics` 免鉴权、与业务同端口、仅内网可达**:诊断命令 `curl -s http://<内网地址>/metrics | grep ...`
  须在内网/容器内执行;该端点不暴露任何资金字段,只有有界标签计数 + 运行时指标。
- **Grafana 仪表盘**:`grafana-dashboard.json`(标题「W2CPAY API 可观测(草案)」),
  面板:HTTP 时延分位 p50/p95/p99、请求速率、5xx 错误占比、pgxpool 占用率、pgxpool 空池等待速率、在途请求 in-flight、Goroutines。

---

## W2cpayApiTargetDown

- **含义 / 触发条件**:`up{job="w2cpay-api"} == 0` 持续 `2m`。Prometheus 连续 2 分钟抓不到 API 实例(scrape 目标下线)。
- **严重度与首要影响**:**critical**。该实例对外不可用 —— 收银台/对账 API 请求会失败或被负载均衡摘除;若多实例同时 down 则全站不可用。
- **首步诊断**:
  1. 看告警 `{{ $labels.instance }}` 是**单实例**还是**全部实例**。
  2. 内网直连该实例:`curl -sS -m 3 http://<instance>/metrics | head` 是否有响应;进程是否存活、端口是否在听。
  3. 若进程活着但 `/metrics` 不通,查是网络/反代/防火墙层,而非应用层。
  4. 结合最近发布/重启记录与容器编排事件(OOMKilled / CrashLoopBackOff)。
- **常见根因**:
  - 进程崩溃 / OOM 被杀 / 容器重启中。
  - 刚发布导致端口或健康检查配置漂移,实例未就绪。
  - 网络分区、反代/安全组变更把 Prometheus→实例 的抓取路径切断(实例其实活着)。
  - Prometheus 侧 `scrape_config` 的 `job_name`/目标发现配置漂移(误报,实例正常)。
- **处置 / 升级**:
  - 单实例:确认健康实例仍在承接流量,重启/重建该实例;查崩溃日志定位根因。
  - 全部实例:立即 page on-call,按发布回滚流程处理最近一次变更;确认 DB/依赖是否是共因。
  - **非托管系统,无任何资金操作**;恢复目标是让实例重新可被抓取并对外服务。

## W2cpayApiHighLatencyP95

- **含义 / 触发条件**:`job:w2cpay_http_request_duration_seconds:p95 > 0.75`(秒,〈TODO 校准〉)持续 `10m`。
  某 `route` 的 p95 时延连续 10 分钟超阈。
- **严重度与首要影响**:**warning**。用户侧变慢;若持续恶化易演变为超时、上游取消(见 `W2cpayPgxpoolCanceledAcquire`)与错误率上升。
- **首步诊断**:
  1. 打开面板「HTTP 时延分位 p50/p95/p99 (by route)」,看**是哪个 `route`**、是 p95 还是连 p50 都抬(全面变慢 vs 尾部长尾)。
  2. 对照面板「请求速率 (by route)」判断是否**流量激增**导致的排队。
  3. `curl -s .../metrics | grep w2cpay_http_request_duration_seconds_bucket` 看桶分布;注意默认桶上界 **10s**,超末桶落 `+Inf`,无法区分 11s 与 100s。
  4. 若疑似 DB 慢:对照面板「pgxpool 占用率 (by pool)」与空池等待,定位是哪一路池(main/auth/readonly)。
  5. 用该 route 的慢请求 `request_id` 在日志里下钻单请求耗时构成。
- **常见根因**:
  - 下游/DB 慢查询或锁等待;连接池饱和导致获取连接排队。
  - 流量激增超出容量,请求排队(常伴 in-flight 升高)。
  - 某 route 引入低效代码路径(最近发布)。
  - TRON 节点/链上数据源变慢,拖累依赖它的观测 route。
- **处置 / 升级**:
  - 定位到 route + 池后,针对性处理:扩容、优化慢查询、检查最近发布。
  - 低流量时分位抖动大属正常(桶内线性插值);`for: 10m` 已给缓冲,先确认是持续而非毛刺。
  - 持续恶化或伴随错误率上升 → 升级 on-call。**无资金操作。**

## W2cpayApiHighErrorRate

- **含义 / 触发条件**:`job:w2cpay_http_requests_5xx:ratio5m > 0.05`(5%,〈TODO 校准〉)持续 `5m`。
  某 `route` 近 5 分钟 5xx 占比连续 5 分钟超阈。
- **严重度与首要影响**:**critical**。服务端在报错,商户请求失败;资金对账/收银台若受影响会直接影响业务可用性。
- **首步诊断**:
  1. 打开面板「5xx 错误占比 (by route)」,锁定**哪个 route** 在报 5xx。
  2. 对照最近**发布/配置变更**时间线 —— 错误率阶跃上升多与一次变更相关。
  3. 用该 route 报错请求的 `request_id` 在日志下钻:是应用异常、panic(Recovery 兜成 `status="500"`,已被本告警覆盖),还是下游/DB 报错。
  4. 对照 pgxpool 面板与 `W2cpayApiTargetDown`/DB 可用性,判断是否依赖故障导致的 5xx。
  5. `curl -s .../metrics | grep 'w2cpay_http_requests_total{.*status="5'` 交叉确认。
- **常见根因**:
  - 最近发布引入 bug / 配置错误。
  - DB 或连接池不可用/超时,handler 抛 5xx。
  - panic 被 Recovery 捕获记为 500(日志有 request_id 关联)。
  - 依赖(auth 库、TRON 数据源)故障。
- **处置 / 升级**:
  - 若与最近发布强相关 → 优先回滚,立即 page on-call。
  - 定位到具体 route + 根因后修复;确认是否只影响非关键 route。
  - 与 4xx 区分:4xx(面板「5xx 错误占比」旁的 4xx 录制规则)多为调用方问题,不由本告警覆盖。
  - **非托管,无资金动作**;目标是把 5xx 压回阈值下。

## W2cpayPgxpoolNearExhaustion

- **含义 / 触发条件**:`job:w2cpay_pgxpool_saturation:ratio > 0.90`(〈TODO 校准〉)持续 `5m`。
  某 `pool` 的 已获取连接/最大连接 占用率连续 5 分钟 >90%,接近上限。
- **严重度与首要影响**:**warning**。池将耗尽 —— 逼近后新请求会在获取连接处排队(空池等待),进而时延与错误率上升。属**领先信号**。
- **首步诊断**:
  1. 打开面板「pgxpool 占用率 (by pool)」,确认**是哪一路池**(main/auth/readonly)接近饱和。
  2. 同时看面板「pgxpool 空池等待速率 (by pool)」与 `W2cpayPgxpoolEmptyAcquire`:是否已经开始空池等待(饱和已产生实际排队)。
  3. 对照 `W2cpayPgxpoolCanceledAcquire`:是否已出现获取被取消(滞后信号,说明已在伤害请求)。
  4. `curl -s .../metrics | grep w2cpay_pgxpool_` 看该池 acquired/max/idle 具体数值。
  5. 对照请求速率与时延面板:是流量涨了,还是连接被慢查询/泄漏长期占用未归还。
- **常见根因**:
  - 流量激增,并发超过池容量。
  - 慢查询/长事务长期占用连接不归还。
  - 连接泄漏(取用后未 Release)。
  - 池 max 配置相对流量偏小。
- **处置 / 升级**:
  - 定位到具体池后:短期扩容/提升 max(须评估 DB 侧连接上限),中期治理慢查询/泄漏。
  - 若 main 池饱和影响资金对账路径,优先级更高。
  - 尚未出现空池等待时属预警,`for: 5m` 内先确认趋势;已伴随 EmptyAcquire/CanceledAcquire → 升级。**无资金操作。**

## W2cpayPgxpoolEmptyAcquire

- **含义 / 触发条件**:`job:w2cpay_pgxpool_empty_acquire:rate5m > 0` 持续 `5m`。
  某 `pool` 出现"从空池等待获取连接"的事件速率 >0(即已经在排队拿连接)。
- **严重度与首要影响**:**warning**。请求已在连接获取处排队等待 —— 是饱和转化为实际时延的**领先信号**,继续恶化会拉高 p95 与错误率。
- **首步诊断**:
  1. 打开面板「pgxpool 空池等待速率 (by pool)」,确认**是哪一路池**且速率量级。
  2. 联动面板「pgxpool 占用率 (by pool)」/`W2cpayPgxpoolNearExhaustion`:占用率是否也已逼近上限(通常两者同现)。
  3. 看面板「HTTP 时延分位」是否已被带高(排队已伤到用户)。
  4. `curl -s .../metrics | grep w2cpay_pgxpool_empty_acquire_count_total` 交叉确认计数在增长。
  5. 与 `W2cpayPgxpoolCanceledAcquire` 一起看:等待是否进一步升级为被取消。
- **常见根因**:
  - 池接近/达到饱和(见 NearExhaustion 的根因:流量、慢查询、泄漏、max 偏小)。
  - 突发并发尖峰,瞬时把空闲连接抽干。
  - DB 变慢,连接归还变慢,可用连接不足。
- **处置 / 升级**:
  - 与 `W2cpayPgxpoolNearExhaustion` 同源处置:定位池 → 治理慢查询/泄漏 / 评估扩容。
  - 若 rate 持续且伴随时延/错误率上升,升级 on-call。
  - **非托管,无资金操作**;目标是消除空池等待。

## W2cpayApiHighInFlight

- **含义 / 触发条件**:`w2cpay_http_requests_in_flight > 200`(〈TODO 校准〉)持续 `5m`。
  瞬时在途(并发处理中)请求数连续 5 分钟高于阈值。**该指标无标签、是瞬时采样 gauge,切勿对它做 `rate()`。**
- **严重度与首要影响**:**warning**。并发堆积 —— 通常意味着请求处理变慢(积压)或流量激增;是容量/时延压力的综合信号。
- **首步诊断**:
  1. 打开面板「在途请求 in-flight (瞬时)」看堆积趋势与量级。
  2. 判因二选一:对照「请求速率 (by route)」看是否**流量真涨**;对照「HTTP 时延分位」看是否**处理变慢导致积压**(速率没涨但 in-flight 涨=变慢)。
  3. 联动 pgxpool 占用率/空池等待:并发堆积常与连接池饱和互为因果。
  4. `curl -s .../metrics | grep w2cpay_http_requests_in_flight` 读取瞬时值。
- **常见根因**:
  - 流量激增。
  - 下游/DB 变慢导致每个请求驻留更久,并发累积。
  - 连接池饱和,请求卡在获取连接。
  - 某 route 出现长耗时/挂起请求。
- **处置 / 升级**:
  - 先区分"流量涨"还是"变慢":前者评估扩容/限流,后者按 `W2cpayApiHighLatencyP95` 流程查慢因。
  - 联动池告警一并处置。
  - 持续高位且伴时延/错误率上升 → 升级。**无资金操作。**

## W2cpayApiGoroutineLeak

- **含义 / 触发条件**:`go_goroutines{job="w2cpay-api"} > 2000`(〈TODO 校准〉)持续 `15m`。
  进程 goroutine 数连续 15 分钟高于阈值,疑似泄漏。
- **严重度与首要影响**:**warning**。goroutine 只增不减会持续吃内存,最终可能 OOM / 实例被杀(演变为 `W2cpayApiTargetDown`)。属慢性劣化。
- **首步诊断**:
  1. 打开面板「Goroutines」看曲线形态:**单调上升不回落**=典型泄漏;随流量起伏=正常并发。
  2. 对照「在途请求 in-flight」「请求速率」:高 goroutine 是否只是高并发的伴生(此时未必是泄漏)。
  3. `curl -s .../metrics | grep '^go_goroutines'` 读当前值;必要时(若开放 pprof 且在内网)抓 `goroutine` profile 定位增长栈。
  4. 关联最近发布:泄漏常在某次变更后开始爬升。
- **常见根因**:
  - goroutine 泄漏:启动后阻塞在 channel/锁/未取消的 context 上,永不退出。
  - HTTP/DB 客户端未设超时或未 close,goroutine 挂起。
  - 定时器/watcher 循环创建而不回收。
  - 真高并发下的正常升高(需与泄漏区分)。
- **处置 / 升级**:
  - 确认是单调上升后,关联最近发布,准备回滚;抓 pprof goroutine profile 找根因。
  - 短期缓解:滚动重启受影响实例(重置 goroutine 数),但须记录以便根因治理。
  - 逼近 OOM 风险时升级 on-call。**非托管,无资金操作。**

## W2cpayPgxpoolCanceledAcquire

- **含义 / 触发条件**:`job:w2cpay_pgxpool_canceled_acquire:rate5m > 0` 持续 `5m`。
  某 `pool` 出现"连接获取被取消"的事件速率 >0(等待连接期间 context 被取消:上游超时或客户端断连)。
- **严重度与首要影响**:**warning**。是饱和/慢的**滞后信号** —— 说明请求已经等不到连接就被上游放弃,用户侧已在超时/断连,实际体验已受损。
- **首步诊断**:
  1. 该指标在仪表盘无独立面板,直接查录制规则/裸指标:`curl -s .../metrics | grep w2cpay_pgxpool_canceled_acquire_count_total`(确认哪一路 `pool` 在增长)。
  2. 联动面板「pgxpool 占用率 (by pool)」+「pgxpool 空池等待速率 (by pool)」:通常是 NearExhaustion→EmptyAcquire→CanceledAcquire 的恶化链末端。
  3. 对照「HTTP 时延分位」与 `W2cpayApiHighLatencyP95`:上游超时阈值 vs 实际排队时长,判断是池慢还是上游超时设得过紧。
  4. 用受影响 route 的 `request_id` 在日志确认是超时取消还是客户端主动断连。
- **常见根因**:
  - 连接池饱和 + 空池等待时间超过上游/客户端超时,请求在排队中被取消。
  - DB 变慢导致连接归还慢,等待超时。
  - 上游超时配置过紧,或客户端大量主动断连。
  - 流量尖峰下的瞬时抢连接。
- **处置 / 升级**:
  - 先按 `W2cpayPgxpoolNearExhaustion`/`W2cpayPgxpoolEmptyAcquire` 治理池饱和根因(治本)。
  - 复核上游/客户端超时是否过紧(治标)。
  - 若持续 rate>0 且伴时延/错误率上升,升级 on-call。**非托管,无资金操作。**
