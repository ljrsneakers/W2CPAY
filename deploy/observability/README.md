# W2CPAY 可观测规则(草案)

本目录是 `internal/metrics` 导出指标的**消费层**:Prometheus 录制规则 + 告警规则,
外加面板规格说明。让本仓已导出的 metrics 产生运营价值(SLO / 告警 / 仪表盘)。

> **状态:草案。** 阈值均为占位符(`〈TODO 校准〉`),须按基线流量实测后定死再启用。
> 落点与阈值由 release-owner 核定。规则由 `tests/ci/promtool-check.sh` 做语法/表达式校验。

## 文件

| 文件 | 内容 |
|---|---|
| `w2cpay-recording.rules.yml` | 10 条录制规则:route 级 p50/p95/p99、平均时延 mean、请求速率、5xx 错误率、4xx 错误率、池饱和度、空池等待速率、获取被取消速率 |
| `w2cpay-alerts.rules.yml` | 8 条告警:目标下线、p95 超阈、错误率、池濒耗尽、空池等待、in-flight 高位、goroutine 泄漏、获取被取消 |

## 消费的指标(逐字对应 `internal/metrics/metrics.go`)

- `w2cpay_http_requests_total{method,route,status}` — counter,流量/错误率分解(唯一带 status 的面)
- `w2cpay_http_request_duration_seconds_{bucket,sum,count}{route}` — histogram,时延 SLO(route-only 控基数)
- `w2cpay_http_requests_in_flight` — gauge(无标签),瞬时并发
- `w2cpay_pgxpool_*{pool}` — 连接池 5 gauge + 3 counter,`pool`∈{main,auth,readonly}
- `go_goroutines` / `go_memstats_*` / `go_info` — 运行时

## 校验

```sh
tests/ci/promtool-check.sh          # 本地(无原生 promtool 时用 pinned prom/prometheus 镜像)
promtool check rules deploy/observability/*.rules.yml   # 有原生 promtool 时
```

CI 中由 `.github/workflows/ci.yml` 的独立 `rules` job 执行(不与 `make validate` 耦合)。

## 使用须知与已知边界(勿踩坑)

1. **直方图是 route-only**:无法按 status 拆时延。错误分解走计数器,时延 SLO 走直方图,二者互补。
2. **默认桶上界 10s**:`histogram_quantile` 对超末桶观测落 `+Inf`,无法区分 11s 与 100s;若真实尾延常 >10s 须扩桶(改代码)。
3. **`in_flight` 是瞬时采样 gauge**:勿对它做 `rate()`。
4. **分位数是桶内线性插值**:低流量时抖动大,`for:` 窗口已给缓冲。
5. **`/metrics` 免鉴权、与业务同端口**:抓取必须靠网络层限内网(内网端口 / IP allowlist / 反代 deny 外网)。它不暴露任何资金字段(仅有界标签计数 + 运行时)。
6. **counter 重启归零**:与 `rate()` 兼容;进程重启后 rate 有一次性凹陷,属正常。
7. **panic 语义**:panic 被 Recovery 兜成 `status="500"`,已被 `W2cpayApiHighErrorRate` 覆盖;日志侧有 `request_id` 关联 panic 日志与访问日志。

## 落地路径(供 owner)

1. 先接**录制规则 + 仪表盘**,观察一到两周基线。
2. 据实测把 `〈TODO 校准〉` 阈值定死,再启用告警。
3. `job` 标签对齐实际 `scrape_config` 的 `job_name`。
4. 可将 `promtool check rules` 已作为 CI 门禁(见上);若增删规则文件,`*.rules.yml` glob 自动纳入。

## CI 门禁清单 / gate inventory

本目录已随 CI 门禁增长为多道校验,逐道由 `tests/ci/` 下脚本执行。下表是维护者用的
「哪道门禁查什么」索引(一句话用途)。

| 门禁 | 脚本 | 用途 |
|---|---|---|
| promtool check rules | `tests/ci/promtool-check.sh` | 校验 `*.rules.yml`(录制 9 + 告警 8)的指标名/PromQL/模板注解语法合法。 |
| promtool test rules | `tests/ci/promtool-check.sh`(同脚本) | 跑 `*.test.yml` 单元测试(录制规则求值、告警触发/静默、分位精确落点、零除守卫等)。 |
| observability structural lint | `tests/ci/observability-lint.sh` | 四子检:A 无字面 tab;B grafana-dashboard.json 合法 JSON;C 仪表盘 `job:*:*` 引用⊆录制规则 `- record:` 名(无悬空);D 每条 `- alert:` 在 RUNBOOK.md 有处置小节(告警→手册覆盖)。 |
| amtool check-config | `tests/ci/amtool-check.sh` | 校验 alertmanager.yml 语法 + 所有 route 引用的 receiver 均已定义。 |
| promtool check config | `tests/ci/prom-config-check.sh` | 校验示例 prometheus.yml 骨架 + 递归加载校验其 rule_files 引用。 |
| alerting consistency lint | `tests/ci/alerting-consistency-lint.sh` | 交叉核三产物一致性:C1 每个告警 severity 有显式 AM 路由;C2 AM 抑制规则引用的每个 alertname 都真实存在(防改名后抑制静默失效);C3 RUNBOOK 无孤立告警小节(Check D 的反向);C4 无死路由 severity。 |
| amtool routes test | `tests/ci/amtool-routes-test.sh` | 行为级:逐条告警按 (alertname, severity) 跑 `amtool config routes test`,断言实际派发到预期 receiver(critical→critical / warning→warning),防路由树误嵌套把 critical 发错渠道。 |
| recording-rule integrity lint | `tests/ci/recording-rule-integrity-lint.sh` | 录制规则的反向+依赖不变量:R1 每条 `- record:` 至少被仪表盘或告警消费(消费者刻意不含 `*.test.yml`,防"只有测试、既不上盘也不告警"的死规则);R2 每条告警 expr 引用的 `job:x:y` 录制规则都真实存在(防改名/删除后告警静默永不触发)。纯 bash always-run。 |
| rule/alert test-coverage lint(本批新增) | `tests/ci/rule-test-coverage-lint.sh` | 反向覆盖门:T1 每条 `- record:` 至少被某个 `*.test.yml` 整名引用(有测试);T2 每条 `- alert:` 同理。补 `promtool test rules` 的盲区——它只跑已写的测试,不校验"新增规则是否有人给它写了测试",防零验证规则上线。纯 bash always-run。 |
| RUNBOOK reference lint(本批新增) | `tests/ci/runbook-reference-lint.sh` | RB1:RUNBOOK.md 正文引述的每个 `job:x:y` 录制规则名都真实存在于 `*.rules.yml`(防录制规则改名/删除后手册静默引用死名,故障现场误导 on-call)。刻意只校验 `job:` 录制规则引用(`job=` 选择器/原始指标天然不匹配)。Check D/C3/R2 都未覆盖的方向。纯 bash always-run。 |
| CI wiring lint(本批新增) | `tests/ci/ci-wiring-lint.sh` | 守卫门禁的门禁:W1 每个 `tests/ci/*.sh` 门禁(除 run.sh)都同时接进 run.sh 与 ci.yml 两处(防新增门禁漏接线→永不跑的假绿);W2 两文件里每个 `tests/ci/*.sh` 引用都对应真实文件(防删/改名后悬空调用)。自包含受 W1 约束。纯 bash always-run。 |

## 文件清单 / artifacts

| 文件 | 角色 |
|---|---|
| `w2cpay-recording.rules.yml` | 10 录制规则 |
| `w2cpay-alerts.rules.yml` | 8 告警 |
| `*.test.yml` | promtool 单元测试 |
| `grafana-dashboard.json` | 11 面板 |
| `alertmanager.yml` | 路由 + 抑制(草案占位符) |
| `prometheus.yml` | 示例抓取配置(草案占位符) |
| `RUNBOOK.md` | 8 告警运维手册 |

> **草案边界。** `alertmanager.yml`、`prometheus.yml` 及所有阈值均为草案占位符(见各文件自带的
> `〈TODO 校准〉` 标记),须由 release-owner 按基线流量核定后方可启用,当前**未接入生产**。
