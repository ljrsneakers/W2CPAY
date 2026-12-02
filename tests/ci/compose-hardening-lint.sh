#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-hardening-lint.sh — docker-compose 部署硬化不变量的 compose 侧守卫
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 编码了三类【部署硬化】不变量,它们平时无人复核、一旦被无声删改
#   即静默降低安全姿态,却不会让任何构建/测试变红。本门把它们钉成显式、可回归的项:
#     1) 内网 internal 完整性——数据面网络必须 `internal: true`(不可从宿主/公网路由)。
#     2) x-app-security 加固锚——全体 app 服务复用的安全锚点必须保留四钉硬化。
#     3) 资金运行时 schema 钉——matcher/reconciler 的运行时 schema 版本字面量不得漂移。
#     4) 基线迁移目标一致——base migrate/restore-migrate 的 up-to 目标须与运行时钉同为 "54"。
#
#   本门只读 docker-compose.yml,不启动 docker/compose、不 apply 任何东西。它是纯粹的
#   静态回归门,与 tests/ci/compose-metrics-isolation-lint.sh 同族同风格。
#
# 四条不变量 / the invariants
#   H-NET   (高) 内网 internal 完整性。networks: 区间内,application / api-proxy /
#           database / cache 各自块内必须含 `internal: true`;并且【每个名字含 `-database`
#           的网络】(finality-database-*、discovery-database-*、discovery-database-
#           aggregator/promoter 等)块内也必须含 `internal: true`。白名单 `edge` / `egress`
#           / 名字含 `-egress` 者【允许】非 internal(刻意对外桥,不对它们要求)。任一应为
#           internal 的数据面网络缺 `internal: true` = 该数据面对宿主/公网可路由 → FAIL。
#   H-SEC   (高) x-app-security 加固锚四钉。文件头部的 `x-app-security:` YAML 锚点被全体
#           app 服务经 `<<: *app-security` 复用;它必须保留四钉字面硬化:
#             read_only: true(只读根文件系统)
#             cap_drop 下 `- ALL`(或内联 `[ALL]`,丢弃全部 Linux capability)
#             no-new-privileges:true(禁止 setuid 提权)
#             user: "10001:10001"(非 root 运行)
#           缺任一 = 全体 app 服务硬化姿态被无声削弱 → FAIL。
#   H-SCHEMA(高 · 红线敏感,严格限定) 资金运行时 schema 钉。matcher 与 reconciler 两个
#           服务块的 environment 内,各必须存在【字面】
#             W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION: "54"
#           且该键的值【不得变量化】(该行不得含 `${`)。
#
#           ★★★ H-SCHEMA 红线自律声明(务必逐字遵守)★★★
#             本不变量【只断言 compose 里的字面值 == 既定 status quo "54"】——即
#             docker-compose.yml 自身注释所称的 "Immutable tripwire ... Do not make this
#             operator-overridable"。本门:
#               · 绝【不】读取、连接或校验任何迁移/数据库状态;
#               · 绝【不】apply 任何迁移、SQL 或 compose;
#               · 绝【不】触碰、读取或推理 schema 55/56/57 的 .sql / .go 文件;
#               · 绝【不】触碰 production-release-gate.sh 或任何发布/cutover 编排。
#             它仅仅把"防止 compose 侧无声漂移到别的版本"钉成一个回归项。任何正式 cutover
#             都应在【一次评审变更】里【同时】改 compose 的这个字面值【和】本门的期望值
#             (即把此处的 "54" 改成新版本)——这是刻意的双人闸门,不是本门可以自行放宽的。
#   H-MIGRATE(高 · 红线敏感,承 H-SCHEMA 同款自律) 基线迁移目标一致。base migrate 与
#           restore-migrate 服务的 command 形如 ["up-to","54"];其 up-to 目标须与 matcher/
#           reconciler 运行时钉一致(同为字面 "54"),否则"迁移到 X 而运行时按 Y"的资金路径-
#           schema 错配可无声发生。刻意【只认动词恰为 up-to 的行】(以 `["up-to"` 前缀锚定),
#           从而【排除】candidate-up-to 55/56/57 —— 那是 owner-gated 的 cutover 候选,本门
#           绝不断言/推动它们,亦绝不 apply 任何迁移。
#
# 实现约束 / constraints(与 compose-metrics-isolation-lint.sh 同族)
#   纯 bash + coreutils,无需 docker/compose,永远真跑。解析【只在对应顶层区间内】进行:
#   services: 区间用于 matcher/reconciler 服务块,networks: 区间用于网络块,顶部 x-* 锚点
#   区间用于 x-app-security。服务/网络块按【2 空格缩进、裸冒号结尾的头】切分(其键在更深
#   缩进)。locale 安全:本机 grep -P 报 "supports only unibyte and UTF-8 locales",故
#   【绝不用 grep -P】,一律 grep -E / grep -F / [[:space:]]。`tr -d '\r'` 兼容 CRLF;
#   管道 `|| true` 兜底 pipefail。
#
#   反假绿 / anti-vacuity:docker-compose.yml 缺失/不可读 → 大声 FAIL;networks: 区间解析
#   不出任何网络头 → FAIL;定位不到 x-app-security 锚点块 → FAIL;定位不到 matcher 或
#   reconciler 服务块 → FAIL。绝不空洞通过。
#
# 用法 / usage
#   tests/ci/compose-hardening-lint.sh
#
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"

echo "compose-hardening-lint: checking deployment-hardening invariants in $COMPOSE (internal networks; x-app-security anchor; funding-runtime schema pin; base migrator target)"

if [[ ! -r "$COMPOSE" ]]; then
  echo "  FAIL $COMPOSE is missing or unreadable (cannot verify deployment-hardening invariants)" >&2
  echo "compose-hardening-lint: FAIL" >&2
  exit 1
fi

body="$( tr -d '\r' < "$COMPOSE" || true )"

rc=0

# =============================================================================
# H-NET — 内网 internal 完整性
# =============================================================================
# networks: 区间(从 `^networks:` 到下一个顶层键 `^[A-Za-z]`,即 secrets:),排除顶部 x-*
# 锚点与 services/volumes。网络块按 2 空格缩进、裸冒号结尾的网络头切分;每块记录是否含
# `internal: true`。注释行(`  # ...`)不匹配网络头正则,自然被归入其上一个网络块、不构成
# 新块,不影响判定。
echo "-- H-NET: data-plane networks are 'internal: true' (application/api-proxy/database/cache + every '-database' network) --"

networks="$( printf '%s\n' "$body" | awk '
  /^networks:[[:space:]]*$/ { inreg = 1; next }
  inreg == 1 && /^[A-Za-z]/ { inreg = 0 }
  inreg == 1 { print }
' || true )"

# 每个网络一行:  name<TAB>internalFlag(1=含 internal:true)
net_table="$( printf '%s\n' "$networks" | awk '
  /^  [A-Za-z][A-Za-z0-9_.-]*:[[:space:]]*$/ {
    if (name != "") print name "\t" internal
    name = $0; sub(/^  /, "", name); sub(/:[[:space:]]*$/, "", name); internal = "0"; next
  }
  /^[[:space:]]+internal:[[:space:]]*true[[:space:]]*$/ { if (name != "") internal = "1" }
  END { if (name != "") print name "\t" internal }
' || true )"

n_net="$( { [[ -z "$net_table" ]] && echo 0 || printf '%s\n' "$net_table" | grep -c .; } || true )"
if [[ "${n_net:-0}" -eq 0 ]]; then
  echo "  FAIL H-NET parsed 0 networks under 'networks:' in $COMPOSE (parser broke, or the networks: block" >&2
  echo "         vanished?) — refusing to pass vacuously." >&2
  rc=1
else
  # 需要为 internal 的网络集合 = {application, api-proxy, database, cache} ∪ {名字含 -database}
  missing=""
  while IFS="$(printf '\t')" read -r name internal; do
    [[ -z "$name" ]] && continue
    required=0
    case "$name" in
      application|api-proxy|database|cache) required=1 ;;
    esac
    case "$name" in
      *-database*) required=1 ;;
    esac
    if [[ "$required" -eq 1 && "$internal" != "1" ]]; then
      missing="${missing}${name}"$'\n'
    fi
  done <<< "$net_table"

  if [[ -n "$missing" ]]; then
    echo "  FAIL H-NET data-plane network(s) missing 'internal: true' (reachable from host/public):" >&2
    printf '%s' "$missing" | grep . | sed 's/^/           not-internal: /' >&2 || true
    echo "         every data-plane network must be internal-only; a non-internal data network is a" >&2
    echo "         host/public route into the funding/database plane." >&2
    rc=1
  else
    n_internal="$( printf '%s\n' "$net_table" | awk -F'\t' '$2=="1"{c++} END{print c+0}' || true )"
    echo "  PASS H-NET all required data-plane networks are internal:true ($n_net networks parsed, $n_internal internal)"
  fi
fi

# =============================================================================
# H-SEC — x-app-security 加固锚四钉
# =============================================================================
# 切出文件头部的 `x-app-security:` 锚点块:从 `^x-app-security:` 起,到下一个顶层键
# `^[A-Za-z]`(含下一个 `x-*` 锚点)止。块内断言四钉字面存在。
echo "-- H-SEC: the x-app-security anchor keeps its four hardening nails (read_only / cap_drop ALL / no-new-privileges / non-root user) --"

sec_block="$( printf '%s\n' "$body" | awk '
  /^x-app-security:/ { inblk = 1; next }
  inblk == 1 && /^[A-Za-z]/ { inblk = 0 }
  inblk == 1 { print }
' || true )"

if [[ -z "$sec_block" ]]; then
  echo "  FAIL H-SEC could not locate the 'x-app-security:' anchor block in $COMPOSE (refusing to pass vacuously)" >&2
  rc=1
else
  sec_missing=""

  # 钉①: read_only: true
  if ! printf '%s\n' "$sec_block" | grep -qE '^[[:space:]]+read_only:[[:space:]]*true[[:space:]]*$'; then
    sec_missing="${sec_missing}read_only: true"$'\n'
  fi

  # 钉②: cap_drop 下 `- ALL`(块内 list 项 `- ALL`,或内联 `cap_drop: [ALL]`)
  has_capdrop_all=0
  if printf '%s\n' "$sec_block" | grep -qE '^[[:space:]]+-[[:space:]]+ALL[[:space:]]*$'; then
    has_capdrop_all=1
  elif printf '%s\n' "$sec_block" | grep -qE 'cap_drop:[[:space:]]*\[[[:space:]]*ALL[[:space:]]*\]'; then
    has_capdrop_all=1
  fi
  if ! printf '%s\n' "$sec_block" | grep -qE '^[[:space:]]+cap_drop:' || [[ "$has_capdrop_all" -ne 1 ]]; then
    sec_missing="${sec_missing}cap_drop: - ALL"$'\n'
  fi

  # 钉③: no-new-privileges:true(security_opt 下的字面项)
  if ! printf '%s\n' "$sec_block" | grep -qF 'no-new-privileges:true'; then
    sec_missing="${sec_missing}no-new-privileges:true"$'\n'
  fi

  # 钉④: user: "10001:10001"(非 root 运行)
  if ! printf '%s\n' "$sec_block" | grep -qF 'user: "10001:10001"'; then
    sec_missing="${sec_missing}user: \"10001:10001\""$'\n'
  fi

  if [[ -n "$sec_missing" ]]; then
    echo "  FAIL H-SEC the x-app-security anchor is missing hardening nail(s):" >&2
    printf '%s' "$sec_missing" | grep . | sed 's/^/           missing: /' >&2 || true
    echo "         all app services reuse this anchor via '<<: *app-security'; a dropped nail silently" >&2
    echo "         weakens every one of them." >&2
    rc=1
  else
    echo "  PASS H-SEC x-app-security keeps all four nails (read_only / cap_drop ALL / no-new-privileges / user 10001:10001)"
  fi
fi

# =============================================================================
# H-SEC-COVERAGE — 每个 app 镜像服务【实际被硬化】(锚点消费 OR 内联四钉)
# =============================================================================
# 为什么存在 / why —— "anchor defined but not consumed"(锚点已定义却未被消费)的缺口:
#   H-SEC 只证明 `x-app-security` 锚点【本身】四钉齐全(well-formed),却【绝不】证明真正
#   从 app 镜像构建的服务确实【消费】了它。将来若有人新增一个 app 镜像服务,却既不写
#   `<<: *app-security`、也不内联四钉——它会以 root、可写根文件系统、全 Linux capability
#   运行,而 H-SEC(锚点仍完好)以及其余所有门依旧全绿。锚点定义与锚点消费之间的这道不对称
#   正是本检查要补上的。
#
# 基于【属性】而非【机制】的不变量(避免误报):
#   对每个 app 镜像服务,要求其经由 EITHER `<<: *app-security` OR 内联提供【全部四钉】被硬化。
#   刻意【不】强制必须用锚点—— migrator 们(migrate / migrate-foundation /
#   migrate-finality-repair / migrate-finality-cutover)因需要 restart:"no"、不同的
#   pids_limit / tmpfs size,与锚点的 restart:unless-stopped 冲突,故【内联】硬化,这是合法的。
#   若只认锚点这一【机制】就会把这 4 个合法的内联硬化服务误判为不合规(false positive)。
#
# 定义(以真实文件为准):
#   · app 镜像服务 = services: 下、块内含字面 `image: ${W2CPAY_IMAGE:-w2cpay:local}` 的顶层
#     服务(2 空格缩进、裸冒号结尾的服务头切块)。用 postgres/redis/nginx/admin-web/
#     checkout-web 镜像的服务【不】在范围内(它们各自单独硬化、属基础设施面)。
#   · 某服务块"已硬化" = 块内含 `<<: *app-security`  OR  同时含全部四钉:
#       (a) read_only: true
#       (b) cap_drop 下 `- ALL`(或内联 `cap_drop: [ALL]`)
#       (c) no-new-privileges:true(security_opt 下)
#       (d) user 值为【非 root uid】(非 `root` / `"0"` / `"0:0"`,如 "10001:10001")
#   任一 app 镜像服务两条路径都不满足 → 该服务以 root/可写/全 cap 运行 → FAIL,并打印其名与缺项。
#
# 反假绿 / anti-vacuity:解析出 0 个 app 镜像服务 → 大声 FAIL(解析崩了或 compose 被清空),
#   绝不空洞通过;PASS 行打印已核查的 app 镜像服务计数。
echo "-- H-SEC-COVERAGE: every app-image service is actually hardened (anchor '<<: *app-security' OR inline four nails: read_only / cap_drop ALL / no-new-privileges / non-root user) --"

# 每个 app 镜像服务一行:  name<TAB>anchor<TAB>read_only<TAB>capDropAll<TAB>noNewPriv<TAB>nonRootUser
# 只在 services: 区间内切块(顶部 x-* 锚点在 services: 之前,天然被排除)。服务块按 2 空格缩进、
# 裸冒号结尾的服务头切分;块内深缩进键(4+ 空格)不构成新块。注释行(`  # ...`)不匹配服务头
# 正则,自然归入其上一块、不影响判定。
cov_rows="$( printf '%s\n' "$body" | awk '
  BEGIN { insvc = 0; name = "" }
  function emit() {
    if (name != "" && is_app == 1) {
      capall = ( (capkey == 1 && dashall == 1) || capinline == 1 ) ? 1 : 0
      printf "%s\t%d\t%d\t%d\t%d\t%d\n", name, anchor, ro, capall, nnp, nruser
    }
  }
  /^services:[[:space:]]*$/ { insvc = 1; next }
  insvc == 1 && /^[A-Za-z]/ { emit(); insvc = 0; name = ""; next }
  insvc != 1 { next }
  /^  [a-z][A-Za-z0-9_.-]*:[[:space:]]*$/ {
    emit()
    name = $0; sub(/^  /, "", name); sub(/:[[:space:]]*$/, "", name)
    is_app = 0; anchor = 0; ro = 0; capkey = 0; dashall = 0; capinline = 0; nnp = 0; nruser = 0
    next
  }
  name == "" { next }
  index($0, "image: ${W2CPAY_IMAGE:-w2cpay:local}") > 0 { is_app = 1 }
  /<<:[[:space:]]*\*app-security/ { anchor = 1 }
  /^[[:space:]]+read_only:[[:space:]]*true[[:space:]]*$/ { ro = 1 }
  /^[[:space:]]+cap_drop:/ { capkey = 1 }
  /cap_drop:[[:space:]]*\[[[:space:]]*ALL[[:space:]]*\]/ { capinline = 1 }
  /^[[:space:]]+-[[:space:]]+ALL[[:space:]]*$/ { dashall = 1 }
  index($0, "no-new-privileges:true") > 0 { nnp = 1 }
  /^[[:space:]]+user:[[:space:]]*/ {
    val = $0
    sub(/^[[:space:]]+user:[[:space:]]*/, "", val)
    sub(/[[:space:]]+$/, "", val)
    gsub(/"/, "", val)
    gsub(/'\''/, "", val)
    if (val != "root" && val != "0" && val != "0:0" && val != "") nruser = 1
  }
  END { emit() }
' || true )"

n_app="$( { [[ -z "$cov_rows" ]] && echo 0 || printf '%s\n' "$cov_rows" | grep -c .; } || true )"
if [[ "${n_app:-0}" -eq 0 ]]; then
  echo "  FAIL H-SEC-COVERAGE parsed 0 app-image service(s) (a service block containing" >&2
  echo "         'image: \${W2CPAY_IMAGE:-w2cpay:local}') under services: in $COMPOSE — parser broke or" >&2
  echo "         compose emptied; refusing to pass vacuously." >&2
  rc=1
else
  cov_bad=""
  while IFS="$(printf '\t')" read -r name anchor ro capall nnp nruser; do
    [[ -z "$name" ]] && continue
    # 属性判定:锚点消费即已硬化,无须再看内联四钉(锚点由 H-SEC 保证四钉完好)。
    [[ "$anchor" == "1" ]] && continue
    # 无锚点 → 必须内联齐四钉,否则记下缺项。
    miss=""
    [[ "$ro" != "1" ]] && miss="${miss}read_only:true "
    [[ "$capall" != "1" ]] && miss="${miss}cap_drop:[- ALL] "
    [[ "$nnp" != "1" ]] && miss="${miss}no-new-privileges:true "
    [[ "$nruser" != "1" ]] && miss="${miss}user(non-root) "
    if [[ -n "$miss" ]]; then
      cov_bad="${cov_bad}${name}: no '<<: *app-security' and missing inline nail(s): ${miss}"$'\n'
    fi
  done <<< "$cov_rows"

  if [[ -n "$cov_bad" ]]; then
    echo "  FAIL H-SEC-COVERAGE app-image service(s) not hardened (no anchor AND incomplete inline four-nails):" >&2
    printf '%s' "$cov_bad" | grep . | sed 's/^/           /' >&2 || true
    echo "         every service built from the app image must harden via EITHER '<<: *app-security' OR" >&2
    echo "         inline read_only:true + cap_drop [- ALL] + no-new-privileges:true + a non-root user." >&2
    echo "         an app-image service with neither runs as root, read-write, all-caps while every other" >&2
    echo "         gate stays green — the 'x-app-security defined but not consumed' asymmetry." >&2
    rc=1
  else
    echo "  PASS H-SEC-COVERAGE all $n_app app-image service(s) hardened (anchor or inline four-nails)"
  fi
fi

# =============================================================================
# H-PIDS-COVERAGE — 每个 app 镜像服务【实际声明 pids_limit】(锚点消费 OR 内联整数)
# =============================================================================
# 为什么存在 / why —— 与 H-SEC-COVERAGE 同族的 "asserted-but-unenforced coverage"(已断言
#   却未强制覆盖)缺口:pids_limit 是【防 fork-bomb / PID 耗尽】的纵深防御控制(限制单容器
#   可创建的进程/线程总数)。今天它 100% 被覆盖—— x-app-security 锚点设 `pids_limit: 256`,
#   全体锚点消费者(28 个服务)随之继承;4 个 migrator 因与锚点 restart 语义冲突而【内联】
#   `pids_limit: 64`;init-admin 两者兼具——合计 32/32 已覆盖。但【没有任何门】把这份覆盖
#   钉成回归项:将来若新增一个 app 镜像服务却既不写 `<<: *app-security`、也不内联 pids_limit,
#   它会以【无 PID 上限】运行(单进程可 fork 到耗尽宿主 PID),而其余所有门(含
#   H-SEC-COVERAGE,因该服务可能仍写了四钉)照旧全绿。锚点/内联的这份【已断言却未强制】的
#   不对称,正是本检查要补上的——与 H-SEC-COVERAGE 补锚点四钉覆盖同款。
#
# 基于【属性】而非【机制】的不变量(避免误报):
#   对每个 app 镜像服务,要求其 pids_limit 经由 EITHER `<<: *app-security`(锚点带
#   `pids_limit: 256`)OR 内联 `pids_limit: <整数>` 提供。刻意【不】强制必须用锚点—— migrator
#   们内联 `pids_limit: 64`(与锚点 restart:unless-stopped 语义冲突,须内联),这是合法的;
#   只认锚点这一【机制】会把它们误判为不合规(false positive)。
#
# 反假绿 / anti-vacuity:解析出 0 个 app 镜像服务 → 大声 FAIL(解析崩了或 compose 被清空),
#   绝不空洞通过;PASS 行打印已核查的 app 镜像服务计数。
#
# ★ 红线自律 / red-line self-discipline(承 H-SCHEMA / H-MIGRATE 同款)★
#   本检查【只】读取 docker-compose.yml 的文本;绝【不】读取或 apply 任何迁移 / SQL / DB 状态,
#   绝【不】触碰、读取或推理 schema 55/56/57 的 .sql / .go,绝【不】触碰 production-release-
#   gate.sh 或任何发布 / cutover 编排。它仅把"compose 侧每个 app 镜像服务都声明了 PID 上限"
#   钉成一个纯静态回归项。
echo "-- H-PIDS-COVERAGE: every app-image service declares a pids_limit (anchor '<<: *app-security' sets pids_limit:256, OR inline pids_limit:<int>) — fork-bomb / PID-exhaustion defense-in-depth --"

# 每个 app 镜像服务一行:  name<TAB>anchor<TAB>pids(1=块内含内联 pids_limit:<整数>)
# 复用 H-SEC-COVERAGE 的同款 awk 枚举:只在 services: 区间内切块(顶部 x-* 锚点及其
# `pids_limit: 256` 在 services: 之前,天然被排除)。服务块按 2 空格缩进、裸冒号结尾的服务头
# 切分;块内深缩进键(4+ 空格)不构成新块。注释行(`  # ...`)不匹配服务头正则,自然归入其上
# 一块、不影响判定。
pids_rows="$( printf '%s\n' "$body" | awk '
  BEGIN { insvc = 0; name = "" }
  function emit() {
    if (name != "" && is_app == 1) {
      printf "%s\t%d\t%d\n", name, anchor, pids
    }
  }
  /^services:[[:space:]]*$/ { insvc = 1; next }
  insvc == 1 && /^[A-Za-z]/ { emit(); insvc = 0; name = ""; next }
  insvc != 1 { next }
  /^  [a-z][A-Za-z0-9_.-]*:[[:space:]]*$/ {
    emit()
    name = $0; sub(/^  /, "", name); sub(/:[[:space:]]*$/, "", name)
    is_app = 0; anchor = 0; pids = 0
    next
  }
  name == "" { next }
  index($0, "image: ${W2CPAY_IMAGE:-w2cpay:local}") > 0 { is_app = 1 }
  /<<:[[:space:]]*\*app-security/ { anchor = 1 }
  /^[[:space:]]+pids_limit:[[:space:]]*[0-9]+/ { pids = 1 }
  END { emit() }
' || true )"

n_pids_app="$( { [[ -z "$pids_rows" ]] && echo 0 || printf '%s\n' "$pids_rows" | grep -c .; } || true )"
if [[ "${n_pids_app:-0}" -eq 0 ]]; then
  echo "  FAIL H-PIDS-COVERAGE parsed 0 app-image service(s) (a service block containing" >&2
  echo "         'image: \${W2CPAY_IMAGE:-w2cpay:local}') under services: in $COMPOSE — parser broke or" >&2
  echo "         compose emptied; refusing to pass vacuously." >&2
  rc=1
else
  pids_bad=""
  while IFS="$(printf '\t')" read -r name anchor pids; do
    [[ -z "$name" ]] && continue
    # 属性判定:锚点消费即已声明 pids_limit(锚点带 `pids_limit: 256`),或内联提供整数上限。
    [[ "$anchor" == "1" || "$pids" == "1" ]] && continue
    pids_bad="${pids_bad}${name}"$'\n'
  done <<< "$pids_rows"

  if [[ -n "$pids_bad" ]]; then
    echo "  FAIL H-PIDS-COVERAGE app-image service(s) declare no pids_limit (no '<<: *app-security' AND no inline pids_limit):" >&2
    printf '%s' "$pids_bad" | grep . | sed 's/^/           not-capped: /' >&2 || true
    echo "         every service built from the app image must cap its process count via EITHER" >&2
    echo "         '<<: *app-security' (anchor sets pids_limit:256) OR an inline 'pids_limit: <int>'." >&2
    echo "         an app-image service with neither runs with no PID-exhaustion cap — a single fork-bomb" >&2
    echo "         can exhaust host PIDs — while every other gate stays green (the 'asserted-but-unenforced" >&2
    echo "         pids_limit coverage' asymmetry)." >&2
    rc=1
  else
    echo "  PASS H-PIDS-COVERAGE all $n_pids_app app-image service(s) declare pids_limit (anchor pids_limit:256 or inline) — fork-bomb / PID-exhaustion defense-in-depth locked"
  fi
fi

# =============================================================================
# H-SCHEMA — 资金运行时 schema 钉(红线敏感,见头部自律声明)
# =============================================================================
# 只在 services: 区间内定位 matcher / reconciler 服务块,各断言字面
#   W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION: "54"
# 存在且未变量化(键所在行不含 `${`)。本步骤【不】读取任何迁移/DB 状态、【不】apply 任何
# 东西、【不】触碰 schema 55/56/57 的 .sql/.go 或 production-release-gate.sh。
echo "-- H-SCHEMA: matcher & reconciler pin literal W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION: \"54\" (compose-side status quo; no migration state is read) --"

services="$( printf '%s\n' "$body" | awk '
  /^services:[[:space:]]*$/ { inreg = 1; next }
  inreg == 1 && /^[A-Za-z]/ { inreg = 0 }
  inreg == 1 { print }
' || true )"

check_schema_pin() {
  # $1 = 服务名(matcher / reconciler)
  local svc="$1"
  local block
  block="$( printf '%s\n' "$services" | awk -v s="$svc" '
    $0 ~ ("^  " s ":[[:space:]]*$") { inblk = 1; next }
    inblk == 1 && /^  [A-Za-z]/ { inblk = 0 }
    inblk == 1 { print }
  ' || true )"

  if [[ -z "$block" ]]; then
    echo "  FAIL H-SCHEMA could not locate the '$svc:' service block under services: (refusing to pass vacuously)" >&2
    rc=1
    return
  fi

  local key_lines
  key_lines="$( printf '%s\n' "$block" | grep -nE 'W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION:' || true )"

  if [[ -z "$key_lines" ]]; then
    echo "  FAIL H-SCHEMA '$svc' has no W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION key in its environment" >&2
    rc=1
    return
  fi

  # 值不得变量化:该键所在行不得含 `${`
  if printf '%s\n' "$key_lines" | grep -qF '${'; then
    echo "  FAIL H-SCHEMA '$svc' variablizes the schema version (line contains '\${...}') — the funding" >&2
    echo "         runtime schema must be a fixed literal, not operator-overridable:" >&2
    printf '%s\n' "$key_lines" | sed 's/^/           '"$svc"'-block: /' >&2 || true
    rc=1
    return
  fi

  # 字面值必须恰为 "54"
  if ! printf '%s\n' "$block" | grep -qF 'W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION: "54"'; then
    echo "  FAIL H-SCHEMA '$svc' pins a schema version other than the expected literal \"54\":" >&2
    printf '%s\n' "$key_lines" | sed 's/^/           '"$svc"'-block: /' >&2 || true
    echo "         a cutover must change BOTH this compose literal AND this gate's expected value in a" >&2
    echo "         single reviewed change (this gate never validates migration state — see header)." >&2
    rc=1
    return
  fi

  echo "  PASS H-SCHEMA '$svc' pins literal W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION: \"54\" (not variablized)"
}

check_schema_pin matcher
check_schema_pin reconciler

# =============================================================================
# H-MIGRATE — 基线迁移目标与运行时 schema 钉一致(承 H-SCHEMA 同族·同红线自律)
# =============================================================================
# base migrate / restore-migrate 的 command 形如 ["up-to","54"];其 up-to 目标必须与
# matcher/reconciler 运行时钉的字面 "54" 一致,否则"迁移到 X 但运行时按 Y"的资金路径-
# schema 错配可无声发生。刻意【只匹配动词恰为 up-to 的行】,以 `["up-to"` 前缀锚定,从而
# 【排除】candidate-up-to 55/56/57(owner-gated 的 cutover 候选)。本步骤【不】apply 任何
# 迁移、【不】读取 DB 状态、【不】断言或推动 55/56/57。
echo "-- H-MIGRATE: base migrators pin up-to \"54\" (matches the runtime schema pin; candidate-up-to 55/56/57 excluded) --"

# `["up-to",` 前缀精确排除 `["candidate-up-to",`(后者以 `["c` 起,绝不含子串 `["up-to`)。
upto_lines="$( printf '%s\n' "$body" | grep -E 'command:[[:space:]]*\["up-to",' || true )"
n_upto="$( { [[ -z "$upto_lines" ]] && echo 0 || printf '%s\n' "$upto_lines" | grep -c .; } || true )"
if [[ "${n_upto:-0}" -eq 0 ]]; then
  echo "  FAIL H-MIGRATE found no base 'command: [\"up-to\", ...]' migrator in $COMPOSE" >&2
  echo "         (parser broke, or the base migrator vanished?) — refusing to pass vacuously." >&2
  rc=1
else
  bad_upto="$( printf '%s\n' "$upto_lines" | grep -vE 'command:[[:space:]]*\["up-to",[[:space:]]*"54"\]' || true )"
  if [[ -n "$bad_upto" ]]; then
    echo "  FAIL H-MIGRATE a base migrator pins an up-to target other than \"54\":" >&2
    printf '%s\n' "$bad_upto" | grep . | sed 's/^/           /' >&2 || true
    echo "         base migrate/restore-migrate must target the same schema the runtime pins (\"54\"); a" >&2
    echo "         cutover changes BOTH these literals AND this gate's expected value in one reviewed change" >&2
    echo "         (this gate never applies migrations and never asserts candidate-up-to 55/56/57)." >&2
    rc=1
  else
    echo "  PASS H-MIGRATE all $n_upto base migrator(s) pin up-to \"54\" (candidate-up-to 55/56/57 excluded)"
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "compose-hardening-lint: PASS"
else
  echo "compose-hardening-lint: FAIL" >&2
fi
exit $rc
