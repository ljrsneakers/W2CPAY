#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-secret-hygiene-lint.sh — docker-compose 环境密钥卫生 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 入库(受版本控制)。它的每个 environment: 块若把明文密钥
#   材料(DB 口令 / JWT 签名密钥 / 配置加密 KEK / 管理员口令 …)直接写成字面量,
#   就等于把机密提交进仓库 —— 对非托管加密支付后端是实打实的泄密 / 供应链事故。
#
#   本仓今日的安全模式是【*_FILE 约定】:凡承载密钥材料的 env,键以 _FILE 结尾、
#   值是指向 /run/secrets/... 或 /run/w2cpay-secrets/... 挂载的【绝对路径】;真实
#   密钥字节仅经顶层 secrets:(file:)或 bind-mount 送达,environment 只持路径。
#   其余敏感命名 env 一律经 ${VAR} 注入。.env.example:1 逐字断言此契约
#   ("Never place passwords, API secrets, JWTs, rate-limit keys, or encryption
#   keys here."),却【无任何门强制】—— 恰是 asserted-but-unenforced 空白。
#
#   不变量 S-ENV-FILE:docker-compose.yml 的每个 environment(含 x-*environment
#   锚)条目,凡键命中密钥材料命名者,其值必须是以下之一,否则判为【内联明文密钥】:
#     (1) ${...} 变量引用(整值被 ${ } 包裹)                    —— 注入,OK
#     (2) 键以 _FILE 结尾 且 值以 / 起首(绝对路径)             —— 文件约定,OK
#     (3) 键以元数据后缀结尾(_VERSION/_ACTIVE_VERSION/_SCHEME/  —— 关于密钥的元数据
#         _REF/_ID/_ENABLED)—— 版本号 / 引用 / 枚举,非密钥字节     (版本 / 引用),非密钥
#
#   与三道既有 compose-*-lint 严格正交、零重叠:
#     compose-hardening(网络 internal / x-app-security 锚 / schema 钉 / migrate 目标;
#       其 H-SCHEMA 仅查某键【存在性】,从不读密钥 value)
#     compose-orchestration(depends_on 条件形式 / 逃逸键)
#     compose-metrics-isolation(ports 隔离)
#   —— 无一读取 environment 的 value 做密钥明文卫生。全仓亦无 gitleaks / trufflehog /
#   detect-secrets(通用密钥扫描器缺位),故本门是该不变量的唯一守卫。
#
# 用法 / usage
#   tests/ci/compose-secret-hygiene-lint.sh
#
# 退出码:任一敏感命名 env 内联明文(既非 ${...} 亦非 _FILE 绝对路径亦非元数据后缀)
#   → 非零(红);全部合规 → 0(绿)。拒绝空洞:缺文件 / 空文件 / 解析出 0 条 env 条目
#   / 扫到 0 个敏感命名 env → 大声 FAIL。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑(纯文本解析)。locale 安全(只用
#   grep -E,不用 PCRE 模式,那依赖 locale);tr -d '\r' 兼容 CRLF;|| true 兜底
#   pipefail。判别顺序【先 ${...} 包裹】一步中和最毒陷阱
#   CREDENTIAL_REF: ${...:-secret://blocked-change-me}(secret:// 只是落在 ${ }
#   大括号内部的默认值,整值是引用)。键匹配区分大小写(env 键全大写)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"
echo "compose-secret-hygiene-lint: checking S-ENV-FILE (no inline plaintext secret in any environment) in $COMPOSE"

rc=0

# 反真空:文件存在且非空。
if [[ ! -f "$COMPOSE" ]]; then
  echo "  FAIL required file missing: $COMPOSE (refusing to pass vacuously)" >&2
  echo "compose-secret-hygiene-lint: FAIL" >&2; exit 1
fi
if [[ ! -s "$COMPOSE" ]]; then
  echo "  FAIL $COMPOSE is empty (refusing to pass vacuously)" >&2
  echo "compose-secret-hygiene-lint: FAIL" >&2; exit 1
fi

# 敏感命名模式(键含密钥材料语义)。区分大小写(env 键全大写)。
SENS='(PASSWORD|PASSWD|PASSPHRASE|SECRET|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY|_KEK|KEYRING|RATE_LIMIT_KEY|JWT|API_KEY|CREDENTIAL|_TOKEN|SEED|MNEMONIC|XPRIV|_WIF)'

# 用 awk 提取所有 environment(含 x-*environment 锚)块内的 KEY / VALUE 条目。
# 块起始 = 键名以 "environment" 结尾(environment: 或 x-app-environment: &anchor),
# 独占一行(可带 &anchor)。块内条目缩进 > 块键缩进;缩进回退 <= 块键即出块。
# map 形式 "KEY: VALUE" 与 list 形式 "- KEY=VALUE" 均支持。VALUE 内的冒号不误切
# (index 取第一个冒号)。emit: "ENTRY<TAB>NR<TAB>KEY<TAB>VALUE";END: "ENTRIES=<n>"。
mapfile -t ROWS < <(tr -d '\r' < "$COMPOSE" | awk '
  function indent(s,   i){ i=0; while (substr(s,i+1,1)==" ") i++; return i }
  {
    line=$0
    sub(/[[:space:]]*#.*$/, "", line)                                     # 剥行内 / 整行注释
    if (line ~ /^[[:space:]]*$/) next                                      # 跳空行
    ind = indent(line)
    if (inenv && ind <= envind) inenv=0                                    # 缩进回退 → 出块(继续判本行)
    if (line ~ /^[[:space:]]*[A-Za-z0-9_-]*environment:[[:space:]]*(&[A-Za-z0-9_-]+)?[[:space:]]*$/) {
      inenv=1; envind=ind; next                                            # 进入 environment / x-*environment 块
    }
    if (inenv && ind > envind) {
      e=line; sub(/^[[:space:]]+/, "", e)
      key=""; val=""
      if (e ~ /^-[[:space:]]+/) {                                          # list 形式 - KEY=VALUE
        sub(/^-[[:space:]]+/, "", e)
        p=index(e,"=")
        if (p==0) { key=e; val="" } else { key=substr(e,1,p-1); val=substr(e,p+1) }
      } else {                                                             # map 形式 KEY: VALUE
        p=index(e,":")
        if (p==0) next
        key=substr(e,1,p-1); val=substr(e,p+1)
      }
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      if (key=="") next
      entries++
      print "ENTRY\t" NR "\t" key "\t" val
    }
  }
  END { print "ENTRIES=" entries+0 }
')

n_entries=0
n_sens=0
for row in "${ROWS[@]}"; do
  case "$row" in
    ENTRIES=*) n_entries="${row#ENTRIES=}"; continue ;;
    ENTRY$'\t'*) : ;;
    *) continue ;;
  esac
  IFS=$'\t' read -r _tag lineno key val <<< "$row"
  # 只审敏感命名键。
  if ! printf '%s' "$key" | grep -qE "$SENS"; then
    continue
  fi
  n_sens=$((n_sens+1))
  # 规则①:整值被 ${...} 包裹 → 变量引用,OK(先判,一步中和 secret:// 默认值陷阱)。
  case "$val" in
    '${'*'}') continue ;;
  esac
  # 规则②:键以 _FILE 结尾 且 值以 / 起首(绝对路径)→ 文件约定,OK。
  case "$key" in
    *_FILE)
      case "$val" in
        /*) continue ;;
      esac
      ;;
  esac
  # 规则③:键以元数据后缀结尾 → 关于密钥的元数据(版本 / 引用 / 枚举),非密钥字节,OK。
  case "$key" in
    *_VERSION|*_ACTIVE_VERSION|*_SCHEME|*_REF|*_ID|*_ENABLED) continue ;;
  esac
  # 否则:内联明文密钥材料。
  echo "  FAIL $COMPOSE:$lineno inline plaintext secret material — '$key: $val' is neither a \${...} reference nor a _FILE absolute path" >&2
  rc=1
done

# 反真空:必须真解析到 env 条目,且必须真看到敏感命名键(否则 sweep 空转 / 格式漂移)。
if [[ "${n_entries:-0}" -eq 0 ]]; then
  echo "  FAIL parsed 0 environment entries — sweep vacuous / format drift (refusing to pass vacuously)" >&2
  rc=1
elif [[ "${n_sens:-0}" -eq 0 ]]; then
  echo "  FAIL scanned 0 secret-material-named env keys — expected many *_PASSWORD_FILE / *_KEY_FILE (refusing to pass vacuously)" >&2
  rc=1
elif [[ $rc -eq 0 ]]; then
  echo "  PASS all $n_sens secret-material-named env(s) use \${...} injection or a _FILE absolute path (0 inline plaintext across $n_entries env entries)"
fi

if [[ $rc -eq 0 ]]; then echo "compose-secret-hygiene-lint: PASS"; else echo "compose-secret-hygiene-lint: FAIL" >&2; fi
exit $rc
