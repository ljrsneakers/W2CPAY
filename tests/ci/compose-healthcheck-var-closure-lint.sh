#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-healthcheck-var-closure-lint.sh — compose healthcheck 容器 env 闭合 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 的共享锚 `x-process-healthcheck: &process-healthcheck` 的探针命令里
#   引用容器 env `$${W2CPAY_HEARTBEAT_FILE}`(compose 的 `$$` = 转义,原样传给容器 shell),
#   且【无 `:-` 默认】。任何服务 `healthcheck: *process-healthcheck` 复用该锚,却忘了在
#   自己的 `environment:` 里定义 W2CPAY_HEARTBEAT_FILE → 容器里该变量为空 → `marker=""` →
#   `test -f ""` 恒失败 → 该服务【永久 unhealthy】→ 卡死所有 `depends_on: { condition:
#   service_healthy }` 的下游(编排死锁)。锚把"需要这个 env 键"的要求【隐藏】起来:新增
#   一个 finality/discovery worker 抄一行 `*process-healthcheck` 极易漏配 env 键,而
#   `docker compose config` 对此完全绿(env 键缺失不是 config 错误),纯 "asserted-but-
#   unenforced / silent-until-runtime"。
#
#   不变量 S-HCVAR:∀ 服务 S,令 required(S) = { 无默认的容器 env 引用 `$${W2CPAY_*}`/
#     `$$W2CPAY_*`,来源 = (S 若 `healthcheck: *process-healthcheck` ⇒ 锚体的无默认 W2CPAY_
#     引用) ∪ (S 自身任意行的无默认 `$$`-W2CPAY_ 引用,如 inline healthcheck/command) }。
#     则 required(S) ⊆ provided(S),provided(S) = { S 块内 `W2CPAY_*:` env 键定义 } ∪
#     ( S 若含 `<<: *app-environment` ⇒ 该锚定义的 W2CPAY_ 键 )。
#     命名空间只取 W2CPAY_(应用自有,绝无基镜像烘焙 → 必来自 compose;POSTGRES_* 等镜像约定
#     变量【蓄意排除】以杜绝"镜像烘焙 env"假阳)。带 `:-` 默认的引用【自带兜底,不强制】,
#     从 required 排除(否则对 `$${W2CPAY_HEARTBEAT_FILE:-/tmp/..}` 误报)。
#     env_file: 服务【跳过】(键运行时供给,静态不可解析,NOTE,防假阳)。
#     反空洞:锚体无默认 W2CPAY_ 引用为空(锚解析器崩)→ FAIL;全库 required 检查对数为 0
#       (解析漂移 / 无任何强制引用)→ FAIL。
#
#   零重叠(读毕 5 个既有 compose 门,逐一确认互斥):
#     · compose-healthcheck-dependency —— 只查 `service_healthy` 目标【是否定义 healthcheck
#       块】(存在性),从不解析 test: 命令内容/env 引用。
#     · compose-reference-closure —— R-SEC/R-NET/R-VOL,遇 `environment:` 显式清位,从不碰
#       healthcheck.test。
#     · compose-secret-hygiene —— 查 env【值】是否明文密钥(方向相反),非"引用→键"闭合。
#     · compose-hardening —— H-SCHEMA 钉单个固定键 =54,不从 healthcheck 推导必需键集。
#     · compose-build-path-existence —— 只 stat build/env_file 路径,不解析 healthcheck/env。
#     故 "healthcheck 容器 env 引用是否被同服务 environment 提供" 此前零门覆盖。
#     本门静态读根 docker-compose.yml,不跑 docker,永远真跑;不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/compose-healthcheck-var-closure-lint.sh
#
# 退出码:任一服务 required 键未被自身 environment(含 app-environment 合并)提供 → 非零(红)。
#
# 实现约束:纯 bash + awk/grep -E/sed(locale 安全,绝不 grep -P);tr -d '\r' 兼容 CRLF。
#   `$$`-引用只出现在容器命令体,绝不在 `W2CPAY_X:` env 键行 → 两者天然隔离。默认判别在
#   bash 端用 grep -oE 双取(避 awk brace 区间陷阱):`$${W2CPAY_X}` 无默认取,`$$W2CPAY_X`
#   无括号取;`$${W2CPAY_X:-..}` 两式皆不命中 → 自动跳过。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"
echo "compose-healthcheck-var-closure-lint: checking S-HCVAR (every no-default \$\${W2CPAY_*} healthcheck/command ref is provided by its service environment)"

rc=0
if [[ ! -s "$COMPOSE" ]]; then
  echo "  FAIL required file missing/empty: $COMPOSE (refusing to pass vacuously)" >&2
  echo "compose-healthcheck-var-closure-lint: FAIL" >&2; exit 1
fi

BODY="$(tr -d '\r' < "$COMPOSE")"

# 提取"无默认的 W2CPAY_ 容器引用"名集(自一段文本)。stdin=文本,stdout=键名(每行一个)。
extract_required() {
  { grep -oE '\$\$\{W2CPAY_[A-Z0-9_]+\}' | sed -E 's/^\$\$\{//; s/\}$//'
    grep -oE '\$\$W2CPAY_[A-Z0-9_]+'      | sed -E 's/^\$\$//'
  } < <(cat) | LC_ALL=C sort -u
}

# ---- 锚 x-process-healthcheck 体 → 无默认 W2CPAY_ 必需键 ----
anchor_body="$(printf '%s\n' "$BODY" | awk '
  /^x-process-healthcheck:/{inb=1; next}
  /^[^[:space:]#]/{ if(inb) inb=0 }
  inb{print}')"
ANCHOR_REQ="$(printf '%s\n' "$anchor_body" | extract_required || true)"
nareq=0; [[ -n "$ANCHOR_REQ" ]] && nareq=$(printf '%s\n' "$ANCHOR_REQ" | grep -c .)
if [[ $nareq -eq 0 ]]; then
  echo "  FAIL parsed 0 no-default \$\${W2CPAY_*} refs in x-process-healthcheck anchor (anchor parser broke — refusing to pass vacuously)" >&2
  echo "compose-healthcheck-var-closure-lint: FAIL" >&2; exit 1
fi
echo "  anchor *process-healthcheck requires: [$(printf '%s ' $ANCHOR_REQ)]"

# ---- 锚 x-app-environment → 提供的 W2CPAY_ 键(供 <<: 合并的服务) ----
APPENV_KEYS="$(printf '%s\n' "$BODY" | awk '
  /^x-app-environment:/{inb=1; next}
  /^[^[:space:]#]/{ if(inb) inb=0 }
  inb{print}' | grep -oE '^[[:space:]]+W2CPAY_[A-Z0-9_]+:' | sed -E 's/^[[:space:]]+//; s/:$//' | LC_ALL=C sort -u || true)"

# ---- per-service 流:SVC/ALIAS/MERGE/ENVFILE/KEY/RAW ----
declare -A HAS_ALIAS HAS_MERGE HAS_ENVFILE KEYS REFS
services=()

while IFS=$'\t' read -r tag svc rest; do
  case "$tag" in
    SVC)     services+=("$svc") ;;
    ALIAS)   HAS_ALIAS["$svc"]=1 ;;
    MERGE)   HAS_MERGE["$svc"]=1 ;;
    ENVFILE) HAS_ENVFILE["$svc"]=1 ;;
    KEY)     KEYS["$svc"]="${KEYS["$svc"]:-} $rest" ;;
    RAW)
      lr="$(printf '%s\n' "$rest" | extract_required || true)"
      for k in $lr; do REFS["$svc"]="${REFS["$svc"]:-} $k"; done
      ;;
  esac
done < <(printf '%s\n' "$BODY" | awk '
  /^services:[[:space:]]*$/{ins=1; next}
  { if (ins && $0 ~ /^[^[:space:]#]/) ins=0 }
  ins && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ {
    h=$0; sub(/^  /,"",h); sub(/:[[:space:]]*$/,"",h); cur=h; print "SVC\t" cur; next
  }
  ins && cur!="" {
    if ($0 ~ /^[[:space:]]+healthcheck:[[:space:]]*\*process-healthcheck[[:space:]]*$/) print "ALIAS\t" cur
    if ($0 ~ /<<:[[:space:]]*\*app-environment/) print "MERGE\t" cur
    if ($0 ~ /^[[:space:]]+env_file:/) print "ENVFILE\t" cur
    if ($0 ~ /^[[:space:]]+W2CPAY_[A-Z0-9_]+:/) {
      k=$0; sub(/^[[:space:]]+/,"",k); sub(/:.*$/,"",k); print "KEY\t" cur "\t" k
    }
    if ($0 ~ /\$\$/ && $0 ~ /W2CPAY_/) { print "RAW\t" cur "\t" $0 }
  }')

nsvc=${#services[@]}
if [[ $nsvc -eq 0 ]]; then
  echo "  FAIL parsed 0 services under services: (parser broke — refusing to pass vacuously)" >&2
  echo "compose-healthcheck-var-closure-lint: FAIL" >&2; exit 1
fi

total_pairs=0
for svc in "${services[@]}"; do
  # required(svc)
  req=""
  [[ -n "${HAS_ALIAS[$svc]:-}" ]] && req="$req $ANCHOR_REQ"
  req="$req ${REFS[$svc]:-}"
  req="$(printf '%s\n' $req | grep -v '^$' | LC_ALL=C sort -u || true)"
  [[ -z "$req" ]] && continue

  if [[ -n "${HAS_ENVFILE[$svc]:-}" ]]; then
    echo "  NOTE $svc has env_file: — skipping (env keys not statically resolvable)"
    continue
  fi

  # provided(svc)
  prov="${KEYS[$svc]:-}"
  [[ -n "${HAS_MERGE[$svc]:-}" ]] && prov="$prov $APPENV_KEYS"
  prov="$(printf '%s\n' $prov | grep -v '^$' | LC_ALL=C sort -u || true)"

  while IFS= read -r k; do
    [[ -z "$k" ]] && continue
    total_pairs=$((total_pairs+1))
    if printf '%s\n' "$prov" | grep -qxF "$k"; then
      echo "  ok   $svc requires $k -> provided by its environment"
    else
      echo "  FAIL S-HCVAR '$svc': healthcheck/command requires container env '$k' but the service does not define it in environment (alias *process-healthcheck hides this requirement → permanent unhealthy → wedges service_healthy dependents)" >&2
      rc=1
    fi
  done <<< "$req"
done

echo "  totals: $nsvc service(s), $total_pairs (service,required-key) pair(s) checked"

# ---- 反空洞 ----
if [[ $total_pairs -eq 0 ]]; then
  echo "  FAIL 0 (service,required-key) pairs checked across $nsvc service(s) (no service uses the anchor and no no-default \$\${W2CPAY_*} ref exists — parser drift; refusing to pass vacuously)" >&2
  echo "compose-healthcheck-var-closure-lint: FAIL" >&2; exit 1
fi

[[ $rc -eq 0 ]] && echo "  PASS all $total_pairs required container-env reference(s) are provided by their service"

if [[ $rc -eq 0 ]]; then echo "compose-healthcheck-var-closure-lint: PASS"; else echo "compose-healthcheck-var-closure-lint: FAIL" >&2; fi
exit $rc
