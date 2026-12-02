#!/usr/bin/env bash
# =============================================================================
# tests/ci/dockerfile-fleet-hardening-lint.sh — 生产【边缘/边车镜像队列】硬化守卫
#         (the FLEET twin of dockerfile-hardening-lint.sh — 补它未覆盖的边缘/边车 Dockerfile)
# =============================================================================
# 为什么存在 / why
#   现有门 tests/ci/dockerfile-hardening-lint.sh 只校验【仓根 ./Dockerfile】(它烘焙 schema-54
#   清单 + 非 root USER + pin base)。但仓里还有【同样出厂的边缘/边车生产镜像】Dockerfile
#   (nginx 边缘代理、redis 边车、web 静态镜像……)完全无门守护——将来误加 `:latest`、或删掉
#   非 root USER 收尾行,不会让任何 build/test 变红,却让这些出厂镜像悄悄以 root 运行、或让
#   构建不可复现。本门补这块【H-SEC-COVERAGE 同类的"孪生未覆盖"缺口】:每个生产边缘/边车
#   Dockerfile 都必须(F1)以非 root USER 收尾,且(F2)所有基础镜像版本钉死。
#
# 覆盖范围 / coverage(动态发现,不硬编码文件名——将来新增的生产边车镜像自动纳入)
#   发现仓内所有 Dockerfile 文件:文件名为 `Dockerfile` 或 `Dockerfile.<suffix>`,但【排除】:
#     - 路径中含 `/tests/` 的(测试夹具,如 tests/approved/、tests/deploy/、tests/docker/ 下的)
#       ——它们不是生产镜像;
#     - 后缀为 .sh/.md/.yml/.yaml 的(如 tests/ci/dockerfile-hardening-lint.sh 这类脚本会被
#       大小写不敏感的通配命中,必须排除);
#     - 【仓根 ./Dockerfile 本身】——它由 dockerfile-hardening-lint.sh 独占,本门只补它未覆盖
#       的边缘/边车镜像,避免职责重叠。
#   当前应发现恰 3 个:./Dockerfile.web、./deploy/nginx/Dockerfile、./deploy/redis/Dockerfile。
#
# 两条不变量 / the invariants(逐文件)
#   F1 (非 root 最终 USER) 最后一个 FROM 之后的最终阶段必须有 USER 行,且其值(取 `:` 前的
#      uid 段)既非 `root` 也非 `0`(空值也 FAIL)。同一阶段有多条 USER 时取【最后一条】
#      (nginx/web 里先 `USER root` 装包再 `USER 101:101` 收尾——必须认最后那条)。无 USER 行
#      → FAIL(默认 root)。
#   F2 (base 镜像 pin) 每个 FROM 及【被 FROM 引用的 ARG 默认值】都不得浮动——拒 `:latest`、
#      拒无 tag 裸引用;`@sha256:` 摘要视为强 pin 通过;`... AS <stage>` 的阶段名引用不校验
#      tag;registry:port 不误判(取末段 `${ref##*/}` 再看有无 `:`)。
#
# 反假绿 / anti-vacuity(本仓有假绿审计史,绝不空洞通过)
#   发现到【0 个】生产 Dockerfile → 大声 FAIL(绝不真空放行,说明 find/过滤逻辑坏了)。
#   某文件抽取到【0 个】FROM 行 → 该文件 FAIL(不是合法 Dockerfile / 解析炸了)。
#
#   ★★★ 红线自律声明(务必逐字遵守)/ red-line self-discipline ★★★
#     本门只读 Dockerfile 的 FROM/USER/ARG 行;绝【不】读取或 apply 任何迁移或 DB 状态;
#     绝【不】碰 55/56/57 的任何文件;绝【不】修改任何 Dockerfile 或 production-release-gate.sh
#     或任何发布/cutover 编排。cutover 与本门【无语义交互】——本门不看烘焙清单/schema 天花板
#     (那是 dockerfile-hardening-lint.sh 对仓根 ./Dockerfile 的独占职责),只校验边车镜像的
#     非 root 收尾与 base pin。
#
# 实现约束 / constraints(与 dockerfile-hardening-lint.sh / compose-hardening-lint.sh 同族)
#   纯 bash + coreutils,无需 docker/build,永远真跑。locale 安全:本机 grep -P 报
#   "supports only unibyte and UTF-8 locales",故【绝不用 grep -P】,一律 grep -E / grep -F /
#   [[:space:]]。抽取管道以 `|| true` 兜底 pipefail、以 `tr -d '\r'` 兼容 CRLF。
#
# 用法 / usage:tests/ci/dockerfile-fleet-hardening-lint.sh
# 退出码:任一文件的任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "dockerfile-fleet-hardening-lint: checking edge/sidecar production Dockerfiles (non-root final USER; pinned base images) — dynamically discovered, excluding repo-root ./Dockerfile and tests/ fixtures"

rc=0

# =============================================================================
# 动态发现生产边缘/边车 Dockerfile(见顶部覆盖范围/排除规则)
# =============================================================================
discovered=""
n_discovered=0
while IFS= read -r f; do
  [[ -z "$f" ]] && continue
  # 排除仓根 ./Dockerfile(dockerfile-hardening-lint.sh 独占)——精确串比较。
  if [[ "$f" == "./Dockerfile" ]]; then
    continue
  fi
  # 排除测试夹具(路径含 /tests/)。
  case "$f" in
    ./tests/*|*/tests/*) continue ;;
  esac
  # 排除会被大小写不敏感通配命中的脚本/文档/YAML(如 dockerfile-hardening-lint.sh)。
  case "$f" in
    *.sh|*.md|*.yml|*.yaml) continue ;;
  esac
  discovered="${discovered}${f}"$'\n'
  n_discovered=$(( n_discovered + 1 ))
done < <( find . -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' \) 2>/dev/null | sort || true )

# 反真空:0 个生产 Dockerfile → 大声 FAIL。
if [[ "$n_discovered" -eq 0 ]]; then
  echo "  FAIL discovered ZERO production edge/sidecar Dockerfiles" >&2
  echo "         (the find/filter logic broke, or every fleet image was moved/removed?) — refusing to pass vacuously." >&2
  echo "dockerfile-fleet-hardening-lint: FAIL" >&2
  exit 1
fi

# =============================================================================
# 逐文件校验函数(重构自 dockerfile-hardening-lint.sh 的 A3a/A3b,语义逐字保持一致)
# =============================================================================
validate_pin() {
  # $1 = context label, $2 = image reference literal. Accumulates into bad_pin.
  local ctx="$1" ref="$2" seg tag
  # 摘要钉死 (@sha256:...) 视为强钉,通过。
  if printf '%s' "$ref" | grep -qE '@sha256:[0-9a-fA-F]{16,}'; then
    return 0
  fi
  seg="${ref##*/}"          # 末段(剥掉 registry/path,避开 registry:port 误判为 tag)
  if [[ "$seg" != *:* ]]; then
    bad_pin="${bad_pin}${ctx}: '${ref}' has NO tag (unpinned/floating base image)"$'\n'
    return 0
  fi
  tag="${seg##*:}"
  if [[ -z "$tag" ]]; then
    bad_pin="${bad_pin}${ctx}: '${ref}' has an empty tag"$'\n'
    return 0
  fi
  if [[ "$tag" == "latest" ]]; then
    bad_pin="${bad_pin}${ctx}: '${ref}' uses floating tag ':latest'"$'\n'
    return 0
  fi
  return 0
}

check_dockerfile() {
  # $1 = path to a production edge/sidecar Dockerfile. Accumulates into global rc.
  local f="$1" body from_only n_from
  local last_from_ln final_stage user_lines last_user_line user_val user_uid
  local stage_names argref_re fline rest ref argname argline def bad_pin

  body="$( tr -d '\r' < "$f" || true )"

  # 共享:FROM 行(F1 取最终阶段 / F2 遍历基础镜像 / 反真空)。
  from_only="$( printf '%s\n' "$body" | grep -E '^[[:space:]]*FROM[[:space:]]' || true )"
  n_from="$( { [[ -z "$from_only" ]] && echo 0 || printf '%s\n' "$from_only" | grep -c .; } || true )"

  if [[ "${n_from:-0}" -eq 0 ]]; then
    echo "  FAIL     $f — found ZERO 'FROM' lines (not a valid Dockerfile / parser broke); refusing to pass vacuously." >&2
    rc=1
    return
  fi

  # -------------------------------------------------------------------------
  # F1 — 最终/运行时阶段以非 root USER 收尾
  # -------------------------------------------------------------------------
  last_from_ln="$( printf '%s\n' "$body" | grep -nE '^[[:space:]]*FROM[[:space:]]' | tail -n 1 | cut -d: -f1 || true )"
  final_stage="$( printf '%s\n' "$body" | awk -v n="${last_from_ln:-1}" 'NR>=n' || true )"
  user_lines="$( printf '%s\n' "$final_stage" | grep -E '^[[:space:]]*USER[[:space:]]+' || true )"

  if [[ -z "$user_lines" ]]; then
    echo "  FAIL F1  $f — final/runtime stage has NO 'USER' line (image would run as root by default)" >&2
    rc=1
  else
    last_user_line="$( printf '%s\n' "$user_lines" | grep . | tail -n 1 )"
    user_val="$( printf '%s' "$last_user_line" | sed -E 's/^[[:space:]]*USER[[:space:]]+//; s/[[:space:]]+$//' )"
    user_uid="${user_val%%:*}"
    case "$user_uid" in
      root|0)
        echo "  FAIL F1  $f — final/runtime stage runs as root (USER '$user_val'); must drop to non-root (e.g. USER 10001:10001)" >&2
        rc=1
        ;;
      "")
        echo "  FAIL F1  $f — final 'USER' line has an empty value: '$last_user_line'" >&2
        rc=1
        ;;
      *)
        echo "  PASS F1  $f — final stage runs as non-root USER '$user_val'"
        ;;
    esac
  fi

  # -------------------------------------------------------------------------
  # F2 — 无浮动基础镜像(FROM 字面量 + 被 FROM 引用的 ARG 默认值)
  # -------------------------------------------------------------------------
  bad_pin=""

  # 构建阶段名(`... AS <name>`):这些是阶段引用,不是镜像,不校验 tag。
  stage_names="$( printf '%s\n' "$from_only" \
    | grep -oiE '[[:space:]]as[[:space:]]+[A-Za-z0-9_.-]+' \
    | sed -E 's/^.*[[:space:]][Aa][Ss][[:space:]]+//' \
    | sort -u | grep -v '^$' | tr -d '\r' || true )"

  argref_re='^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$'

  while IFS= read -r fline; do
    [[ -z "$fline" ]] && continue
    # 剥 FROM、可选的 --platform=... 等 flag,取第一个 token 作为镜像/阶段引用。
    rest="$( printf '%s' "$fline" | sed -E 's/^[[:space:]]*[Ff][Rr][Oo][Mm][[:space:]]+//' )"
    rest="$( printf '%s' "$rest" | sed -E 's/^(--[^[:space:]]+[[:space:]]+)+//' )"
    ref="$( printf '%s' "$rest" | awk '{print $1}' )"
    [[ -z "$ref" ]] && continue

    # 阶段引用 → 跳过(非镜像)。
    if [[ -n "$stage_names" ]] && printf '%s\n' "$stage_names" | grep -qxF "$ref"; then
      continue
    fi

    if [[ "$ref" =~ $argref_re ]]; then
      # 参数化 FROM:解析被引用 ARG 的默认值。
      argname="${BASH_REMATCH[1]}"
      argline="$( printf '%s\n' "$body" | grep -E "^[[:space:]]*ARG[[:space:]]+${argname}=" | tail -n 1 || true )"
      if [[ -z "$argline" ]]; then
        bad_pin="${bad_pin}FROM \${${argname}}: no pinned 'ARG ${argname}=<image:tag>' default found (base image unpinned)"$'\n'
        continue
      fi
      def="$( printf '%s' "$argline" | sed -E "s/^[[:space:]]*ARG[[:space:]]+${argname}=//; s/[[:space:]]+$//" )"
      def="${def%\"}"; def="${def#\"}"      # 剥可能的双引号
      def="${def%\'}"; def="${def#\'}"      # 剥可能的单引号
      validate_pin "ARG ${argname}" "$def"
    else
      # 字面镜像引用。
      validate_pin "FROM" "$ref"
    fi
  done <<< "$from_only"

  if [[ -n "$bad_pin" ]]; then
    echo "  FAIL F2  $f — floating/unpinned base image(s) detected:" >&2
    printf '%s' "$bad_pin" | grep . | sed 's/^/             /' >&2 || true
    echo "             every base image must be version-pinned (a non-latest ':tag' or an '@sha256:' digest);" >&2
    echo "             a floating tag makes the image build non-reproducible." >&2
    rc=1
  else
    echo "  PASS F2  $f — all base images across $n_from FROM line(s) are version-pinned (no floating tag)"
  fi
}

# =============================================================================
# 对发现集逐个调用
# =============================================================================
while IFS= read -r f; do
  [[ -z "$f" ]] && continue
  check_dockerfile "$f"
done <<< "$discovered"

echo "发现 $n_discovered 个生产 Dockerfile (discovered $n_discovered production edge/sidecar Dockerfile(s)):"
printf '%s' "$discovered" | grep . | sed 's/^/  - /' || true

if [[ $rc -eq 0 ]]; then
  echo "dockerfile-fleet-hardening-lint: PASS"
else
  echo "dockerfile-fleet-hardening-lint: FAIL" >&2
fi
exit $rc
