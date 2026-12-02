#!/usr/bin/env bash
# =============================================================================
# tests/ci/dockerfile-hardening-lint.sh — 镜像层【release-compatibility 清单 + 运行时】硬化守卫
#         (the IMAGE-LAYER twin of compose-hardening-lint.sh's H-MIGRATE / H-SEC nails)
# =============================================================================
# 为什么存在 / why
#   仓根 `Dockerfile` 在【不可变构建阶段】把一份 release-compatibility.env 清单烤进镜像
#   (约 50-79 行):它硬编码 schema-54 天花板(schema_min/max_version=54)并逐条枚举
#   migration_44..54 的 sha256。这份被烤进镜像的清单【当前无任何 CI 门守卫】——它是
#   docker-compose.yml 里 migrator command `["up-to","54"]`(由 compose-hardening-lint.sh
#   的 H-MIGRATE 守卫)在【镜像层的孪生】。一次 cutover 若抬升天花板,必须【同时】改动这份
#   Dockerfile 清单;今天这条漂移无人接住:Dockerfile 悄悄改到 55、或候选迁移 55/56/57 的
#   sha 行泄漏进烤制清单,不会让任何 build/test 变红,却让镜像自称的兼容边界与真实发布契约
#   静默错配。本门把它钉成显式、可回归的静态项。
#
#   同时守卫两条运行时【镜像硬化】不变量(与 x-app-security 锚点同源的镜像侧对应物):
#   最终运行时阶段必须以非 root USER 收尾;所有基础镜像必须版本钉死(不得浮动 tag)。
#
# 四条不变量 / the invariants(全部针对仓根 `Dockerfile`)
#   A1 (schema 天花板字面量) Dockerfile 必须同时含【字面】echo 出的
#         schema_min_version=54  且  schema_max_version=54
#      二者缺一、或值不恰为 54 → 大声 FAIL。这是 schema-54 tripwire:一次 cutover 必须在
#      【一次评审变更】里【同时】改动此处 Dockerfile 字面量【和】本门期望的 "54"(见下方红线
#      自律声明)——刻意的双人闸门,本门不可自行放宽。
#   A2 (迁移枚举 · 候选排除) 抽取 Dockerfile 【echo 出】的每个 migration_<N>_sha256 token,
#      其 N 集合必须 (a) 连续、(b) 终止于 54(max N == 54)、(c) 不含任何 N >= 55。任一
#      migration_55/56/57_sha256(或任何 N>54)行出现 → FAIL(这是 compose 侧 M-CAND-GUARD
#      的镜像层对应物:候选迁移 55/56/57 绝不得泄漏进烤制清单)。打印越界的 N。候选防线额外
#      扫描【整份文件的任意 migration_<N>_sha256 行】(不止 echo 行),以同时接住"仅赋值未
#      echo"的泄漏。
#   A3a (非 root 最终 USER) Dockerfile 最终/运行时阶段(最后一个 FROM 之后)必须设置一个
#      非 root 的 USER(其值既非 root、也非 0、也非 0:0)。若最终阶段唯一的 USER 是 root、
#      或根本没有 USER 行 → FAIL。
#   A3b (无浮动基础镜像) 任何 FROM、以及任何【被 FROM 引用的】基础镜像 ARG 默认值,均不得
#      使用浮动 tag——拒绝 `:latest`,拒绝完全无 tag 的镜像引用(如裸 `FROM alpine`)。每个
#      基础镜像必须版本钉死(含一个非 latest 的 `:tag`,或 `@sha256:` 摘要)。注意本 Dockerfile
#      通过 ARG 默认值参数化 FROM(`FROM ${GO_BUILD_IMAGE}`),故【被 FROM 引用的 ARG 默认值】
#      同样纳入校验;与 FROM 无关的 ARG(VERSION/COMMIT/BUILD_DATE)不受管辖。
#
# 反假绿 / anti-vacuity(本仓有假绿审计史,绝不空洞通过)
#   `Dockerfile` 缺失/不可读 → 大声 FAIL。抽取到 ZERO 个 migration_<N>_sha256 token → FAIL
#   (拒绝真空放行:清单生成块被重构/移除了)。找到 ZERO 个 FROM 行 → FAIL。
#
#   ★★★ 红线自律声明(务必逐字遵守)/ red-line self-discipline ★★★
#     This gate NEVER reads/applies migrations, NEVER edits the Dockerfile or any 55/56/57
#     file, NEVER touches production-release-gate.sh; a schema cutover must change BOTH the
#     Dockerfile literal AND this gate's expected "54" in ONE reviewed change (deliberate
#     double-gate).
#     本门:绝【不】读取/apply 任何迁移或 DB 状态;绝【不】编辑 Dockerfile 或任何 55/56/57
#     的 .sql/.go 文件;绝【不】触碰 production-release-gate.sh 或任何发布/cutover 编排。
#     它仅把"防止镜像层清单无声漂移到别的版本"钉成一个纯静态回归项。
#
# 实现约束 / constraints(与 compose-hardening-lint.sh / metric-source-of-truth-lint.sh 同族)
#   纯 bash + coreutils,无需 docker/build,永远真跑。locale 安全:本机 grep -P 报
#   "supports only unibyte and UTF-8 locales",故【绝不用 grep -P】,一律 grep -E / grep -F /
#   [[:space:]]。抽取管道以 `|| true` 兜底 pipefail、以 `tr -d '\r'` 兼容 CRLF。
#
# 用法 / usage:tests/ci/dockerfile-hardening-lint.sh
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DOCKERFILE="Dockerfile"

echo "dockerfile-hardening-lint: checking image-layer hardening invariants in $DOCKERFILE (schema-54 baked manifest ceiling; migration enumeration; non-root USER; pinned base images)"

if [[ ! -r "$DOCKERFILE" ]]; then
  echo "  FAIL $DOCKERFILE is missing or unreadable (cannot verify image-layer hardening invariants)" >&2
  echo "dockerfile-hardening-lint: FAIL" >&2
  exit 1
fi

body="$( tr -d '\r' < "$DOCKERFILE" || true )"

rc=0

# =============================================================================
# A1 — schema 天花板字面量:echo 出的 schema_min_version=54 且 schema_max_version=54
# =============================================================================
echo "-- A1: baked manifest echoes schema_min_version=54 AND schema_max_version=54 (schema-54 tripwire; a cutover changes BOTH this literal and this gate's expected 54 in one reviewed change) --"

check_schema_literal() {
  # $1 = key (schema_min_version / schema_max_version)
  local key="$1" vals
  vals="$( printf '%s\n' "$body" | grep -oE "${key}=[0-9]+" | sed -E "s/^${key}=//" \
           | sort -u | grep -v '^$' | tr -d '\r' || true )"
  if [[ -z "$vals" ]]; then
    echo "  FAIL A1 '$key=<N>' literal is MISSING from $DOCKERFILE (manifest block removed/variablized?)" >&2
    rc=1
    return
  fi
  if [[ "$vals" != "54" ]]; then
    echo "  FAIL A1 '$key' pins a value other than the expected literal 54:" >&2
    printf '%s\n' "$vals" | grep . | sed 's/^/           value: /' >&2 || true
    echo "         a cutover must change BOTH this Dockerfile literal AND this gate's expected \"54\" in a" >&2
    echo "         single reviewed change (this gate never reads migration/DB state — see header)." >&2
    rc=1
    return
  fi
  echo "  PASS A1 $key=54 present as a literal echoed string"
}

check_schema_literal schema_min_version
check_schema_literal schema_max_version

# =============================================================================
# A2 — 迁移枚举:echo 的 migration_<N>_sha256 集合连续、终于 54、无候选 N>=55
# =============================================================================
echo "-- A2: baked migration_<N>_sha256 manifest is contiguous, ends at N=54, and contains NO candidate (N>=55) --"

# echo 出的清单 token(判定连续性 + 上界的权威来源)。
echoed_ns="$( printf '%s\n' "$body" \
  | grep -E 'echo[[:space:]]+"migration_[0-9]+_sha256=' \
  | grep -oE 'migration_[0-9]+_sha256' \
  | sed -E 's/^migration_([0-9]+)_sha256$/\1/' \
  | sort -n -u | grep -v '^$' | tr -d '\r' || true )"

# 候选泄漏防线:整份文件的任意 migration_<N>_sha256 token(接住"仅赋值未 echo"的泄漏)。
any_ns="$( printf '%s\n' "$body" \
  | grep -oE 'migration_[0-9]+_sha256' \
  | sed -E 's/^migration_([0-9]+)_sha256$/\1/' \
  | sort -n -u | grep -v '^$' | tr -d '\r' || true )"

n_echoed="$( { [[ -z "$echoed_ns" ]] && echo 0 || printf '%s\n' "$echoed_ns" | grep -c .; } || true )"

if [[ "${n_echoed:-0}" -eq 0 ]]; then
  echo "  FAIL A2 extracted ZERO echoed 'migration_<N>_sha256' tokens from $DOCKERFILE" >&2
  echo "         (the manifest-generation block was refactored/removed?) — refusing to pass vacuously." >&2
  rc=1
else
  mig_min="$( printf '%s\n' "$echoed_ns" | head -n 1 )"
  mig_max="$( printf '%s\n' "$echoed_ns" | tail -n 1 )"
  a2_fail=0

  # (c) 候选排除:任何 N >= 55(整份文件范围)→ FAIL。
  cand=""
  while IFS= read -r n; do
    [[ -z "$n" ]] && continue
    if [[ "$n" -ge 55 ]]; then
      cand="${cand}${n} "
    fi
  done <<< "$any_ns"
  if [[ -n "$cand" ]]; then
    echo "  FAIL A2 candidate migration sha256 line(s) leaked into the Dockerfile (N>=55 must NOT appear): $cand" >&2
    echo "         candidate migrations 55/56/57 are owner-gated cutover; they must never be baked into the" >&2
    echo "         release-compatibility manifest (this gate never applies/asserts them — see header)." >&2
    a2_fail=1
  fi

  # (b) 上界:echo 的最大 N 必须恰为 54。
  if [[ "$mig_max" -ne 54 ]]; then
    echo "  FAIL A2 highest echoed migration is N=$mig_max, expected the schema-54 ceiling (max N == 54)" >&2
    echo "         a cutover must change BOTH this Dockerfile manifest AND this gate's expected \"54\" in a" >&2
    echo "         single reviewed change." >&2
    a2_fail=1
  fi

  # (a) 连续:mig_min..mig_max 每个 N 都在集合内。
  gaps=""
  for (( k=mig_min; k<=mig_max; k++ )); do
    if ! printf '%s\n' "$echoed_ns" | grep -qxF "$k"; then
      gaps="${gaps}${k} "
    fi
  done
  if [[ -n "$gaps" ]]; then
    echo "  FAIL A2 echoed migration enumeration is NOT contiguous over ${mig_min}..${mig_max}; missing N: $gaps" >&2
    a2_fail=1
  fi

  if [[ "$a2_fail" -eq 0 ]]; then
    echo "  PASS A2 echoed migrations are contiguous ${mig_min}..${mig_max} (max=54, no candidate N>=55; $n_echoed tokens)"
  else
    rc=1
  fi
fi

# =============================================================================
# 共享:FROM 行(A3a 取最终阶段 / A3b 遍历基础镜像 / 反真空)
# =============================================================================
from_only="$( printf '%s\n' "$body" | grep -E '^[[:space:]]*FROM[[:space:]]' || true )"
n_from="$( { [[ -z "$from_only" ]] && echo 0 || printf '%s\n' "$from_only" | grep -c .; } || true )"

if [[ "${n_from:-0}" -eq 0 ]]; then
  echo "  FAIL found ZERO 'FROM' lines in $DOCKERFILE (not a valid Dockerfile / parser broke) — refusing to pass vacuously." >&2
  rc=1
fi

# =============================================================================
# A3a — 最终/运行时阶段以非 root USER 收尾
# =============================================================================
echo "-- A3a: the final/runtime stage sets a non-root USER (value is neither root nor 0 nor 0:0) --"

if [[ "${n_from:-0}" -eq 0 ]]; then
  echo "  FAIL A3a cannot locate a final stage (no FROM lines)" >&2
  rc=1
else
  last_from_ln="$( printf '%s\n' "$body" | grep -nE '^[[:space:]]*FROM[[:space:]]' | tail -n 1 | cut -d: -f1 || true )"
  final_stage="$( printf '%s\n' "$body" | awk -v n="${last_from_ln:-1}" 'NR>=n' || true )"
  user_lines="$( printf '%s\n' "$final_stage" | grep -E '^[[:space:]]*USER[[:space:]]+' || true )"

  if [[ -z "$user_lines" ]]; then
    echo "  FAIL A3a the final/runtime stage has NO 'USER' line — the image would run as root by default" >&2
    rc=1
  else
    last_user_line="$( printf '%s\n' "$user_lines" | grep . | tail -n 1 )"
    user_val="$( printf '%s' "$last_user_line" | sed -E 's/^[[:space:]]*USER[[:space:]]+//; s/[[:space:]]+$//' )"
    user_uid="${user_val%%:*}"
    case "$user_uid" in
      root|0)
        echo "  FAIL A3a the final/runtime stage runs as root (USER '$user_val')" >&2
        echo "         the runtime image must drop to a non-root user (e.g. USER 10001:10001)." >&2
        rc=1
        ;;
      "")
        echo "  FAIL A3a the final 'USER' line has an empty value: '$last_user_line'" >&2
        rc=1
        ;;
      *)
        echo "  PASS A3a final stage runs as non-root USER '$user_val'"
        ;;
    esac
  fi
fi

# =============================================================================
# A3b — 无浮动基础镜像(FROM 字面量 + 被 FROM 引用的 ARG 默认值)
# =============================================================================
echo "-- A3b: every base image is version-pinned (no ':latest', no untagged image); FROM-referenced ARG defaults checked too --"

bad_pin=""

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

if [[ "${n_from:-0}" -eq 0 ]]; then
  echo "  FAIL A3b no FROM lines to validate" >&2
  rc=1
else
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
    echo "  FAIL A3b floating/unpinned base image(s) detected:" >&2
    printf '%s' "$bad_pin" | grep . | sed 's/^/           /' >&2 || true
    echo "         every base image must be version-pinned (a non-latest ':tag' or an '@sha256:' digest);" >&2
    echo "         a floating tag makes the immutable build stage non-reproducible." >&2
    rc=1
  else
    echo "  PASS A3b all base images across $n_from FROM line(s) are version-pinned (no floating tag)"
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "dockerfile-hardening-lint: PASS"
else
  echo "dockerfile-hardening-lint: FAIL" >&2
fi
exit $rc
