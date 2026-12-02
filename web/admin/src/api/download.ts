import { apiClient } from './http'

// 只读 NDJSON 导出下载助手（顶层集合导出端点共用）。
//
// 覆盖端点（均为 GET、返回 application/x-ndjson 流、服务端最多 50,000 行）：
//   /api/admin/v1/invoices/export
//   /api/admin/v1/payment-intents/export
//   /api/admin/v1/manual-review-cases/export
//   /api/admin/v1/audit-logs/export
//   /api/admin/v1/rate-quotes/export
//
// 鉴权走内存态 Bearer（由 http.ts 请求拦截器注入），因此普通 <a download> 无法携带
// 令牌 —— 必须经 apiClient 以 responseType:'blob' 取回，再用 Object URL 合成点击触发
// 浏览器保存。导出为读操作（GET），不带 CSRF / Idempotency / step-up。
//
// 过滤参数与对应列表端点同构：服务端只收窄不拓宽、未知 / 重复 / 非法参数会 400，故调用
// 方只应传入当前“已应用”的列表过滤快照，保证导出结果与页面可见列表严格一致。

/** 导出查询参数：值为 undefined / null / 空串的键会被剔除，不发往服务端。 */
export type ExportParams = Record<string, string | number | boolean | null | undefined>

/** 清洗为 axios 可用的字符串键值对，跳过空值（避免向白名单化导出端点传空参致 400）。 */
function buildExportParams(params?: ExportParams): Record<string, string> {
  const out: Record<string, string> = {}
  if (!params) {
    return out
  }
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') {
      continue
    }
    out[key] = String(value)
  }
  return out
}

// 从 Content-Disposition 提取服务端建议文件名（filename* 优先，其次 filename）；
// 解析失败时回退到 `${fallbackBase}-${时间戳}.ndjson`。
function resolveFilename(disposition: unknown, fallbackBase: string): string {
  const header = typeof disposition === 'string' ? disposition : ''
  const star = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(header)
  if (star && star[1]) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''))
    } catch {
      // 落到下方普通 filename / 回退分支。
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(header)
  if (plain && plain[1]) {
    return plain[1].trim()
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  return `${fallbackBase}-${stamp}.ndjson`
}

/**
 * 拉取只读 NDJSON 导出流并触发浏览器下载。失败时抛出（由调用方按既有
 * toApiError / isForbidden 模式捕获处理）。
 *
 * @param path         相对 apiClient.baseURL（/api/admin/v1）的导出路径，如 '/invoices/export'。
 * @param fallbackBase 服务端未提供 Content-Disposition 文件名时的回退文件名主体（不含扩展名与时间戳）。
 * @param params       与列表页同构的“已应用”过滤参数（可选）。
 */
export async function downloadNdjsonExport(
  path: string,
  fallbackBase: string,
  params?: ExportParams,
): Promise<void> {
  const response = await apiClient.get<Blob>(path, {
    params: buildExportParams(params),
    responseType: 'blob',
  })
  const filename = resolveFilename(
    response.headers?.['content-disposition'],
    fallbackBase,
  )
  const objectUrl = URL.createObjectURL(response.data)
  try {
    const anchor = document.createElement('a')
    anchor.href = objectUrl
    anchor.download = filename
    anchor.rel = 'noopener'
    document.body.appendChild(anchor)
    anchor.click()
    document.body.removeChild(anchor)
  } finally {
    // 延后释放 Object URL，确保点击已被浏览器接管后再回收。
    setTimeout(() => URL.revokeObjectURL(objectUrl), 0)
  }
}
