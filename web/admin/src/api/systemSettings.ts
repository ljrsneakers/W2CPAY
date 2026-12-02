import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// System Setting（带作用域的系统配置台账）Admin 只读 API 封装。字段严格对齐后端
// 只读投影（internal/tenant/admin_system_setting_read.go 的 SystemSetting，经
// SECURITY DEFINER 函数 migrations/000066 curated 投影）：
//   - 路由：GET /api/admin/v1/system-settings（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/system-settings'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。仅接受标准 limit / cursor 查询参数。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_SYSTEM_SETTING_READ_ENABLED flag
//     门控，且依赖迁移 000066（schema>54，需 000055-057 cutover 后才 apply）。在
//     开关关闭 / 迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// **机密边界（安全关键）**：system_settings 的值在 is_encrypted=true 时为**密文**。
// 后端在 SQL definer 内强制值遮罩：对任何加密行、以及键名命中凭据 / URL 形态的明文行，
// setting_value 一律返回 JSON null，并置 value_withheld=true。前端**绝不**会收到密文,
// 表格对被隐藏值渲染为占位标签。
//
// 数值语义：version 为乐观并发版本(JSON number，有界计数)，前端建模为 number；
// setting_value 为任意 JSON 值(字符串原样,绝不 Number() 化),故建模为 unknown。

/**
 * 系统配置公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 */
export interface SystemSetting {
  /** 作用域类型：PLATFORM | MERCHANT | STORE。 */
  scope_type: string
  /** 配置键（varchar(128)）。 */
  setting_key: string
  /** 是否加密：为真时值为密文，后端一律遮罩为 null。 */
  is_encrypted: boolean
  /** 值是否被后端隐藏（加密行，或键名命中敏感 denylist 的明文行）。 */
  value_withheld: boolean
  /**
   * 配置值：任意 JSON 值。仅在未隐藏时携带真实值（字符串原样透传，绝不 Number() 化）；
   * 隐藏时为 JSON null。渲染前须先看 value_withheld / is_encrypted。
   */
  setting_value: unknown
  /** 乐观并发版本（>=1）。 */
  version: number
  /** 更新时间（RFC3339，NOT NULL）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[SystemSetting]。 */
export interface SystemSettingPage {
  items: SystemSetting[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListSystemSettingsParams {
  limit?: number
  cursor?: string
}

const SYSTEM_SETTINGS_PATH = '/system-settings'

/**
 * GET /system-settings —— 游标分页列出系统配置台账（DESC 最新优先，游标不透明）。
 * 仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listSystemSettings(
  params: ListSystemSettingsParams = {},
): Promise<SystemSettingPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<SystemSettingPage>>(
    SYSTEM_SETTINGS_PATH,
    { params: query },
  )
  return response.data.data
}
