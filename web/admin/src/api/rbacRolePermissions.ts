import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// RBAC Role -> Permission（平台角色 -> 权限授予矩阵定义模型）Admin 只读 API 封装。字段严格
// 对齐后端只读投影（internal/tenant/admin_rbac_role_permission_read.go 的
// RbacRolePermission，经 SECURITY DEFINER 函数 migrations/000065 curated 投影）：
//   - 路由：GET /api/admin/v1/rbac-role-permissions（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/rbac-role-permissions'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。RBAC 定义模型无服务端业务过滤维度，后端仅接受标准 limit / cursor
//     查询参数（validateAdminReadListRequest 白名单）。故本封装只透传 limit / cursor。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_RBAC_ROLE_PERMISSION_READ_ENABLED flag
//     门控，且依赖迁移 000065（schema>54，需 000055-057 cutover 后才 apply）。在开关关闭 /
//     迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// **范围边界（刻意收紧、无 PII）**：本传输模型只暴露 RBAC **定义模型**——角色的 code /
// name / scope_type / is_system，以及每个角色被授予的权限（code + description）数组。它
// **绝不**包含用户 -> 角色绑定、任何管理员用户标识、或任何内部 UUID：那是另一张更敏感的面，
// 不属本 reader。permission_count 与 permissions 长度恒一致（后端同源计算）。

/**
 * 一个角色所授予的单条权限的公共只读投影：仅权限的稳定公共标识（permission_code）与其
 * 人类可读描述（permission_description）。绝不含任何内部 UUID。
 */
export interface RbacRolePermissionGrant {
  /** 权限稳定公共标识（如 invoice.read、setting.read）。 */
  permission_code: string
  /** 权限的人类可读描述（varchar(255)，可能为空串）。 */
  permission_description: string
}

/**
 * RBAC 角色 -> 权限公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 */
export interface RbacRolePermission {
  /** 角色稳定公共标识（如 SUPER_ADMIN、MERCHANT_ADMIN）。 */
  role_code: string
  /** 角色显示名（varchar(100)）。 */
  role_name: string
  /** 角色范围类型：PLATFORM | MERCHANT（ck_roles_scope_type 背书）。 */
  scope_type: string
  /** 是否为系统内置角色。 */
  is_system: boolean
  /** 该角色授予的权限条数（>=0，恒等于 permissions.length）。 */
  permission_count: number
  /** 该角色授予的权限数组（可能为空数组：尚无任何授予的角色）。 */
  permissions: RbacRolePermissionGrant[]
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RbacRolePermission]。 */
export interface RbacRolePermissionPage {
  items: RbacRolePermission[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度。
 */
export interface ListRbacRolePermissionsParams {
  limit?: number
  cursor?: string
}

const RBAC_ROLE_PERMISSIONS_PATH = '/rbac-role-permissions'

/**
 * GET /rbac-role-permissions —— 游标分页列出 RBAC 角色 -> 权限定义模型（DESC 最新优先，
 * 游标不透明）。仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listRbacRolePermissions(
  params: ListRbacRolePermissionsParams = {},
): Promise<RbacRolePermissionPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<RbacRolePermissionPage>>(
    RBAC_ROLE_PERMISSIONS_PATH,
    { params: query },
  )
  return response.data.data
}
