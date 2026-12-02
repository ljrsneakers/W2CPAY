import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 金额分配桶（AmountAllocationBucket）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为顶层集合（GET /amount-allocation-buckets），授权为 setting.read + 平台范围。
//   - 每条为店铺 + 钱包 + 链资产的“容量台账”（stores + wallets + chain_assets 的 JOIN），
//     用于排障“分配桶耗尽 → 唯一金额收款失败”：对照理论容量 / 软硬上限 / 活跃预留数。
//   - 路由：游标分页，游标为后端不透明 base64url，原样回传。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：基础金额与后缀区间/步长以 PostgreSQL numeric::text 原样输出（十进制原子文本），
// 前端必须建模为 string，绝不可当作 number 处理（不解析、不做算术、原样展示）。
//
// ⚠️ 关键区分：条目字段 next_cursor（number）是“桶自身的分配进度计数器”这一业务字段，
// 并非分页游标；分页游标是 AmountAllocationBucketPage.next_cursor（string，不透明），
// 二者必须严格区分——绝不可把条目的数值 next_cursor 回喂给分页 cursor。

/**
 * 金额分配桶公共只读投影，逐字段对齐后端 tenant.AmountAllocationBucket。
 * base_amount_atomic 与 suffix_min/max/step_atomic 为十进制原子文本 string；
 * 时间字段为 RFC3339 字符串。
 */
export interface AmountAllocationBucket {
  /** 所属店铺号。 */
  store_no: string
  /** 收款钱包地址。 */
  wallet_address: string
  /** 链网络（如 TRON）。 */
  network: string
  /** 资产代码（如 USDT）。 */
  asset_code: string
  /** 基础金额（原子单位，numeric::text，string）。 */
  base_amount_atomic: string
  /** 后缀配置版本。 */
  suffix_config_version: number
  /** 后缀下界（原子单位，numeric::text，string）。 */
  suffix_min_atomic: string
  /** 后缀上界（原子单位，numeric::text，string）。 */
  suffix_max_atomic: string
  /** 后缀步长（原子单位，numeric::text，string）。 */
  suffix_step_atomic: string
  /** 理论容量（该桶可产生的唯一金额组合数）。 */
  theoretical_capacity: number
  /** 软上限。 */
  soft_limit: number
  /** 硬上限。 */
  hard_limit: number
  /** 活跃预留数（当前占用的唯一金额数）。 */
  active_reservation_count: number
  /**
   * 分配游标（number）：桶自身的分配进度计数器，是业务字段而非分页游标。
   * 切勿与 AmountAllocationBucketPage.next_cursor（string，分页令牌）混淆。
   */
  next_cursor: number
  /** 乐观锁版本。 */
  version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[AmountAllocationBucket]。 */
export interface AmountAllocationBucketPage {
  items: AmountAllocationBucket[]
  /**
   * 为空表示没有更多数据；为不透明分页游标（string），原样回传即可。
   * 注意：这与条目内的 next_cursor（number，业务分配计数器）是两回事。
   */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListAmountAllocationBucketsParams {
  limit?: number
  cursor?: string
}

const AMOUNT_ALLOCATION_BUCKETS_PATH = '/amount-allocation-buckets'

/**
 * GET /amount-allocation-buckets —— 游标分页列出金额分配桶容量台账
 * （分页游标为不透明 base64url，取自 page.next_cursor，原样回传）。
 */
export async function listAmountAllocationBuckets(
  params: ListAmountAllocationBucketsParams = {},
): Promise<AmountAllocationBucketPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<
    AdminEnvelope<AmountAllocationBucketPage>
  >(AMOUNT_ALLOCATION_BUCKETS_PATH, { params: query })
  return response.data.data
}
