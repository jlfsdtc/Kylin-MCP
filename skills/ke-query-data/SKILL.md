---
name: ke-query-data
description: 查询 Kyligence Enterprise（KE）源表明细、样本行、模型度量与维度，按字段 ID 查询指标。也用于排查模型查询无匹配索引，或在索引补数后验证指标结果和命中模型。
---

# 查询 KE 源表和指标

用户给出 SQL 时先看用途。查询源表数据用 `query_sql`。为已有模型推荐索引时，把原始查询放入 `sqls` 数组，转到 `ke-load-and-model` 的 `recommend_indexes_from_sql`，保留 SQL 原文和顺序，无需先执行或添加采样 LIMIT。

## 读取源表明细

查表的前 N 行或执行用户给出的只读查询时，使用 `query_sql`，传入 `project`、`sql` 和可选的 `limit`。使用完整表名。未指定顺序时若采用了订单号等排序键，应说明排序方式。示例保留订单明细的全部字段。

```json
{
  "project": "ke_mcp_ssb_sample",
  "sql": "SELECT * FROM SSB.LINEORDER ORDER BY LO_ORDERKEY, LO_LINENUMBER LIMIT 100",
  "limit": 100
}
```

每次一条 Hive SELECT，最多 65,536 个字符，可包含 CTE、JOIN、聚合和 ORDER BY。默认返回 100 行，上限 1000。源表数据走 KE 下推，覆盖范围由源表决定。按 `columns` 的列名和顺序展示 `rows`，保留字符串精度和 null。汇报 `queryId`、`returnedRows` 和排序方式。`truncated=true` 表示还有行，`null` 表示无法确定完整性。示例中的 SQL 已限定 100 行，`truncated=false` 只说明这条查询的结果完整。

## 按模型指标查询

`execute_query` 只接受模型内的字段 ID，不接受 SQL。先读字段详情选出 ID，再查询，最后按返回的列解释结果。宿主中没有这些工具时，请用户按 https://github.com/jlfsdtc/Kylin-MCP 的 README 连接 KE MCP 服务。

## 步骤

1. **确定模型。** 需要 `project` 和 `modelAlias`，Alias 在项目内精确匹配，忽略大小写。用户没给时用 `list_projects` 和 `list_models` 查找。
2. **选字段。** 用同一组 `project` 和 `modelAlias` 调用 `get_measure_details` 与 `get_dimension_details`，有 `nextCursor` 时翻完。
   - 按 `name`、`comment`、`description` 对应用户的说法。度量再看 `expression` 和 `parameters`（聚合函数和来源列），维度再看 `tableAlias`、`column` 和 `dataType`。
   - 只用 `queryable=true` 的字段。为 `false` 时把 `reason` 转述给用户。
   - 多个字段都可能对应用户的说法时（例如两个“金额”度量），说明所选字段及依据，口径差别大时先问用户。
   - 展示字段时保留 `comment` 原文，空字符串和 `null` 含义不同，不要互换。
3. **核对数据范围。** 调用 `get_model_details` 查看模型状态、分区和已有分段。新保存的模型可能仍无分段。`partition=null` 表示没有分区，已构建的全量段或已就绪的时间段决定当前查询覆盖范围。
4. **查询。** 调用 `execute_query`。
5. **解释结果。** 见下文“读取结果”。

## execute_query 参数

| 参数 | 说明 |
| --- | --- |
| `measureIds` | 必填，至少一个度量 ID，不能重复。 |
| `dimensionIds` | 分组维度，不能重复。省略时返回整体聚合的一行。 |
| `filters` | 条件之间为 AND。筛选用的维度不必出现在 `dimensionIds` 中。 |
| `limit` | 默认 100，上限 1000。 |

例如，按供应商大区统计客户国家数，优先选择按客户国家列精确去重的可查询度量，以供应商大区为维度。若模型只有行数度量，可按“大区、国家”两维分组，在 `truncated=false` 时逐区统计非空国家组数，与 SQL 的 `COUNT(DISTINCT …)` 口径一致。

过滤条件有三种形式，不能多带或少带字段：

| `op` | 形式 |
| --- | --- |
| `eq`、`ne`、`gt`、`gte`、`lt`、`lte` | `{"dimensionId": 7, "op": "eq", "value": "华东"}` |
| `in` | `{"dimensionId": 7, "op": "in", "values": ["华东", "华南"]}` |
| `isNull`、`isNotNull` | `{"dimensionId": 9, "op": "isNull"}` |

值的写法取决于该维度的 `dataType`：

| `dataType` | 值 |
| --- | --- |
| `char`、`varchar`、`string` | JSON 字符串 |
| `boolean` | JSON 布尔值 |
| `date` | `"2026-11-30"` |
| `timestamp`、`datetime` | `"2026-11-30 08:00:00"`，可带小数秒，不带时区 |
| `tinyint`、`smallint`、`int`、`integer`、`bigint` | 整数。超出 JS 安全整数范围时写成十进制字符串 |
| `decimal`、`numeric` | 十进制字符串，如 `"12.50"`，位数不超过列的精度和小数位。JSON 小数会被拒绝 |
| `double`、`float`、`real` | 数字或数字字符串 |

其他类型的维度只能用 `isNull` 和 `isNotNull`。区间用同一维度的 `gte` 加 `lt` 两个条件表示。同一维度的“或”用 `in`，跨维度的“或”不受支持。

```json
{
  "project": "sales",
  "modelAlias": "SALES_ORDERS",
  "measureIds": [100001],
  "dimensionIds": [7],
  "filters": [
    { "dimensionId": 3, "op": "gte", "value": "2026-11-01" },
    { "dimensionId": 3, "op": "lt", "value": "2026-12-01" }
  ],
  "limit": 100
}
```

## 读取结果

- **列与行。** `columns` 先是维度后是度量，各自按请求中的 ID 顺序排列，`columns[].name` 是字段名称。`rows` 的每个单元格是字符串或 `null`，数值也以字符串返回，展示时保留原有精度。
- **排序。** 行按分组维度排序，不按度量排序。用户要“前 N 名”时，取回全部分组后自行排序，并且仅在 `truncated=false` 时给出排名。
- **截断。** `truncated=false` 表示结果完整，`true` 表示超过 `limit` 只返回了一部分，`null` 表示 KE 在上游截断、完整性无法确定。后两种情况要告诉用户，并用过滤条件缩小范围或调大 `limit`。
- **数据范围。** 模型有分区时，在回答中写明分段覆盖的区间，不要把合计或排名说成全部数据。若筛选区间没有已就绪的分段，应说明覆盖缺口。空行或 `null` 本身不足以判断是否已构建，也不足以推断源表指标为零。用户要求补齐时间范围时，按 `ke-load-and-model` 的 `build_model_segment` 流程构建缺少的分段。
- **来源。** 在回答中保留 `queryId`。`engineType=CONSTANTS` 且 `matchedModelId=null` 是有效的常量结果，照常使用返回的行。
- **派生指标。** 占比、同比、均值等需要用返回的行自行计算，并说明算法。

## 无匹配索引与补数后的验证

1. `execute_query` 返回 `NO_MATCHING_INDEX` 时，保留原维度、度量和过滤条件。用 `get_model_details` 检查模型状态和分段覆盖，再核对字段是否可查询。仅凭该错误无法断定需要新索引。用户只要求查数时，报告已核实的原因或缺少的证据，不提交写操作。
2. 用户要求推荐索引时，使用能表达原查询口径的 SQL 和目标 Alias 预览建议。仅在用户要求补数时，按 `ke-load-and-model` 的 `build_recommended_indexes` 流程保存并构建。
3. 用户要求验证补数效果时，核对补数请求的 `readiness=READY` 和目标范围。重新读取 `get_dimension_details` 与 `get_measure_details`，按字段定义选择可查询的 ID。能用 `execute_query` 表达原口径时，保留原筛选和分组复查，报告 `queryId` 和 `matchedModelId`。无法表达时明确说明验证范围。

`engineType=NATIVE` 且 `matchedModelId` 与补数返回的 `modelId` 一致，可确认查询命中了目标模型。当前结果未返回实际命中的布局 ID，无法据此确认使用了某个新索引。`CONSTANTS` 和 `query_sql` 的下推结果都不能证明模型命中。

## 错误处理

| `code` | 含义与处理 |
| --- | --- |
| `INVALID_ARGUMENT` | 源表查询检查是否为单条受支持的 SELECT 及内置函数。模型查询检查字段 ID、重复选择、过滤值和维度类型。 |
| `UNSUPPORTED_SEMANTIC` | 字段不可查询（`message` 给出原因），或该维度类型不支持这种过滤。换字段或向用户说明限制。 |
| `NO_MATCHING_INDEX` | 按上节核对模型、分段和查询口径。不要自行删减维度后把结果当作原查询的答案。 |
| `MODEL_MISMATCH` | KE 用下推或其他模型作答，行数据已丢弃。如实报告，不提供数值。常见于目标模型离线或首次构建未完成，而同一事实表的其他模型能作答，可用 `get_model_details` 核对状态。 |
| `UPSTREAM_ERROR` | KE 拒绝、超时或只返回部分结果。模型没有就绪分段时也可能得到这类错误。转述应答中已有的 `queryId` 和 `upstreamCode`，没有就不提。 |
| `INCOMPATIBLE_RESPONSE` | KE 应答缺少必要字段、行宽与列数不符或来源无法核实。例如源表 SQL 返回了模型索引命中，报告错误并保留可用的 `queryId`。 |
| `NOT_FOUND_OR_FORBIDDEN`、`PERMISSION_DENIED` | 模型不存在、不可见，或当前用户无权查询。 |

Alias 改指另一个模型后，原来的字段 ID 和游标都作废，从字段详情的首页重新读取。
