---
name: ke-mcp
description: 使用 Kyligence Enterprise（KE）MCP 发现项目、模型和数仓表，按度量和维度查询指标，或按用户指定的范围从数仓表创建模型、构建和刷新分段。
---

# 使用 KE MCP

使用宿主已连接的 KE 工具。用户已给出项目、模型 Alias 或字段 ID 时，直接从对应工具开始。需要配置连接或查看完整参数示例时，参阅 [README.md](README.md)。

## 定位项目、表和模型

| 用户要找什么 | 调用方式 |
| --- | --- |
| 可访问的项目 | 调用 `list_projects`，用返回的 `items[].name` 作为 `project`。 |
| 已加载到项目的表 | 调用 `list_tables`，可用 `database` 筛选。 |
| 数仓中可供建模的表 | 调用 `list_dw_tables`。省略 `sourceId` 或传 `null` 查默认源，指定字符串查单个命名源。冷缓存可能返回空页，描述结果时保留来源范围。 |
| 模型与分段 | `list_models` 默认列出在线模型，按需指定 `status`。取 `items[].alias` 作为 `modelAlias`，用 `get_model_details` 读取关联、分区和分段。需要近期作业时传 `includeJobs: true`。即使 `jobsStatus=FORBIDDEN`，也可使用返回的模型详情。 |

列表翻页时，用 `nextCursor` 作为下次的 `cursor`，保持工具、范围、筛选条件和页大小一致。模型页经权限过滤后可能为空，只要 `nextCursor` 有值就还有下一页。

解释分段范围时保留 `range.start` 和 `range.end` 的十进制字符串。时间分段以毫秒计，Kafka 分段以源偏移量计。

## 查询指标

1. 用同一组 `project` 和 `modelAlias` 调用 `get_measure_details`、`get_dimension_details`，按聚合口径、来源列和表角色选字段。展示详情时保留 `comment` 原文、空字符串和 `null`。仅把 `queryable=true` 的字段用于查询。
2. 调用 `execute_query`。`measureIds` 至少包含一个度量 ID，`dimensionIds` 决定分组，省略时做整体聚合。`filters` 中的条件按 AND 组合，`in` 使用 `values`，`isNull` 和 `isNotNull` 只传 `dimensionId` 与 `op`。日期使用 ISO 日期字符串，精确小数和大整数使用十进制字符串。
3. 成功时按 `structuredContent.columns` 的顺序解释 `rows`，保留 `queryId`。列按维度在前、度量在后排列，`columns[].name` 为所选字段的名称。`truncated=true` 表示只返回部分行，`null` 表示截断情况无法确定。`engineType=CONSTANTS` 且 `matchedModelId=null` 是有效的常量结果，保留 KE 返回的行。若 KE 在分配 ID 前拒绝查询，按实际错误码说明原因，仅转述应答中已有的 `queryId` 或 `upstreamCode`。

## 创建模型和刷新分段

- 用户要求从表建模时，调用 `quick_create_model`。将所选数仓表的 `sourceId`、`database`、`table` 原样组成 `tableRef`，并传入目标 `project` 和 `modelAlias`。省略 `dimensionColumns` 会选择可见且支持的标量列，传 `[]` 只建立行数度量。该工具在半自动项目中通过 SQL 建模 API 保存模型并提交首次构建。
- 用户要求刷新普通批模型时，调用 `quick_refresh_model`，传 `project` 和 `modelAlias`。指定范围时从模型详情选择 `segmentIds`，省略则刷新首次调用时选中的全部既有段。该请求绑定首次解析的 UUID。Alias 改指另一模型时，报告 `MODEL_CONFLICT` 并让用户核对目标。流式、融合和需要选择子分区的模型返回 `UNSUPPORTED_SEMANTIC`。
- 每个新的写操作生成一个 UUID 作为 `requestId`，保留原参数。查看进度或遇到超时、含义未明的 5xx 时，在原 KE 实例、原用户身份及同一登记库下，用同一 ID 和原参数复核。已有完整回执时，工具优先按已知作业 ID 查询。`SUBMISSION_UNKNOWN` 可带有部分已核实的 `jobIds`，这些 ID 会跨进程保留。若复核后仍缺少范围对应的作业，报告 `requestId`、已知 ID 和待确认步骤。
- 遇到 `REQUEST_CONFLICT` 时核对原请求参数。若刷新被 KE 明确拒绝，例如 `upstreamCode=KE-010022210` 表示目标段已不存在，报告已登记的失败。若首次构建返回 `MODEL_CONFLICT` 且 `actualJobType=INDEX_REFRESH`，说明 KE 已提交刷新，按返回的 `jobIds` 跟踪。
- 汇报时用 `phase` 说明本次作业进展，用 `readiness` 说明模型当前能否查询所选范围。`targetSegmentIds` 是本次刷新的原段，`jobs[].targetSegments` 保留该作业生成的段。同一范围后续又被刷新时，以当前分段和索引判断就绪状态。
