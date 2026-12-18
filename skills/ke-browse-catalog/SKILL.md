---
name: ke-browse-catalog
description: 在 Kyligence Enterprise（KE）中浏览项目、已加载表、数仓表和模型，查看模型关联、分区、分段范围以及近期构建、索引补数和刷新作业。也用于在查询、建模或推荐索引前确认项目、模型 Alias 和目标分段。
---

# 浏览 KE 目录

用 KE MCP 查找当前用户可见的项目、表与模型。已知项目可直接列其表或模型，已知项目和模型 Alias 可直接查详情。

## 选择工具

| 用户要找什么 | 工具 | 要点 |
| --- | --- | --- |
| 可访问的项目 | `list_projects` | `name` 可选，按名称过滤。取 `items[].name` 作后续的 `project`，`permission` 是本人在该项目的权限。 |
| 项目中已加载的表 | `list_tables` | `database` 可选，忽略大小写。返回 `sourceId`、`database`、`table`、`identity`、`sourceType`，`sourceType=1` 为流式来源。 |
| 数仓中的源表 | `list_dw_tables` | 每次只查一个源。省略 `sourceId` 或传 `null` 查默认源，传字符串查该命名源。`loaded` 和 `nameConflict` 来自 KE 数仓目录。需要项目内可用于建模的表标识时，读取 `list_tables.items[].identity`。 |
| 模型 | `list_models` | 默认只列 `ONLINE`。用户要“全部模型”时，分别查 `ONLINE`、`OFFLINE`、`WARNING`、`BROKEN` 并翻完各自的页。取 `items[].alias` 作 `modelAlias`。 |
| 模型结构、分段和作业 | `get_model_details` | 返回 `factTable`、`joins`、`partition`、`status`、`segments`。需要作业时传 `includeJobs: true`。 |

`list_dw_tables` 的空结果只代表本次所查的单个源：KE 表名缓存未就绪时也会返回空页。描述结果时说明查的是默认源还是哪个命名源，不要据此断言数仓里没有这张表。

## 翻页

- `pageSize` 默认 50，范围 1–200。把 `nextCursor` 原样作为下一次的 `cursor`，同时保持工具、项目、筛选条件和 `pageSize` 不变，否则返回 `INVALID_ARGUMENT`，需要从首页重读。
- 以 `nextCursor` 为 `null` 判断结束。模型页经可见性过滤后可能是空页，后面仍可能有数据。
- 用户要“全部”或数量时翻完所有页。工具不返回总数，数量要逐页累加 `items` 的实际条数。只读了部分页时，在回答中说明。

## 解读模型详情

- **分段范围。** `segments[].range.start` 和 `range.end` 是十进制字符串，时间分段为毫秒时间戳，Kafka 分段为源偏移量，`range` 可以为 `null`。全量段是 `"0"` 到 `"9223372036854775807"`。这些值超出双精度可精确表示的范围，按字符串处理。毫秒值按 KE 服务器的时区取整，不一定是 UTC 零点。KE 自动生成的分段 `name`（如 `19920101000000_19930101000000`）是同一范围的服务器本地时间。换算成日期展示时写明时区并保留原值。
- **分段状态。** `status` / `statusToDisplay` 为 `READY` / `ONLINE` 时可查询，`NEW` / `LOADING` 为构建中。刷新进行时旧段显示 `READY` / `LOCKED`，对应新段显示 `NEW` / `REFRESHING`。
- **分区。** `partition` 为 `null` 表示无分区。`subpartitionColumns` 非空表示多级分区模型。
- **作业。** 默认 `jobsStatus=NOT_REQUESTED`。传 `includeJobs=true` 且状态为 `AVAILABLE` 时，`recentJobs` 包含近一周内最近更新的最多 10 个本模型作业。`FORBIDDEN` 表示权限不足，`UNAVAILABLE` 表示暂时无法读取作业，两种情况下仍可使用模型详情。

## 核对索引补数范围与作业

1. 用 `list_models` 的 `items[].modelId` 核对模型 UUID，后续调用仍传 `project` 和 `modelAlias`。从 `get_model_details` 按范围选取 `segments[].id`。缺少对应分段时说明覆盖缺口，避免把空列表改成省略 `segmentIds`，后者会选择全部已有分段。
2. 查看近期作业时传 `includeJobs=true`。MCP 提交的构建、补数和刷新作业用 `requestId` 作为 `tag`。按 `recentJobs[].tag` 和已知的 `jobId` 查找，核对 `type`、`status` 与 `targetSegments`。推荐索引补数的 `INDEX_BUILD` 处理原段，`INDEX_REFRESH` 处理替换段。
3. 近期列表可能不完整，分段在线也无法单独证明新索引已就绪。只查近期记录时使用上述只读工具。需复核已发起的补数请求时，按 `ke-load-and-model` 用原参数复核 `build_recommended_indexes` 的 `phase` 和 `readiness`。若只知道作业标签，不能据此重建原请求。

## 错误处理

错误应答带 `isError: true`，`content[0].text` 是含 `code` 和 `message` 的 JSON。

| `code` | 处理 |
| --- | --- |
| `NOT_FOUND_OR_FORBIDDEN` | 目标不存在或当前用户不可见，KE 不区分这两种情况。用列表工具核对拼写，并如实转述两种可能。 |
| `PERMISSION_DENIED` | 当前 KE 用户无权访问，告知用户所缺的权限范围。 |
| `INVALID_ARGUMENT` | 参数未通过校验，或游标与当前工具、范围、页大小不符。修正参数或从首页重读。 |
| `MODEL_CONFLICT` | 读取期间 Alias 改指了另一个模型。重新调用一次。 |
| `UPSTREAM_ERROR` | KE 请求失败、超时或返回业务错误，可带 `upstreamCode`。项目名不存在时，`list_models` 和 `list_dw_tables` 以 `upstreamCode=KE-010001201` 报这类错误。只读调用可重试一次，仍失败则转述错误码。 |
| `CONFIGURATION_ERROR` | 按 KE MCP 的 README 核对宿主配置。`KE_BASE_URL` 填部署实际的 HTTP 或 HTTPS 地址及路径，凭据分别由 `KE_USERNAME` 和 `KE_PASSWORD` 提供。 |
| `INCOMPATIBLE_RESPONSE` | KE 应答不符合工具契约，通常是版本差异。直接报告，不要重试。 |

## 接下来

- 要将数仓表加载到项目时，使用 `ke-load-and-model` 的 `load_tables`，传入相同的 `sourceId` 和数仓中的 `库名.表名` 列表。
- 要查指标数值时，用所得的 `project` 和 `modelAlias` 继续 `ke-query-data` 的流程。
- 要预览源表数据时，把 `project` 和完整表名交给 `ke-query-data` 的 `query_sql` 流程。
- 要从数仓表建模或刷新分段时，把 `list_dw_tables` 行中的 `sourceId`、`database`、`table` 或模型详情中的 `segments[].id` 交给 `ke-load-and-model` 的流程。
- 用多张表建星型模型时，先用 `list_tables` 核对它们在项目中的完整表名，再按 `ke-load-and-model` 的 `create_model_from_sql` 流程提交关联 SQL。
- 要为已有模型推荐新索引时，按 `ke-load-and-model` 的 `recommend_indexes_from_sql` 流程预览。用户还要求补数时，沿用该模型和已核对的分段范围。
