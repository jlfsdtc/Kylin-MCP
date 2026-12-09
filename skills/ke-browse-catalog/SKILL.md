---
name: ke-browse-catalog
description: 在 Kyligence Enterprise（KE）中查找项目、已加载的表、数仓表、模型、分段和近期作业。用户问“有哪些项目、表或模型”“某个模型的关联、分区和分段范围”“表加载了吗”“最近的构建或刷新作业怎么样”时使用，也用于在指标查询或建模前确定 project 和 modelAlias。依赖 KE MCP 的 list_projects、list_tables、list_dw_tables、list_models、get_model_details。
---

# 浏览 KE 目录

用 KE MCP 的只读工具从项目逐级定位到表、模型和分段。用户已给出 `project` 或 `modelAlias` 时，跳过对应的列表步骤，直接读详情。宿主中没有这些工具时，请用户按 https://github.com/jlfsdtc/Kylin-MCP 的 README 连接 KE MCP 服务。

## 选择工具

| 用户要找什么 | 工具 | 要点 |
| --- | --- | --- |
| 可访问的项目 | `list_projects` | `name` 可选，按名称过滤。取 `items[].name` 作后续的 `project`，`permission` 是本人在该项目的权限。 |
| 项目中已加载的表 | `list_tables` | `database` 可选，忽略大小写。返回 `sourceId`、`database`、`table`、`identity`、`sourceType`，`sourceType=1` 为流式来源。 |
| 数仓中可供建模的表 | `list_dw_tables` | 每次只查一个源。省略 `sourceId` 或传 `null` 查默认源，传字符串查该命名源。`loaded` 和 `nameConflict` 是 KE 返回的已加载标志和同名标志，建模时仍以 `quick_create_model` 按来源核对的结果为准。 |
| 模型 | `list_models` | 默认只列 `ONLINE`。没找到时依次用 `status` 查 `OFFLINE`、`WARNING`、`BROKEN`，首次构建尚未完成的新模型处于 `OFFLINE`。取 `items[].alias` 作 `modelAlias`。 |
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
- **作业。** `jobsStatus=AVAILABLE` 时读 `recentJobs`，内容是近一周内最近更新的最多 10 个本模型作业，空数组表示没有。`FORBIDDEN` 表示当前用户缺少运维权限，`UNAVAILABLE` 表示作业接口暂时不可用，这两种情况下其余详情仍然有效。由 `quick_create_model` 或 `quick_refresh_model` 提交的作业，`recentJobs[].tag` 等于当时的 `requestId`。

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
