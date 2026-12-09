---
name: ke-load-and-model
description: 在 Kyligence Enterprise（KE）中加载数仓表，从单表或 SQL 建模，按时间范围构建新分段，或刷新已有分段并跟踪作业。适用于“加载表”“建星型模型”“构建 1992 年数据”“刷新这个模型”或复核写请求。使用 load_tables、quick_create_model、create_model_from_sql、build_model_segment、quick_refresh_model。
---

# 加载 KE 表、创建模型和构建或刷新分段

只要求加载表时，用 `load_tables` 将表元数据加入项目。创建单表模型并首次全量构建用 `quick_create_model`。创建星型模型用 `create_model_from_sql` 保存 JOIN 和聚合定义，再按用户要求用 `build_model_segment` 构建指定时间范围。重算已有段用 `quick_refresh_model`。

## requestId 规则

每个写调用都带 `requestId`。服务把它和参数摘要登记在本地，重复发送同一请求不会产生重复作业。

1. 每个新的业务操作用工具生成一个新的随机 UUID，例如 `uuidgen` 或 `python3 -c "import uuid; print(uuid.uuid4())"`，不要手写，也不要复用文档示例中的值。与旧请求撞号且参数相同时，服务会把它当作复核，不提交新作业。把 `requestId` 连同原参数告诉用户，之后查进度要用。
2. 查看进度或处理超时时，原样重放请求。已发送但结果未知的步骤只读复核。多步骤请求在确认前一步成功后，可继续提交尚未发送的步骤，例如首次构建或初始化分区后的建段。
3. 改变业务参数时为新操作生成 UUID，否则返回 `REQUEST_CONFLICT`。加载表清单按忽略大小写的集合计算摘要，建模 SQL 保留原文和顺序。省略 `segmentIds` 或 `dimensionColumns` 与显式列出也算不同参数。
4. 应答为 `SUBMISSION_UNKNOWN` 或请求超时时，只用原 `requestId` 和原参数复核，不要换新 ID 重试，否则可能重复提交。
5. 复核须在同一 KE 实例、同一用户身份、同一登记目录（`KE_OPERATION_DIR`，默认 `~/.ke-mcp`）下进行。

## 加载项目表（load_tables）

使用项目管理权限（`MANAGEMENT`）调用 `load_tables`。每个请求对应一个数据源，`sourceId` 省略或传 `null` 表示默认源。若要求加载某库的全部表，先按该库和来源翻完 `list_dw_tables`，将每行的原始 `database` 与 `table` 拼为 `库名.表名`。传至少一张表，表名按忽略大小写比较，重复项和通配符会被拒绝。

```json
{
  "project": "ke_mcp_ssb_sample",
  "tables": ["SSB.LINEORDER", "SSB.CUSTOMER"],
  "requestId": "<新生成的 UUID>"
}
```

成功返回的 `loaded` 按输入顺序包含已核实的项目表标识，含原先已加载的同源表，可直接用于建模 SQL。部分失败时分别报告 `loaded`、`failed`、`unknown`。收到 `SUBMISSION_UNKNOWN` 时以原请求复核。若 KE 以 `KE-010007011` 在加载前拒绝整批，将清单拆小，每批使用新 UUID。

## 从表建模：quick_create_model

前提：项目为半自动模式，当前用户有项目管理权限，表来自非流式来源，目标 Alias 尚未使用。

| 参数 | 说明 |
| --- | --- |
| `project`、`modelAlias` | 目标项目和新模型的 Alias。 |
| `tableRef` | `{"sourceId": …, "database": …, "table": …}`，三个键都必填。从 `list_dw_tables` 的行原样复制，默认源的 `sourceId` 写 `null`。库名和表名分开写，不含 `.`。 |
| `dimensionColumns` | 省略时把全部可见的标量列建为维度，传 `[]` 只建行数度量，传列名数组则只用这些列。列名忽略大小写。 |
| `requestId` | 见上文。 |

```json
{
  "project": "sales",
  "modelAlias": "SALES_ORDERS",
  "tableRef": { "sourceId": null, "database": "DW", "table": "ORDERS" },
  "dimensionColumns": ["REGION", "ORDER_DATE"],
  "requestId": "<新生成的 UUID>"
}
```

工具按需加载表，建立无分区、无关联的单表批模型，包含所选维度和一个行数度量（`COUNT(1)`），然后提交全量构建。

## 用 SQL 建模（create_model_from_sql）

需要 JOIN、多种聚合或用户已给出建模 SQL 时，使用 `create_model_from_sql`。在半自动项目中以项目管理权限调用，目标 Alias 应尚未使用。用 `list_tables` 确认事实表和维表均已加载，用 `load_tables` 补齐缺少的表。SQL 中使用项目表标识。

```json
{
  "project": "ke_mcp_ssb_sample",
  "modelAlias": "SSB_SUPPLIER_COUNTRIES",
  "sqls": [
    "SELECT s.S_REGION, COUNT(DISTINCT c.C_NATION) FROM SSB.LINEORDER lo JOIN SSB.SUPPLIER s ON lo.LO_SUPPKEY = s.S_SUPPKEY JOIN SSB.CUSTOMER c ON lo.LO_CUSTKEY = c.C_CUSTKEY GROUP BY s.S_REGION"
  ],
  "requestId": "<新生成的 UUID>"
}
```

每个数组元素是一条查询。KE 必须返回一个覆盖全部输入 SQL 的新批模型。成功时返回 `requestId`、`modelAlias`、`modelId`、`factTable` 和当前 `status`。工具保存模型与索引定义，首次构建另行进行。用 `get_model_details` 查看关联，用字段详情工具查看维度和度量。保存结果为 `SUBMISSION_UNKNOWN` 时，以同一请求 ID、相同 SQL 文本和顺序复核。

## 按时间范围构建（build_model_segment）

用 `get_model_details` 查看时间分区及已有范围。普通批模型按 `[start, end)` 增加一个分段并构建全部索引。传十进制毫秒字符串，按 KE 服务器时区及分区精度换算。上海时间 1992 年的订单范围是 `694195200000` 至 `725817600000`。

```json
{
  "project": "ke_mcp_ssb_sample",
  "modelAlias": "SSB_LINEORDER_STAR",
  "start": "694195200000",
  "end": "725817600000",
  "partition": { "column": "LINEORDER.LO_ORDERDATE", "format": "yyyy-MM-dd" },
  "requestId": "<新生成的 UUID>"
}
```

已有分区时可省略 `partition`。模型尚未分区且没有分段时，显式提供模型列和格式以初始化分区。提交后记录 `requestId`、`jobIds`；以相同参数重放，查看 `jobs[].targetSegments`、`phase`、`readiness` 和目标 `range`。已有范围重叠时，需重算旧数据可使用刷新工具。若错误携带 `actualRange`，按实际作业 ID 和边界核对 KE 的取整结果。

## 刷新分段：quick_refresh_model

前提：当前用户有项目运维权限，模型是普通批模型，选中的分段没有正在进行的构建、刷新或合并。

| 参数 | 说明 |
| --- | --- |
| `project`、`modelAlias` | 目标模型。 |
| `segmentIds` | 取自 `get_model_details` 的 `segments[].id`，不能重复。省略时刷新首次调用时已有的全部分段，之后的复核沿用这一范围。 |
| `requestId` | 见上文。 |

刷新重建已有分段；扩展时间范围使用 `build_model_segment`。请求绑定首次调用时解析出的模型 UUID。流式模型、融合模型和多级分区模型返回 `UNSUPPORTED_SEMANTIC`。

## 读取构建和刷新作业进度

| 字段 | 含义 |
| --- | --- |
| `phase` | 本次请求的作业进展：`SUBMITTED` 进行中，`SUCCEEDED` 全部成功，`PARTIAL_FAILURE` 部分失败，`FAILED` 全部失败。 |
| `readiness` | 模型当前能否查询目标范围：`READY` 可查询，`PENDING` 等待作业，`OFFLINE` 作业已结束但模型处于离线，`UNKNOWN` 无法确认。 |
| `jobIds`、`modelId` | 本次请求的 KE 作业 ID 和模型 UUID。 |
| `tableIdentity` | `quick_create_model` 返回的 KE 表标识。 |
| `targetSegmentIds` | 仅刷新返回，记录此次选定的旧段。 |
| `jobs[]` | 按范围构建和刷新均返回。各项含 `jobId`、`status` 和 `targetSegments`，可按作业追踪实际处理的新段。 |

- 汇报时分开说明 `phase` 和 `readiness`，并给出 `requestId` 与 `jobIds`。两者可以不同步：同一范围后来又被刷新时，旧请求的 `phase` 不变，`readiness` 反映当前分段。
- 查进度时用原参数重新调用，间隔至少一分钟，不要密集轮询。用户不需要等待时，交付 `requestId` 后结束即可。
- 新模型可用 `list_models` 的 `status="OFFLINE"` 查找。用 `phase` 确认作业是否完成，按 `readiness=READY` 确认目标范围可查。作业终结后模型仍可能处于 `OFFLINE`。

## 错误处理

| 应答 | 含义与处理 |
| --- | --- |
| `SUBMISSION_UNKNOWN` | 已发送的步骤（`load`、`save`、`partition` 或 `segments`）结果尚无完整证据，`jobIds` 可能为空或只含部分作业。用原参数复核，并报告仍待确认的步骤。 |
| `REQUEST_CONFLICT` | 该 `requestId` 已登记了不同的操作或参数。核对原参数：查原操作进度就用原参数复核，确实是新操作就换新 UUID。 |
| `MODEL_CONFLICT`，建模时 Alias 已被使用或表来源不符 | Alias 已被使用时请用户另选一个。表来源不符时核对 `tableRef.sourceId` 是否对应项目中已加载的同名表。修正后用新 UUID 发起。 |
| `MODEL_CONFLICT`，带 `actualJobType="INDEX_REFRESH"` | 首次构建与并发建段冲突，KE 实际提交了刷新作业。按返回的 `jobIds` 跟踪，不要重新建模。 |
| `MODEL_CONFLICT`，刷新时 Alias 已改指其他模型 | 停止，让用户核对目标模型。原请求始终绑定原模型。 |
| `MODEL_CONFLICT`，选中的分段正在构建、刷新或合并 | 等相关作业结束后再试。 |
| `UPSTREAM_ERROR`，`upstreamCode` 为 `KE-010022210`、`KE-010022216` 或 `KE-010022217` | KE 在创建作业前拒绝了刷新，其中 `KE-010022210` 表示目标段已不存在。失败已登记，原请求复核会返回同一失败。重读模型详情后用新 UUID 发起。 |
| 其他 `UPSTREAM_ERROR` 或超时 | 结果不明，用原请求复核。 |
| `NO_REFRESHABLE_SEGMENTS` | 模型还没有分段，无可刷新内容。 |
| `INVALID_ARGUMENT` | 分段 ID 不属于该模型或已被替换、ID 重复，或维度列不可见、不是标量列。重读详情后修正，参数变了要用新 UUID。 |
| `UNSUPPORTED_SEMANTIC` | 项目不是半自动模式、表来自流式来源，或模型类型不支持刷新。直接说明限制，不要重试。 |
| `PERMISSION_DENIED` | 加载表与两种建模工具按项目 `MANAGEMENT` 鉴权，建段与刷新按 `OPERATION` 鉴权。单表快速建模、建段和刷新还需读取项目作业。初始化分区时 KE 另行检查项目写权限。 |
| `OPERATION_STORE_UNAVAILABLE` | 本地登记库不可用。请用户检查登记目录的权限和 Node.js 版本（需 22.13 以上），修复后用原请求重试。 |
