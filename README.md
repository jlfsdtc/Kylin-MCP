# KE MCP

KE MCP 通过 stdio 连接 MCP 宿主，并以当前用户的身份通过 HTTP 或 HTTPS 访问 Kyligence Enterprise（KE）。16 个工具中，7 个用于浏览目录与模型字段，2 个用于查询，1 个用于预览 SQL 索引建议，6 个用于加载表、建模、索引补数及分段维护。

从[可用工具](#可用工具)查参数和示例，代理调用流程见[安装技能](#安装技能)，开发入口和测试命令见 [AGENTS.md](AGENTS.md)。

## 快速开始

使用符合 `package.json` 要求的 Node.js（例如 22.13+ 的 22.x 或 24.x）。在仓库根目录安装依赖并编译服务。

```sh
npm ci
npm run build
```

在支持 `mcpServers` 的宿主中添加以下 stdio 服务。将 `args` 改为本机编译产物的绝对路径，将 `KE_BASE_URL` 改为部署地址，并通过宿主的环境变量或密钥设置把 `KE_USERNAME` 和 `KE_PASSWORD` 传给同一子进程。

```json
{
  "mcpServers": {
    "ke": {
      "command": "node",
      "args": ["/absolute/path/to/ke_mcp/dist/server.js"],
      "env": { "KE_BASE_URL": "https://ke.example/kylin" }
    }
  }
}
```

| 环境变量 | 用途 |
| --- | --- |
| `KE_BASE_URL` | KE 的 HTTP 或 HTTPS 根地址，包含部署路径。仅提供 HTTP 的部署可直接填写 `http://ke.example:7070/kylin`。HTTP 会明文传输 Basic 认证凭据，请仅在受信网络使用 |
| `KE_USERNAME`、`KE_PASSWORD` | KE Basic 认证凭据，调用已接入的工具时必填 |
| `KE_EXTRA_SOURCE_TYPES` | 可选。部署全局注册、且未在项目中声明的额外数据源类型 ID，用逗号分隔。`list_tables` 会自动加入内置类型和项目指定的类型 |
| `KE_OPERATION_DIR` | 可选。写请求登记目录，默认为当前用户的 `~/.ke-mcp`。目录仅当前用户可访问（0700），SQLite 文件为 0600。同一宿主的 MCP 进程共用此目录 |

编译后运行 `node test/live/call.mjs` 可在本地通过 stdio 列出工具，无需 KE 凭据。连接宿主后用 `tools/list` 核对同一份清单。若仍显示旧工具，重启宿主中的 KE MCP 服务。配置好凭据后，可用 `list_projects` 验证连通性与项目权限。

每次工具调用向 stderr 写一行 JSON 日志，例如 `{"tool":"execute_query","ms":182,"status":"OK","queryId":"…"}`。`status` 为 `OK` 或错误码，写工具另带 `requestId` 和已知的 `jobIds`。日志不含凭据、入参值、SQL 和结果行。

错误以 `isError: true` 返回，`content[0].text` 是含 `code` 和 `message` 的 JSON。参数未通过工具 schema 校验时，`code` 为 `INVALID_ARGUMENT`。

## 安装技能

- [ke-browse-catalog](skills/ke-browse-catalog/SKILL.md) 浏览项目、表、模型、分段和近期作业。
- [ke-query-data](skills/ke-query-data/SKILL.md) 用只读 SQL 查询源表，或按模型的维度和度量查询指标。
- [ke-load-and-model](skills/ke-load-and-model/SKILL.md) 加载数仓表、创建模型、按 SQL 推荐索引并补数、构建或刷新分段，并跟踪作业。

在已连接 KE MCP 的项目中运行以下命令，按提示选择技能和代理。该命令行工具需要 Node.js 22.20 或更高版本。

```sh
npx skills add jlfsdtc/Kylin-MCP
```

从本地仓库安装时，在根目录运行 `npx skills add .`。加 `-g` 可安装到用户目录，供所有项目使用。也可以把 `skills/` 下的目录直接复制到代理的技能目录，例如 Claude Code 的 `~/.claude/skills/`。

## 可用工具

### 目录、模型与字段

表中 JSON 可直接放入 MCP `tools/call` 的 `params.arguments`。`sales` 和 `SALES_ORDERS` 为示例值，使用时分别取 `list_projects` 返回的 `name` 和 `list_models` 返回的 `alias`。模型详情、度量和维度都在指定项目内按 Alias 精确匹配，忽略大小写。

| 工具 | 参数示例 | 返回内容 |
| --- | --- | --- |
| `list_projects` | `{"name":"sales","pageSize":10}` | 当前用户可读的项目、本人权限和项目说明。传 `{}` 可从全部可见项目的第一页开始 |
| `list_tables` | `{"project":"sales","database":"DW"}` | 已加载且可见的表、KE 标识和来源类型。省略 `database` 可跨库枚举 |
| `list_dw_tables` | `{"project":"sales","sourceId":null,"database":"DW"}` | 数仓中该源可见的表，包括尚未加载的表。省略 `sourceId` 或传 `null` 查默认源，传字符串查指定源。结果带 `loaded`、`nameConflict` 和 `catalogApi="project_table_names"`，KE 表名缓存未就绪时可能返回空页 |
| `list_models` | `{"project":"sales"}` | 可见模型的 Alias、UUID、类型和状态。默认 `ONLINE`，也可用 `status` 选择 `OFFLINE`、`WARNING` 或 `BROKEN` |
| `get_model_details` | `{"project":"sales","modelAlias":"SALES_ORDERS","includeJobs":true}` | 事实表、关联键、分区和分段。`includeJobs` 默认 `false`，开启后附带近一周内最近更新的最多 10 个本模型作业 |
| `get_measure_details` | `{"project":"sales","modelAlias":"SALES_ORDERS"}` | 业务度量、聚合函数、参数、返回类型和注释。可传 `measureId` 精确读取 |
| `get_dimension_details` | `{"project":"sales","modelAlias":"SALES_ORDERS"}` | 维度、表角色、来源列、数据类型和注释。`derived` 标识派生维度，可传 `dimensionId` 精确读取 |

**分页。** 列表结果包含 `items` 和 `nextCursor`。`pageSize` 默认 50，范围为 1–200。翻页时将 `nextCursor` 作为 `cursor` 传回，沿用原工具、项目、筛选条件和页大小。模型列表经权限过滤后可能出现空页，以 `nextCursor` 为 `null` 判断结束。Alias 改指另一个模型后，度量和维度需要从首页重新读取。

**字段注释。** 枚举和按 ID 读取都返回 `items`。每项的 `comment` 保留 KE 原文，包括空字符串。上游缺失或为 `null` 时返回 `"comment": null`。`queryable` 表示该字段的口径能否映射到设计支持的查询，值为 `false` 时可查看 `reason`。

例如，先枚举度量取得 `id`，再用该 ID 读取一项。以下是 `tools/call` 的 `params` 示例。

```json
{
  "name": "get_measure_details",
  "arguments": { "project": "sales", "modelAlias": "SALES_ORDERS", "measureId": 100001 }
}
```

成功时可从 `result.structuredContent` 读取数据。示例返回值如下。

```json
{
  "items": [{
    "id": 100001, "name": "销售额", "description": null, "comment": "订单实付金额",
    "expression": "SUM", "parameters": [{ "type": "column", "value": "ORDERS.AMOUNT" }],
    "returnType": "decimal(20,2)", "queryable": true
  }],
  "nextCursor": null
}
```

模型详情中的 `range` 可以为 `null`。有范围时，`range.start` 和 `range.end` 以十进制字符串保留 64 位精度。时间分段使用毫秒，Kafka 分段使用源偏移量。流式、融合及需要选择子分区的模型调用 `quick_refresh_model` 会返回 `UNSUPPORTED_SEMANTIC`。

**作业权限。** `jobsStatus=AVAILABLE` 时读取 `recentJobs`，空数组表示没有匹配作业。缺少运维权限时返回 `FORBIDDEN`，作业接口临时不可用时可返回 `UNAVAILABLE`，两种情况下仍可读取模型详情。默认跳过作业查询时为 `NOT_REQUESTED`。

### 查询源表与模型指标

| 工具 | 参数示例 | 行为 |
| --- | --- | --- |
| `query_sql` | `{"project":"ke_mcp_ssb_sample","sql":"SELECT * FROM SSB.LINEORDER ORDER BY LO_ORDERKEY, LO_LINENUMBER LIMIT 100","limit":100}` | 通过 KE 下推查询源表。返回列名、类型、行、`queryId`、`engineType`、`pushDown`、`durationMs` 和截断标记。默认 100 行，上限 1000 |
| `execute_query` | `{"project":"sales","modelAlias":"SALES_ORDERS","measureIds":[100001],"dimensionIds":[7],"filters":[{"dimensionId":7,"op":"eq","value":"华东"}],"limit":100}` | 根据模型内的字段 ID 聚合，可从详情工具取得这些 ID。返回列、行、截断标志、查询 ID 和命中模型。列按维度在前、度量在后排列，`columns[].name` 为字段名称。默认 100 行，上限 1000 |

`query_sql` 接受一条 Hive SELECT（最多 65,536 个字符），可用 CTE、JOIN、分组、排序和受支持的内置函数。查询源表需要项目启用下推，并要求当前用户有权读取目标数据。字符串使用单引号，内含的单引号写成两个单引号。多条语句、自定义函数或反斜杠转义会返回 `INVALID_ARGUMENT`。列名优先取 KE 返回的列标签。SQL 自带的更小 LIMIT 和 OFFSET 会保留。需要可重复的样本时写明 ORDER BY。

`execute_query` 至少选一个可查询度量，按可选维度分组。过滤条件之间取 AND，支持比较、`in`、`isNull` 和 `isNotNull`。日期用 ISO 日期字符串，大整数和精确小数用十进制字符串。`NATIVE` 结果中的全部命中都须属于目标模型。KE 常量求值返回 `engineType="CONSTANTS"` 和 `matchedModelId=null`。

两种查询成功时均返回非空的 `queryId`，另有实际返回行数 `returnedRows` 和截断标记 `truncated`。单元格为字符串或 `null`。服务最多探测 `limit + 1` 行。看见额外一行时 `truncated=true`，上游已截断而无法判断时为 `null`，结果完整时为 `false`。SQL 自带的 LIMIT 也限定结果范围。KE 在分配查询 ID 前拒绝请求时，错误只带已有的诊断字段。

### 加载表、建模与分段

| 工具 | 参数示例 | 行为 |
| --- | --- | --- |
| `load_tables` | `{"project":"ke_mcp_ssb_sample","tables":["SSB.LINEORDER","SSB.CUSTOMER"],"requestId":"5a96fdc0-7fff-46d1-8546-5722cdcba878"}` | 以项目管理权限（`MANAGEMENT`）批量加载同一数据源的表元数据。可选 `sourceId`，默认源为 `null`。返回 `requestId`、`project`、`sourceId` 和按输入顺序核实的项目表标识 `loaded` |
| `quick_create_model` | `{"project":"sales","tableRef":{"sourceId":null,"database":"DW","table":"ORDERS"},"modelAlias":"SALES_ORDERS","dimensionColumns":["REGION"],"requestId":"f957ce87-876b-4bc1-b433-2f68d7013f00"}` | 需要半自动项目、项目管理权限和作业读取权限。按需加载表，通过 SQL 建议和保存接口创建单表批模型，再按 Alias 核对 UUID 并提交首次全量构建。省略维度时使用可见标量列，传空数组仅建立行数度量 |
| `create_model_from_sql` | `{"project":"sales","modelAlias":"ORDER_REGION","sqls":["SELECT c.region, SUM(o.amount) FROM DW.ORDERS o JOIN DW.CUSTOMER c ON o.customer_id = c.id GROUP BY c.region"],"requestId":"643b032b-16f8-44bd-a3b2-c54f87c6483c"}` | 从项目已加载表创建 SQL 模型。返回 `requestId`、`modelAlias`、`modelId`、`factTable` 和回读的 `status`。只保存模型和索引定义，首次构建单独进行 |
| `build_model_segment` | `{"project":"ke_mcp_ssb_sample","modelAlias":"SSB_LINEORDER_STAR","start":"694195200000","end":"725817600000","partition":{"column":"LINEORDER.LO_ORDERDATE","format":"yyyy-MM-dd"},"requestId":"09e030a9-c42d-4f07-a7d0-113fba1ff979"}` | 为一个新时间分段构建全部索引。示例是上海时间 1992 年。已有时间分区可省略 `partition`，无分段、无分区模型可用它初始化分区。返回范围、分区、作业 ID、作业阶段和就绪状态 |
| `quick_refresh_model` | `{"project":"sales","modelAlias":"SALES_ORDERS","requestId":"cfafca6c-f5c0-403c-9e0e-1a40c82bc42d"}` | 需要项目运维权限（`OPERATION`）和作业读取权限。按 Alias 找到 UUID 后，刷新首次调用选定的既有段。可用 `segmentIds` 指定旧段，返回的 `jobs[].targetSegments` 为 KE 实际处理的新段 |

加载整个库时，先用 `list_dw_tables` 按库和来源翻完目录，将每行原始的 `database.table` 传给 `load_tables.tables`。数组至少含一张表。每项填写完整表名，重复项（忽略大小写）和星号通配符会被拒绝。工具跳过已加载的同源表，一次提交其余表，关闭采样。命名源返回的项目表标识可能带源前缀。部分成功时，错误中的 `loaded`、`failed` 和 `unknown` 分别列出已核实、KE 明确拒绝和仍待确认的表。有待确认项时，用原参数和原 `requestId` 复核。

创建星型模型时，将 `load_tables.loaded` 或 `list_tables.items[].identity` 中的项目表标识用于 JOIN。两种建模工具均需半自动项目、项目管理权限及未使用的模型 Alias。将每条查询单独放入 `sqls` 数组，可包含 JOIN、GROUP BY 和聚合。KE 返回一个覆盖全部 SQL 的新批模型建议后，MCP 保存该候选。新模型通常显示为 `OFFLINE`，可用 `get_model_details` 查看关联。保存超时后，使用原 `requestId`、SQL 文本和顺序复核。

时间分段取左闭右开的 `[start, end)`，用十进制毫秒字符串传入。边界应按 KE 服务器时区对齐分区格式的精度。新范围可以与已有分段相邻，重叠时返回 `MODEL_CONFLICT`。设置分区需要项目写权限，构建需要运维和作业读取权限。以原请求重放可查询进度。

### 用 SQL 为已有模型推荐索引并补数

半自动项目中的普通批模型支持以下两步。两个工具都要求项目管理权限，补数还要能读取项目作业。KE 按 SQL 选择复用模型，MCP 核对指定 Alias 和 UUID。只有同一模型的新索引建议覆盖全部输入 SQL，且事实表、关联、过滤条件和分区不变时，才能继续。

| 工具 | 参数示例 | 行为 |
| --- | --- | --- |
| `recommend_indexes_from_sql` | `{"project":"sales","modelAlias":"SALES_ORDERS","sqls":["SELECT ORDER_DATE, SUM(AMOUNT) FROM DW.ORDERS GROUP BY ORDER_DATE"]}` | 只读预览。返回 `modelAlias`、`modelId`、`recommendationId`、`indexes` 和建议新增的 `newDimensions`、`newMeasures`、`newComputedColumns` |
| `build_recommended_indexes` | `{"project":"sales","modelAlias":"SALES_ORDERS","sqls":["SELECT ORDER_DATE, SUM(AMOUNT) FROM DW.ORDERS GROUP BY ORDER_DATE"],"recommendationId":"45b071906936b974103526aab689677b62878b608167fffc33539ebe218d80dd","requestId":"a70a0dc0-e52c-4f16-a1ef-d9c58c43bb83"}` | 将示例中的 `recommendationId` 换成上一步返回值，并生成新的 `requestId`。核对后保存整组建议，再给已有分段补数。可选 `segmentIds` 取自模型详情，省略时选择全部已有分段 |

预览中 `indexes[].type` 为 `AGGREGATE` 或 `TABLE`，`columns` 按布局顺序列出字段类型和名称。核对新增字段、分片列 `shardBy` 和排序列 `sortBy` 后，原样传入 SQL 文本和顺序。补数工具保存前重新生成建议，推荐标识不匹配时停止。保存会更新模型元数据，即使后续作业失败，已保存的定义也会保留。

补数仅向 KE 提交回读确认的新索引 `indexIds`（十进制字符串），每个目标段提交一个 `INDEX_BUILD` 作业，保留原分段 ID。用原请求复核 `targetSegmentIds`、`jobIds`、`jobs`、`phase` 和 `readiness`。只有模型在线且同范围的当前分段及全部目标索引就绪才返回 `READY`。

### 写请求的重放与作业状态

每个新操作生成一个 UUID 作为 `requestId`，替换示例中的值。查看进度或处理超时时，保持 KE 实例、用户身份和项目一致，在共用原登记库的宿主上以原 ID 和原参数再次调用。已发送但结果不明的步骤只做复核。多步骤操作确认前一步成功后，可以继续提交尚未发送的步骤，例如确认分区设置后提交建段。进程重启后仍可使用同一登记库复核。刷新请求绑定到该请求首次解析出的模型 UUID，即使省略 `segmentIds`，重放时也沿用首次冻结的范围。

| 应答 | 含义与处理 |
| --- | --- |
| `SUBMISSION_UNKNOWN` | 提交结果仍缺少证据。响应中的 `jobIds` 可能为空，也可能仅覆盖部分段。MCP 原子合并已核实的 ID，KE 后续清理作业历史时仍保留这些凭据。用原请求复核已发送的步骤。 |
| `NO_NEW_INDEX` / `NO_BUILDABLE_SEGMENTS` | KE 没有给出可用的新索引，或模型没有可补数的既有分段。均未保存建议。 |
| `MODEL_CONFLICT`，推荐发生变化 | 保存前停止，重新预览并核对建议。已提交的请求仍用原参数复核。 |
| `UPSTREAM_ERROR`，含 `failedSegmentIds` | KE 明确拒绝了这些分段的补数。核对返回的 `indexIds` 和已提交的 `jobIds`，重放会返回已登记的结果。 |
| `MODEL_CONFLICT`，Alias 已改指其他 UUID | 刷新停止。核对项目与模型身份，原请求始终绑定原模型。 |
| `MODEL_CONFLICT`，同时有 `actualJobType="INDEX_REFRESH"` | 空段检查与 KE 提交之间发生了并发建段，KE 实际创建了刷新作业。按返回的 `jobIds` 跟踪。MCP 从提交回执或只读复核确认后会保存这项冲突。 |
| `UPSTREAM_ERROR`，含刷新前置校验码 | `KE-010022210` 表示目标段已不存在。对此类可确认的拒绝，MCP 保存失败及 `upstreamCode`，原请求重放会返回已登记的失败。其他含义未明的 5xx 仍需复核发送结果。 |
| `UPSTREAM_ERROR`，含 `KE-010007011` | KE 在加载前拒绝了超过单批上限的请求。拆分表列表，为每一批生成新的 `requestId`。 |
| `REQUEST_CONFLICT` | 此 ID 已登记了不同的操作或参数。核对原请求，再决定是查看原操作进度还是发起新的业务操作。 |

完整回执中的作业优先逐个按 ID 查询。证据不足时再查询项目历史，已核实全部已知 ID 与目标范围后结束分页。

`phase` 描述本次请求的作业进展，`readiness` 描述模型当前能否查询所选范围。例如，某次刷新把 S1 替换为 S2，后来同一范围又生成了 S3。重放第一次请求仍返回 S1 和作业目标 S2。若模型在线且 S3 已就绪、索引完整，当前 `readiness` 为 `READY`。

## 开发与验证

在项目目录运行 `npm test`。该命令重新编译 TypeScript，并通过 SDK 客户端启动独立的 stdio 进程。测试以模拟 KE 响应验证工具发现、输入校验错误码、调用日志、分页、模型权限、字段注释和指标查询来源，另覆盖源表 SQL 和行数限制、批量加载的部分回执、SQL 建模建议、时间分区、并发写入、响应丢失和进程重启后的作业核对。

按模块选择定向测试和源码入口，见 [AGENTS.md](AGENTS.md)。
