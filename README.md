# KE MCP

KE MCP 是一个通过 stdio 运行的 TypeScript 服务。MCP 宿主以当前 KE 用户的身份浏览目录、查询指标、从数仓表或多表 SQL 创建模型，并刷新已有分段。

- 用代理查询指标、创建模型或刷新分段时，工具选择、参数和请求重放说明见 [skills](skills) 下的三个技能，安装方式见[安装技能](#安装技能)。
- 开发和维护服务时，源码入口、需要保留的接口行为及测试命令见 [AGENTS.md](AGENTS.md)。

## 快速开始

使用支持内置 SQLite 的 Node.js（例如 22.13 或更高的 22.x LTS、24.x LTS），安装依赖并编译服务。

```sh
cd /Users/phoenix/Documents/ke_mcp
npm ci
npm run build
```

在支持 `mcpServers` 的宿主中添加以下 stdio 服务。将 `KE_BASE_URL` 改为部署地址，并通过宿主的环境变量或密钥设置把 `KE_USERNAME` 和 `KE_PASSWORD` 传给同一子进程。

```json
{
  "mcpServers": {
    "ke": {
      "command": "node",
      "args": ["/Users/phoenix/Documents/ke_mcp/dist/server.js"],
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

连接后可用 `tools/list` 检查是否发现 14 个工具。调用 `list_projects` 可进一步验证 KE 地址、凭据和当前用户的可见项目。

每次工具调用向 stderr 写一行 JSON 日志，例如 `{"tool":"execute_query","ms":182,"status":"OK","queryId":"…"}`。`status` 为 `OK` 或错误码，写工具另带 `requestId` 和已知的 `jobIds`。日志不含凭据、入参值、SQL 和结果行。

错误以 `isError: true` 返回，`content[0].text` 是含 `code` 和 `message` 的 JSON。参数未通过工具 schema 校验时，`code` 为 `INVALID_ARGUMENT`。

## 安装技能

- [ke-browse-catalog](skills/ke-browse-catalog/SKILL.md) 浏览项目、表、模型、分段和近期作业。
- [ke-query-data](skills/ke-query-data/SKILL.md) 用只读 SQL 查询源表，或按模型的维度和度量查询指标。
- [ke-load-and-model](skills/ke-load-and-model/SKILL.md) 加载数仓表、创建模型、构建或刷新分段，并跟踪作业。

在已连接 KE MCP 的项目中运行以下命令，按提示选择技能和代理。该命令行工具需要 Node.js 22.20 或更高版本。

```sh
npx skills add jlfsdtc/Kylin-MCP
```

加 `-g` 可安装到用户目录，供所有项目使用。也可以把 `skills/` 下的目录直接复制到代理的技能目录，例如 Claude Code 的 `~/.claude/skills/`。

## 可用工具

表中 JSON 可直接放入 MCP `tools/call` 的 `params.arguments`。`sales` 和 `SALES_ORDERS` 为示例值，使用时分别取 `list_projects` 返回的 `name` 和 `list_models` 返回的 `alias`。模型详情、度量和维度都在指定项目内按 Alias 精确匹配，忽略大小写。

| 工具 | 参数示例 | 返回内容 |
| --- | --- | --- |
| `list_projects` | `{"name":"sales","pageSize":10}` | 当前用户可读的项目、本人权限和项目说明。传 `{}` 可从全部可见项目的第一页开始 |
| `list_tables` | `{"project":"sales","database":"DW"}` | 已加载且可见的表、KE 标识和来源类型。省略 `database` 可跨库枚举 |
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

## 查询、数仓目录与模型写入

| 工具 | 参数示例 | 行为 |
| --- | --- | --- |
| `query_sql` | `{"project":"ke_mcp_ssb_sample","sql":"SELECT * FROM SSB.LINEORDER ORDER BY LO_ORDERKEY, LO_LINENUMBER LIMIT 100","limit":100}` | 通过 KE 下推查询源表。返回列名、类型、行、`queryId`、`engineType`、`pushDown`、`durationMs` 和截断标记。默认 100 行，上限 1000 |
| `execute_query` | `{"project":"sales","modelAlias":"SALES_ORDERS","measureIds":[100001],"dimensionIds":[7],"filters":[{"dimensionId":7,"op":"eq","value":"华东"}],"limit":100}` | 根据模型内的字段 ID 聚合，可从详情工具取得这些 ID。返回列、行、截断标志、查询 ID 和命中模型。列按维度在前、度量在后排列，`columns[].name` 为字段名称。默认 100 行，上限 1000 |
| `list_dw_tables` | `{"project":"sales","sourceId":null,"database":"DW"}` | 第一阶段调用 `project_table_names`。省略或显式传 null 都查默认源，指定字符串查一个命名源。返回 `loaded`、`nameConflict` 及 `catalogApi`，冷缓存可能返回空页。跨源目录属于第二阶段设计 |
| `load_tables` | `{"project":"ke_mcp_ssb_sample","tables":["SSB.LINEORDER","SSB.CUSTOMER"],"requestId":"5a96fdc0-7fff-46d1-8546-5722cdcba878"}` | 以项目写权限批量加载同一数据源的表元数据。可选 `sourceId`，默认源为 `null`。返回 `requestId`、`project`、`sourceId` 和按输入顺序核实的项目表标识 `loaded` |
| `quick_create_model` | `{"project":"sales","tableRef":{"sourceId":null,"database":"DW","table":"ORDERS"},"modelAlias":"SALES_ORDERS","dimensionColumns":["REGION"],"requestId":"f957ce87-876b-4bc1-b433-2f68d7013f00"}` | 需要半自动项目和项目写权限。按需加载表，通过 SQL 建议和保存接口创建单表批模型，再按 Alias 核对 UUID 并提交首次构建。省略维度时使用可见标量列，传空数组仅建立行数度量 |
| `create_model_from_sql` | `{"project":"sales","modelAlias":"ORDER_REGION","sqls":["SELECT c.region, SUM(o.amount) FROM DW.ORDERS o JOIN DW.CUSTOMER c ON o.customer_id = c.id GROUP BY c.region"],"requestId":"643b032b-16f8-44bd-a3b2-c54f87c6483c"}` | 从项目已加载表创建 SQL 模型。返回 `requestId`、`modelAlias`、`modelId`、`factTable` 和回读的 `status`。只保存模型和索引定义，首次构建单独进行 |
| `build_model_segment` | `{"project":"ke_mcp_ssb_sample","modelAlias":"SSB_LINEORDER_STAR","start":"694195200000","end":"725817600000","partition":{"column":"LINEORDER.LO_ORDERDATE","format":"yyyy-MM-dd"},"requestId":"09e030a9-c42d-4f07-a7d0-113fba1ff979"}` | 为一个新时间分段构建全部索引。示例是上海时间 1992 年。已有时间分区可省略 `partition`，无分段、无分区模型可用它初始化分区。返回范围、分区、作业 ID、作业阶段和就绪状态 |
| `quick_refresh_model` | `{"project":"sales","modelAlias":"SALES_ORDERS","requestId":"cfafca6c-f5c0-403c-9e0e-1a40c82bc42d"}` | 需要项目操作权限。按 Alias 找到 UUID 后，刷新首次调用选定的既有段。可用 `segmentIds` 指定旧段，返回的 `jobs[].targetSegments` 为 KE 实际处理的新段 |

查询条件之间取 AND，支持比较、`in`、`isNull` 和 `isNotNull`。日期用 ISO 日期字符串，大整数和精确小数用十进制字符串。服务在返回行前核对执行来源。KE 常量求值返回 `engineType="CONSTANTS"`、`matchedModelId=null`。成功查询带有非空 `queryId`。若 KE 在分配 ID 前拒绝查询，错误会省略该字段，保留可用的 `upstreamCode`。

`query_sql` 接受一条 Hive 方言的只读 SELECT（最多 65,536 个字符），支持 CTE、JOIN、分组、排序以及常用内置分析函数。使用普通表名，字符串用单引号，内含单引号以两个单引号表示。多个语句、自定义函数和反斜杠转义会返回 `INVALID_ARGUMENT`。项目需要启用下推并授予数据读取权限。工具在 KE 端最多取 `limit + 1` 行判断截断，保留 SQL 自带的更小 LIMIT 和原 OFFSET。指定稳定的 ORDER BY 后多次取样才便于比较。

`load_tables` 的 `tables` 填数仓里的完整表名，每项为 `库名.表名`。工具跳过已加载的同源表，一次提交其余表，关闭采样。命名源返回的项目表标识可能带源前缀。部分成功时，错误中的 `loaded`、`failed` 和 `unknown` 分别列出已核实、KE 明确拒绝和仍待确认的表。有待确认项时，用原参数和原 `requestId` 复核。

SQL 建模需要半自动项目、项目管理权限及未使用的模型 Alias。将每条查询单独放入 `sqls` 数组，可包含 JOIN、GROUP BY 和聚合。KE 返回一个覆盖全部 SQL 的新批模型建议后，MCP 保存该候选。新模型通常显示为 `OFFLINE`，可用 `get_model_details` 查看关联。保存超时后，使用原 `requestId`、SQL 文本和顺序复核。

时间分段取左闭右开的 `[start, end)`，用十进制毫秒字符串传入。边界应按 KE 服务器时区对齐分区格式的精度。新范围可以与已有分段相邻，重叠时返回 `MODEL_CONFLICT`。设置分区需要项目写权限，构建需要运维和作业读取权限。以原请求重放可查询进度。

### 写请求的重放与作业状态

每个新操作生成一个 UUID 作为 `requestId`，替换示例中的值。查看进度或处理超时时，保持 KE 实例、用户身份和项目一致，在共用原登记库的宿主上以原 ID 和原参数再次调用。进程重启后仍可复核。刷新请求绑定到该请求首次解析出的模型 UUID，即使省略 `segmentIds`，重放时也沿用首次冻结的范围。

| 应答 | 含义与处理 |
| --- | --- |
| `SUBMISSION_UNKNOWN` | 提交结果仍缺少证据。响应中的 `jobIds` 可能为空，也可能仅覆盖部分段。MCP 原子合并已核实的 ID，KE 后续清理作业历史时仍保留这些凭据。用原请求复核已发送的步骤。 |
| `MODEL_CONFLICT`，Alias 已改指其他 UUID | 刷新停止。核对项目与模型身份，原请求始终绑定原模型。 |
| `MODEL_CONFLICT`，同时有 `actualJobType="INDEX_REFRESH"` | 空段检查与 KE 提交之间发生了并发建段，KE 实际创建了刷新作业。按返回的 `jobIds` 跟踪。MCP 从提交回执或只读复核确认后会保存这项冲突。 |
| `UPSTREAM_ERROR`，含刷新前置校验码 | `KE-010022210` 表示目标段已不存在。对此类可确认的拒绝，MCP 保存失败及 `upstreamCode`，原请求重放会返回已登记的失败。其他含义未明的 5xx 仍需复核发送结果。 |
| `UPSTREAM_ERROR`，含 `KE-010007011` | KE 在加载前拒绝了超过单批上限的请求。拆分表列表，为每一批生成新的 `requestId`。 |
| `REQUEST_CONFLICT` | 此 ID 已登记了不同的操作或参数。核对原请求，再决定是查看原操作进度还是发起新的业务操作。 |

完整回执中的作业优先逐个按 ID 查询。证据不足时再查询项目历史，已核实全部已知 ID 与目标范围后结束分页。

`phase` 描述本次请求的作业进展，`readiness` 描述模型当前能否查询所选范围。例如，某次刷新把 S1 替换为 S2，后来同一范围又生成了 S3。重放第一次请求仍返回 S1 和作业目标 S2。若模型在线且 S3 已就绪、索引完整，当前 `readiness` 为 `READY`。

## 开发与验证

在项目目录运行 `npm test`。该命令重新编译 TypeScript，并通过 SDK 客户端启动独立的 stdio 进程。测试以模拟 KE 响应验证工具发现、输入校验错误码、调用日志、分页、模型权限、字段注释和指标查询来源，并验证并发写入、响应丢失和进程重启后的作业核对。

| 文件 | 职责 |
| --- | --- |
| `src/server.ts`、`src/tools.ts` | 启动 stdio 服务，统一输入校验错误码并记录调用日志；定义公共字段和工具错误 |
| `src/ke-client.ts` | KE HTTP/HTTPS 请求、媒体类型、Basic 认证、超时、中止与响应信封校验 |
| `src/catalog.ts`、`src/catalog-pages.ts` | 注册目录工具，读取 KE 分页并校验游标范围 |
| `src/loaded-tables.ts` | 确定项目来源类型，合并各库已加载表并分页 |
| `src/load-tables.ts` | 批量加载项目表元数据，按来源复核表标识和部分失败回执 |
| `src/model-reader.ts`、`src/model-fields.ts` | 解析模型 Alias，读取模型详情、度量和维度 |
| `src/query.ts`、`src/sql.ts` | 结构化查询、类型化 SQL 字面量和查询结果校验 |
| `src/source-sql.ts`、`src/build-segment.ts` | 源表 SELECT 的语法和行数校验，时间分区初始化和构建范围校验 |
| `src/warehouse.ts` | 第一阶段数仓目录和单源分页 |
| `src/create-model.ts`、`src/model-operations.ts`、`src/operation-store.ts` | SQL 建模、分段提交、SQLite 登记和只读复核 |
