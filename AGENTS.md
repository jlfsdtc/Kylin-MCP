# KE MCP 开发指南

本文件适用于 `ke_mcp` 项目。TypeScript 服务以 stdio 连接宿主，以宿主配置的当前用户身份通过 HTTP 或 HTTPS 调用 KE REST API。连接方式与可运行的参数示例见 [README.md](README.md)。

## 工具与调用指南

| 调用任务 | 已注册工具 | 调用指南 |
| --- | --- | --- |
| 浏览项目、表、模型、分段及近期作业 | `list_projects`、`list_tables`、`list_dw_tables`、`list_models`、`get_model_details` | [ke-browse-catalog](skills/ke-browse-catalog/SKILL.md) |
| 读取字段、查询源表或模型指标 | `get_measure_details`、`get_dimension_details`、`query_sql`、`execute_query` | [ke-query-data](skills/ke-query-data/SKILL.md) |
| 加载表、创建模型、推荐索引并补数、构建或刷新分段 | `load_tables`、`quick_create_model`、`create_model_from_sql`、`recommend_indexes_from_sql`、`build_recommended_indexes`、`build_model_segment`、`quick_refresh_model` | [ke-load-and-model](skills/ke-load-and-model/SKILL.md) |

## 构建与测试

使用 `package.json` 声明的 Node.js 版本，例如 Node.js 22.13+ 的 22.x LTS 或 24.x LTS。首次检出时在项目根目录运行 `npm ci`。编辑 `src/` 中的 TypeScript。项目采用 ESM 和 `NodeNext`，相对导入使用 `.js` 扩展名，由 `npm run build` 生成宿主实际启动的 `dist/server.js`。

- `npm test` 会重新编译，并运行全部 stdio 集成测试。测试使用模拟 KE 和临时 SQLite 登记库，无需真实 KE 凭据。测试助手接管服务进程的 stderr，仅在用例失败时回放调用日志。
- 定向测试先运行 `npm run build`。`node --test test/stdio.test.mjs` 验证工具发现、输入输出 schema、读写标记、目录与字段。`node --test test/operations.test.mjs` 覆盖单源数仓目录、两种查询、加载表、建模、SQL 索引推荐与补数、范围构建、刷新及跨进程恢复。
- 在仓库根目录运行 `node test/live/call.mjs` 可通过新启动的 stdio 服务列出 16 个工具，无需 KE 凭据。带工具名和 JSON 参数时会访问配置的 KE 实例，例如 `node test/live/call.mjs list_projects '{}'`。部署验证可参阅本地联调记录 `docs/ke-live-test.md`。

## 从哪里改

| 改动范围 | 源码入口 |
| --- | --- |
| MCP 启动、工具注册和响应格式 | `src/server.ts` 组装服务，并包住 SDK 的 `tools/call` 处理器以统一校验错误码和记录调用日志，`src/catalog.ts` 注册目录工具，`src/query.ts` 和 `src/model-operations.ts` 注册查询与写工具。`src/tools.ts` 定义公共 schema 和错误格式。 |
| KE HTTP 与目录 | `src/ke-client.ts` 按基址使用 HTTP 或 HTTPS，处理用户认证、媒体类型、中止和 KE 响应信封。`src/catalog-pages.ts` 处理分页，`src/loaded-tables.ts` 与 `src/warehouse.ts` 分别读取已加载表和单源数仓目录。 |
| 模型语义与查询 | `src/model-reader.ts` 解析 Alias、可见性、分段和作业。`src/model-fields.ts` 映射模型字段，`src/sql.ts` 处理标识符和类型化字面量。`src/source-sql.ts` 校验并限制源表 SELECT，`src/query.ts` 为两种查询核对执行来源和结果。 |
| 加载表、建模与分段 | `src/load-tables.ts` 批量加载并复核结果，与 `src/create-model.ts` 的单表建模共用提交逻辑。`src/create-model.ts` 校验并保存建模建议。`src/index-recommendations.ts` 预览和核对已有模型的新布局，按实际 ID 提交索引补数。`src/build-segment.ts` 核对分区与范围，`src/model-operations.ts` 鉴权、提交作业并复核，`src/operation-store.ts` 持久化请求和步骤发送权。 |

## 修改时保留的契约

- **协议与身份。** stdout 专用于 MCP 消息，诊断输出使用 stderr。成功结果提供 `structuredContent` 和兼容的文本内容。业务错误返回 `isError: true`，输入 schema 校验失败同样带 `code=INVALID_ARGUMENT`。每次工具调用向 stderr 记一行 JSON，仅含工具、耗时、状态和关联 ID（`requestId`、`queryId`、`jobIds`）。KE 基址及凭据来自宿主环境。错误信息只携带当前用户可见的标识，不回显凭据、原始 SQL 或查询行。
- **目录与字段。** 模型调用的公开输入是 `project + modelAlias`。复用项目内的精确匹配与可见性校验。字段游标绑定模型 UUID。度量和维度的分页与按 ID 读取共用注释映射，`comment` 必返，保留 `""`，缺失时返回 `null`。第一阶段数仓目录每次仅调用现有 `project_table_names` 接口。
- **分段范围。** 时间分段读 `date_range_start` 和 `date_range_end`，Kafka 分段读 `source_offset_start` 和 `source_offset_end`。两类边界都映射为 `range.start` 和 `range.end` 的十进制字符串，保留 64 位精度。刷新在读取分段前检查模型类型，仅支持普通批模型。
- **按范围构建。** `src/build-segment.ts` 校验半开区间、普通批模型、时间分区及重叠。`build_model_segment` 可为无分段的未分区模型初始化分区，单独登记 `partition` 的发送权。回读分区与 UUID 后，向 UUID 的 `segments` 路径提交明确的两个毫秒边界。保留分区和目标范围，按实际作业范围复核。
- **指标查询。** 从已解析模型的字段 ID 生成 SQL，复用详情中的 `queryable` 判断。返回的 `columns[].name` 按 SELECT 顺序取字段名称，维度在前，度量在后。先处理 KE 拒绝、超时或部分结果，再校验成功应答的非空 `queryId`。错误保留可用的诊断字段。返回 `NATIVE` 结果前核对全部命中均指向该模型 UUID。`CONSTANTS` 允许空命中并保留原行。下推或命中其他模型时丢弃行数据。
- **源表查询。** `query_sql` 在 `src/source-sql.ts` 解析单条 Hive SELECT、验证查询节点和内置函数、限制最终结果行数。将重新生成的 SQL 送入 KE 的下推查询接口。共享指标查询的完整性检查与分页投影，使用 KE 的列名和类型，验证下推或常量来源。对外错误和日志均不包含 SQL 或结果行。
- **写入目标。** SQL 建模先调用 `suggest_model`，再用 `model_recommendation` 保存候选。首次构建与刷新均按 Alias 核对 UUID，再向 UUID 路径提交。刷新将首次解析的 UUID 与请求摘要在同一 SQLite 事务内登记，冻结旧段和提交前均核对该 UUID。重放旧库记录时沿用已冻结的 UUID。
- **写入权限。** 六个写工具每次提交或重放都重新鉴权。`load_tables`、两种建模工具、索引推荐和补数按项目 `MANAGEMENT` 鉴权，建段和刷新按 `OPERATION` 鉴权。单表建模、索引补数、建段和刷新还要读取项目作业。初始化分区另由 KE 校验项目写权限。
- **独立加载表。** `load_tables` 按数据源和项目表标识核对目标，以一次 v4 `POST /api/tables` 加载缺少的表，固定 `need_sampling=false`。摘要按忽略大小写的表名集合计算，成功响应按本次输入顺序返回。回执中无法唯一对应或互相矛盾的标识不能证明失败，需回读目录并区分 `loaded`、`failed`、`unknown`。KE 在加载前拒绝整批超限时持久保存 `KE-010007011`。
- **多表 SQL 建模。** `create_model_from_sql` 使用当前项目已加载表。按原顺序将 `sqls` 交给 KE 生成建议，核对唯一的新批模型、候选 UUID、索引布局和全部 SQL 的覆盖情况。保存前检查 Alias 和候选 UUID 是否占用，回读时核对模型结构及基础索引。该操作只保存元数据，登记库只存摘要和复核信息，原始 SQL 不进入登记库或调用日志。
- **SQL 索引推荐与补数。** `recommend_indexes_from_sql` 只预览指定普通批模型的复用建议。`build_recommended_indexes` 重算推荐标识，按模型 UUID 冻结原分段和范围。只保存已核对的 `reused_models`，按布局定义回读实际 ID，再向 UUID 的 `model_segments/indexes` 提交非空的索引与段 ID。逐段核对 `INDEX_BUILD` 的原段 ID 和范围，按当前同范围分段核对每个目标布局。保存和补数各自领取发送权，登记库及日志不保存原 SQL。
- **首次构建冲突。** 提交前再次核对空段前提。若回执或只读复核证实 KE 在并发建段后实际提交了 `INDEX_REFRESH`，持久保存并返回 `MODEL_CONFLICT`、`actualJobType` 和实际 `jobIds`。重放这些作业 ID 前重新鉴权并核对模型身份。
- **发送与重放。** 请求键包含 KE 实例、认证主体、项目和 `requestId`。每个步骤先原子领取发送权。网络超时或含义未明的 5xx 发生后，只读复核该步骤。确认成功后，同一请求可继续领取并提交尚未发送的后续步骤。刷新阶段的 `KE-010022210`、`KE-010022216` 和 `KE-010022217` 可证明 KE 在创建作业前已拒绝请求，即使 HTTP 为 500 也保存失败及 `upstreamCode`。
- **作业证据与就绪状态。** 有完整回执时逐个按已知 ID 核对，证据不足时再按项目翻页，已核实全部 ID 和范围即可停止。回执丢失时检查整个相关作业历史以排除多义匹配。将部分已核实 ID 原子合并到登记库，未覆盖完整目标时保留 `SUBMISSION_UNKNOWN`。`jobs[].targetSegments` 保留历史作业的目标，`readiness` 使用当前同一范围的段和索引状态。

变更工具注册、参数、返回字段或错误语义时，同步 Zod schema、README 示例、相应的技能说明和 stdio 测试。工具清单以编译后的 `tools/list` 为准，可用其 `inputSchema` 和 `outputSchema` 核验文档示例。KE 后端路由与设计依据见本地设计文档 `docs/ke-mcp-design.md`。
