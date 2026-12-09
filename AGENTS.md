# KE MCP 开发指南

本文件适用于 `ke_mcp` 项目。服务用 TypeScript 编写，以 stdio 连接 MCP 宿主，并以当前 KE 用户的身份访问 KE REST API。工具调用流程见 [skills](skills) 下的技能，宿主配置见 [README.md](README.md)。

## 构建与测试

使用 `package.json` 声明的 Node.js 版本，例如 Node.js 22.13+ 的 22.x LTS 或 24.x LTS。首次检出时在项目根目录运行 `npm ci`。编辑 `src/` 中的 TypeScript。项目采用 ESM 和 `NodeNext`，相对导入使用 `.js` 扩展名，由 `npm run build` 生成宿主实际启动的 `dist/server.js`。

- `npm test` 会重新编译，并运行全部 stdio 集成测试。测试使用模拟 KE 和临时 SQLite 登记库，无需真实 KE 凭据。测试助手接管服务进程的 stderr，仅在用例失败时回放调用日志。
- 只验证目录、Alias、度量或维度改动时，先运行 `npm run build`，再运行 `node --test test/stdio.test.mjs`。查询、数仓目录、建模或刷新的定向测试使用 `node --test test/operations.test.mjs`，同样先编译。
- 在真实 KE 上联调时，用 `test/live/call.mjs` 逐个调用工具，`npm test` 不运行该目录。环境变量、步骤和最近一次结果见[联调测试](docs/ke-live-test.md)。
- Kafka 范围、查询失败缺少 `queryId`、Alias 在提交前改绑、旧登记库重放和多进程合并作业 ID 的回归用例位于 [operations.test.mjs](test/operations.test.mjs)。

## 从哪里改

| 改动范围 | 源码入口 |
| --- | --- |
| MCP 启动、工具注册和响应格式 | `src/server.ts` 组装服务，并包住 SDK 的 `tools/call` 处理器以统一校验错误码和记录调用日志，`src/catalog.ts` 注册目录工具，`src/query.ts` 和 `src/model-operations.ts` 注册查询与写工具。`src/tools.ts` 定义公共 schema 和错误格式。 |
| KE HTTP 与目录 | `src/ke-client.ts` 按基址使用 HTTP 或 HTTPS，处理用户认证、媒体类型、中止和 KE 响应信封。`src/catalog-pages.ts` 处理分页，`src/loaded-tables.ts` 与 `src/warehouse.ts` 分别读取已加载表和单源数仓目录。 |
| 模型语义与查询 | `src/model-reader.ts` 负责 Alias、可见性、分段与作业。`src/model-fields.ts` 供字段详情和查询共同映射字段。`src/sql.ts` 负责标识符和类型化字面量。 |
| 建模、刷新与恢复 | `src/create-model.ts` 核对表来源和 SQL 建模建议。`src/model-operations.ts` 提交分段作业并核对结果。`src/operation-store.ts` 持久化请求和步骤发送权。 |

## 修改时保留的契约

- **协议与身份。** stdout 专用于 MCP 消息，诊断输出使用 stderr。成功结果提供 `structuredContent` 和兼容的文本内容。业务错误返回 `isError: true`，输入 schema 校验失败同样带 `code=INVALID_ARGUMENT`。每次工具调用向 stderr 记一行 JSON，仅含工具、耗时、状态和关联 ID（`requestId`、`queryId`、`jobIds`）。KE 基址及凭据来自宿主环境。错误信息只携带当前用户可见的标识，不回显凭据、原始 SQL 或查询行。
- **目录与字段。** 模型调用的公开输入是 `project + modelAlias`。复用项目内的精确匹配与可见性校验。字段游标绑定模型 UUID。度量和维度的分页与按 ID 读取共用注释映射，`comment` 必返，保留 `""`，缺失时返回 `null`。第一阶段数仓目录每次仅调用现有 `project_table_names` 接口。
- **分段范围。** 时间分段读 `date_range_start` 和 `date_range_end`，Kafka 分段读 `source_offset_start` 和 `source_offset_end`。两类边界都映射为 `range.start` 和 `range.end` 的十进制字符串，保留 64 位精度。刷新在读取分段前检查模型类型，仅支持普通批模型。
- **按范围构建。** `src/build-segment.ts` 校验半开区间、普通批模型、时间分区及重叠。`build_model_segment` 可为无分段的未分区模型初始化分区，单独登记 `partition` 的发送权。回读分区与 UUID 后，向 UUID 的 `segments` 路径提交明确的两个毫秒边界。保留分区和目标范围，按实际作业范围复核。
- **指标查询。** 从已解析模型的字段 ID 生成 SQL，复用详情中的 `queryable` 判断。返回的 `columns[].name` 按 SELECT 顺序取字段名称，维度在前，度量在后。先处理 KE 拒绝、超时或部分结果，再校验成功应答的非空 `queryId`。错误保留可用的诊断字段。返回 `NATIVE` 结果前核对全部命中均指向该模型 UUID。`CONSTANTS` 允许空命中并保留原行。下推或命中其他模型时丢弃行数据。
- **源表查询。** `query_sql` 在 `src/source-sql.ts` 解析单条 Hive SELECT、验证查询节点和内置函数、限制最终结果行数。将重新生成的 SQL 送入 KE 的下推查询接口。共享指标查询的完整性检查与分页投影，使用 KE 的列名和类型，验证下推或常量来源。对外错误和日志均不包含 SQL 或结果行。
- **写入目标。** SQL 建模先调用 `suggest_model`，再用 `model_recommendation` 保存候选。首次构建与刷新均按 Alias 核对 UUID，再向 UUID 路径提交。刷新将首次解析的 UUID 与请求摘要在同一 SQLite 事务内登记，冻结旧段和提交前均核对该 UUID。重放旧库记录时沿用已冻结的 UUID。
- **独立加载表。** `load_tables` 在 `src/load-tables.ts` 按数据源和项目表标识核对目标，以一次 v4 `POST /api/tables` 加载缺少的表，固定 `need_sampling=false`。与单表建模共用提交和精确查表逻辑。重放从登记库取发送记录和明确失败项，通过项目表目录复核结果。
- **多表 SQL 建模。** `create_model_from_sql` 使用当前项目已加载表。按原顺序将 `sqls` 交给 KE 生成建议，核对唯一的新批模型、候选 UUID、索引布局和全部 SQL 的覆盖情况。保存前检查 Alias 和候选 UUID 是否占用，回读时核对模型结构及基础索引。该操作只保存元数据，登记库只存摘要和复核信息，原始 SQL 不进入登记库或调用日志。
- **首次构建冲突。** 提交前再次核对空段前提。若回执或只读复核证实 KE 在并发建段后实际提交了 `INDEX_REFRESH`，持久保存并返回 `MODEL_CONFLICT`、`actualJobType` 和实际 `jobIds`。重放这些作业 ID 前重新鉴权并核对模型身份。
- **发送与重放。** 请求键包含 KE 实例、认证主体、项目和 `requestId`。本地原子领取步骤发送权后才发起远程写入。刷新阶段的 `KE-010022210`、`KE-010022216` 和 `KE-010022217` 可证明 KE 在创建作业前已拒绝请求，即使 HTTP 为 500 也保存失败及 `upstreamCode`。网络超时或含义未明的 5xx 进入只读复核。
- **作业证据与就绪状态。** 有完整回执时逐个按已知 ID 核对，证据不足时再按项目翻页，已核实全部 ID 和范围即可停止。回执丢失时检查整个相关作业历史以排除多义匹配。将部分已核实 ID 原子合并到登记库，未覆盖完整目标时保留 `SUBMISSION_UNKNOWN`。`jobs[].targetSegments` 保留历史作业的目标，`readiness` 使用当前同一范围的段和索引状态。

变更公开参数、返回字段或错误语义时，同步相应 Zod schema、调用示例、`skills/` 下的技能说明，以及受影响的 stdio 测试。核对 KE 后端路由、字段来源和设计边界时，查阅[设计文档](docs/ke-mcp-design.md)。
