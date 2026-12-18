import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const serverPath = fileURLToPath(new URL("../dist/server.js", import.meta.url));
const fixture = fileURLToPath(new URL("./fixtures/mock-ke.mjs", import.meta.url));
const keBaseUrl = "https://ke.invalid/kylin/";
const model = { project: "sales", modelAlias: "ORDERS" };
const requestId = "650ed788-8850-49d5-9c5b-5a62f83deb39";
const cases = {
  list_tables: { project: "sales" },
  list_models: { project: "sales" },
  get_model_details: model,
  get_measure_details: { ...model, measureId: 100001 },
  get_dimension_details: { ...model, dimensionId: 0 },
  list_dw_tables: { project: "sales", sourceId: null },
  load_tables: { project: "sales", tables: ["DW.ORDERS"], requestId },
  execute_query: { ...model, measureIds: [100001], filters: [{ dimensionId: 0, op: "isNull" }] },
  query_sql: { project: "sales", sql: "SELECT 1" },
  quick_create_model: { ...model, tableRef: { sourceId: null, database: "dw", table: "orders" }, requestId },
  create_model_from_sql: { ...model, sqls: ["SELECT COUNT(*) FROM DW.ORDERS"], requestId },
  recommend_indexes_from_sql: { ...model, sqls: ["SELECT COUNT(*) FROM DW.ORDERS"] },
  build_recommended_indexes: { ...model, sqls: ["SELECT COUNT(*) FROM DW.ORDERS"], recommendationId: "a".repeat(64), requestId },
  build_model_segment: { ...model, start: "694195200000", end: "725817600000", requestId },
  quick_refresh_model: { ...model, requestId },
};

async function connect(t, baseUrl) {
  const client = new Client({ name: "ke-mcp-test", version: "1.0.0" });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: baseUrl ? ["--import", fixture, serverPath] : [serverPath],
    env: baseUrl ? { KE_BASE_URL: baseUrl, KE_USERNAME: "analyst", KE_PASSWORD: "test-only" } : {},
    stderr: "pipe",
  });
  let stderr = "";
  transport.stderr.on("data", (chunk) => (stderr += chunk));
  // 服务退出后 stderr 已读完。每次工具调用一行 JSON 日志，只在测试失败时回放。
  client.logs = async () => {
    await client.close();
    return stderr.trim().split("\n").map((line) => JSON.parse(line));
  };
  t.after(async () => {
    await client.close();
    if (!t.passed) process.stderr.write(stderr);
  });
  await client.connect(transport);
  return client;
}

function errorCode(result) {
  assert.equal(result.isError, true);
  return JSON.parse(result.content[0].text).code;
}

test("stdio 握手、16 个工具、读写提示和必返的字段注释", async (t) => {
  const client = await connect(t);
  assert.equal(client.getServerVersion().name, "ke-mcp");
  assert.ok(client.getServerCapabilities().tools);
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(tool => tool.name).sort(), ["list_projects", ...Object.keys(cases)].sort());
  for (const tool of tools) {
    assert.equal(tool.annotations.readOnlyHint, !["load_tables", "quick_create_model", "create_model_from_sql", "build_recommended_indexes", "build_model_segment", "quick_refresh_model"].includes(tool.name));
    assert.equal(tool.inputSchema.additionalProperties, false);
    assert.equal(tool.outputSchema.type, "object");
    if (tool.name === "get_measure_details" || tool.name === "get_dimension_details") {
      const item = tool.outputSchema.properties.items.items;
      assert.ok(item.required.includes("comment"));
      assert.deepEqual(item.properties.comment.type, ["string", "null"]);
    }
  }
  for (const [name, args] of Object.entries(cases)) {
    assert.equal(errorCode(await client.callTool({ name, arguments: args })), "CONFIGURATION_ERROR", name);
  }
  assert.equal(errorCode(await client.callTool({ name: "list_projects", arguments: {} })), "CONFIGURATION_ERROR");
  const { ms, ...refresh } = (await client.logs()).find((line) => line.tool === "quick_refresh_model");
  assert.ok(Number.isInteger(ms));
  assert.deepEqual(refresh, { tool: "quick_refresh_model", status: "CONFIGURATION_ERROR", requestId });
});

test("调用前校验模型 Alias、写入请求 ID、过滤条件和分页边界", async (t) => {
  const client = await connect(t);
  const invalid = [
    ["get_measure_details", { project: "sales", modelId: requestId }],
    ["get_dimension_details", { ...model, modelAlias: " " }],
    ["execute_query", { ...model, measureIds: [] }],
    ["execute_query", { ...model, measureIds: [1], filters: [{ dimensionId: 0, op: "in", values: [] }] }],
    ["execute_query", { ...model, measureIds: [1], sql: "select 1" }],
    ["query_sql", { project: "sales", sql: "SELECT 1", limit: 1001 }],
    ["query_sql", { project: "sales", sql: " " }],
    ["quick_refresh_model", { ...model, requestId: "bad" }],
    ["create_model_from_sql", { ...model, requestId, sqls: [] }],
    ["create_model_from_sql", { ...model, requestId, sqls: ["   "] }],
    ["recommend_indexes_from_sql", { ...model, sqls: [] }],
    ["recommend_indexes_from_sql", { ...model, sqls: [" "] }],
    ["build_recommended_indexes", { ...cases.build_recommended_indexes, recommendationId: "bad" }],
    ["build_recommended_indexes", { ...cases.build_recommended_indexes, segmentIds: [] }],
    ["build_recommended_indexes", { ...cases.build_recommended_indexes, indexIds: ["1"] }],
    ...[[], ["ORDERS"], ["DW.*"], ["DW.S.T"], ["DW. "], ["DW.T", "dw.t"]].map(tables =>
      ["load_tables", { project: "sales", tables, requestId }]),
    ["load_tables", { project: "sales", tables: ["DW.T"] }],
    ["build_model_segment", { ...model, requestId, start: "9", end: "9" }],
    ["build_model_segment", { ...model, requestId, start: "10", end: "9" }],
    ["build_model_segment", { ...model, requestId, start: "0", end: "9223372036854775808" }],
    ["build_model_segment", { ...model, requestId, start: "-1", end: "1" }],
    ["build_model_segment", { ...model, requestId, start: 694195200000, end: "725817600000" }],
    ["list_projects", { pageSize: 201 }],
  ];
  for (const [name, args] of invalid) {
    const result = await client.callTool({ name, arguments: args });
    assert.equal(errorCode(result), "INVALID_ARGUMENT", name);
    assert.match(JSON.parse(result.content[0].text).message, /Invalid arguments/);
  }
  // 校验失败也各记一行日志，只含工具、耗时和状态，未通过校验的 requestId 和 SQL 入参不进日志。
  const logs = await client.logs();
  assert.deepEqual(logs.map(({ ms, ...rest }) => rest), invalid.map(([tool, args]) => ({
    tool, status: "INVALID_ARGUMENT", ...(args.requestId === requestId ? { requestId } : {}),
  })));
  assert.ok(logs.every((line) => Number.isInteger(line.ms)));
});

test("通过 HTTP 访问 KE 项目目录，核对项目投影、过滤、分页及游标范围", async (t) => {
  const client = await connect(t, "http://ke.invalid/kylin/");
  const list = (args) => client.callTool({ name: "list_projects", arguments: args });
  const input = { name: "sales & ops", pageSize: 1 };
  const first = await list(input);
  assert.ok(!first.isError, first.content[0]?.text);
  assert.deepEqual(JSON.parse(first.content[0].text), first.structuredContent);
  assert.deepEqual(first.structuredContent.items, [{ name: "sales", permission: "READ", description: null }]);
  const cursor = first.structuredContent.nextCursor;
  assert.equal(typeof cursor, "string");
  const last = await list({ ...input, cursor });
  assert.deepEqual(last.structuredContent, {
    items: [{ name: "ops", permission: "ADMINISTRATION", description: "" }], nextCursor: null,
  });
  for (const args of [{ ...input, cursor: "broken" }, { ...input, cursor, name: "other" }, { cursor }]) {
    assert.equal(errorCode(await list(args)), "INVALID_ARGUMENT");
  }
});

test("KE 的鉴权错误、业务失败和不兼容应答均返回受控错误", async (t) => {
  const client = await connect(t, keBaseUrl);
  for (const [name, expected] of [
    ["denied", "PERMISSION_DENIED"], ["expired", "PERMISSION_DENIED"],
    ["ke-error", "UPSTREAM_ERROR"], ["bad-shape", "INCOMPATIBLE_RESPONSE"],
  ]) {
    const result = await client.callTool({ name: "list_projects", arguments: { name } });
    assert.equal(errorCode(result), expected);
    assert.doesNotMatch(JSON.stringify(result), /private upstream detail|test-only/);
  }
});

test("KE 地址拒绝其他协议、内嵌凭据、查询串和片段", async (t) => {
  for (const baseUrl of [
    "ftp://ke.invalid/kylin",
    "http://user:pass@ke.invalid/kylin",
    "http://ke.invalid/kylin?x=1",
    "https://ke.invalid/kylin#x",
  ]) {
    const client = await connect(t, baseUrl);
    const result = await client.callTool({ name: "list_projects", arguments: {} });
    assert.equal(errorCode(result), "CONFIGURATION_ERROR", baseUrl);
  }
});

const lookup = { project: "sales", modelAlias: "sales + orders" };
async function catalogCall(client, name, args) {
  const result = await client.callTool({ name, arguments: args });
  assert.ok(!result.isError, result.content[0]?.text);
  assert.deepEqual(result.structuredContent, JSON.parse(result.content[0].text));
  assert.doesNotMatch(result.content[0].text, /SENSITIVE/);
  return result.structuredContent;
}

test("已加载表合并多库和多页，覆盖项目自定义来源和同一页后的库", async t => {
  const c = await connect(t, keBaseUrl);
  const input = { project: "sales", pageSize: 200 };
  const first = await catalogCall(c, "list_tables", input);
  assert.equal(first.items.length, 200);
  assert.deepEqual(first.items[0], { database: "B", table: "T000", identity: "B.T000", sourceType: 42, sourceId: null });
  const last = await catalogCall(c, "list_tables", { ...input, cursor: first.nextCursor });
  assert.deepEqual(last.items.map(t => t.identity), ["B.T200", "NAMED_A.SAME"]);
  assert.equal(last.nextCursor, null);
  const filtered = await catalogCall(c, "list_tables", { ...input, database: "a" });
  assert.deepEqual(filtered.items, [{ sourceId: "named", database: "A", table: "same", identity: "NAMED_A.SAME", sourceType: 8 }]);
  assert.equal(errorCode(await c.callTool({ name: "list_tables", arguments: { ...input, database: "a", cursor: first.nextCursor } })), "INVALID_ARGUMENT");
});

test("可见模型可以接续权限过滤后的空页，默认 ONLINE 且游标绑定状态和项目", async t => {
  const c = await connect(t, keBaseUrl);
  const args = { project: "sales", pageSize: 1 };
  for (const status of ["ONLINE", "OFFLINE", "WARNING", "BROKEN"]) {
    const input = status === "ONLINE" ? args : { ...args, status };
    const first = await catalogCall(c, "list_models", input);
    assert.deepEqual(first.items, []);
    assert.ok(first.nextCursor);
    const last = await catalogCall(c, "list_models", { ...input, cursor: first.nextCursor });
    assert.equal(last.items[0].status, status);
    assert.equal(last.items[0].alias, "SALES + ORDERS");
    assert.equal(last.nextCursor, null);
    assert.equal(errorCode(await c.callTool({ name: "list_models", arguments: { ...input, project: "other", cursor: first.nextCursor } })), "INVALID_ARGUMENT");
  }
});

test("度量按 Alias 解析，按 ID 与分页均保留注释，标记计算列、去重和投影冲突", async t => {
  const c = await connect(t, keBaseUrl);
  const call = args => catalogCall(c, "get_measure_details", { ...lookup, ...args });
  const { items } = await call({});
  assert.deepEqual(items.map(m => [m.id, m.queryable]), [[1,true],[2,true],[3,false],[4,true],[5,false],[6,false]]);
  assert.deepEqual(items.map(m => m.comment), [" 实付\n金额 ", "", null, null, null, null]);
  assert.ok(items.filter(m => !m.queryable).every(m => m.reason));
  assert.deepEqual((await call({ measureId: 1 })).items, [items[0]]);
  assert.deepEqual((await call({ measureId: 3 })).items, [items[2]]);
  const first = await call({ pageSize: 2 });
  const next = await call({ pageSize: 2, cursor: first.nextCursor });
  assert.deepEqual(next.items, items.slice(2,4));
  for (const measureId of [7,8,10]) {
    assert.equal(errorCode(await c.callTool({ name: "get_measure_details", arguments: { ...lookup, measureId } })), "NOT_FOUND_OR_FORBIDDEN");
  }
});

test("普通维度与派生维度保留不同角色及 ID，Alias 更换 UUID 后游标失效", async t => {
  const c = await connect(t, keBaseUrl);
  const call = args => catalogCall(c, "get_dimension_details", { ...lookup, ...args });
  const { items } = await call({});
  assert.deepEqual(items.map(d => [d.id, d.tableAlias, d.derived, d.comment, d.queryable]), [
    [0,"SHIP",false," 注释\n原文 ",true],[2,"BILL",true,null,true],[3,"ORDERS",false,"",false],[4,"A_B",false,null,false],
  ]);
  assert.equal(items[0].dataType, "varchar");
  assert.deepEqual((await call({ dimensionId: 2 })).items, [items[1]]);
  const first = await call({ pageSize: 1 });
  assert.deepEqual((await call({ pageSize: 1, cursor: first.nextCursor })).items, [items[1]]);
  const changed = { ...lookup, project: "cursor-change", pageSize: 1 };
  const cursor = (await catalogCall(c, "get_measure_details", changed)).nextCursor;
  assert.equal(errorCode(await c.callTool({ name: "get_measure_details", arguments: { ...changed, cursor } })), "INVALID_ARGUMENT");
  assert.equal(errorCode(await c.callTool({ name: "get_dimension_details", arguments: { ...lookup, pageSize: 1, cursor } })), "INVALID_ARGUMENT");
  const dimScope = { ...lookup, project: "dimension-cursor-change", pageSize: 1 };
  const dimCursor = (await catalogCall(c, "get_dimension_details", dimScope)).nextCursor;
  assert.equal(errorCode(await c.callTool({ name: "get_dimension_details", arguments: { ...dimScope, cursor: dimCursor } })), "INVALID_ARGUMENT");
});

test("模型详情返回关联、精确分段范围和按项目与模型 UUID 筛选的作业", async t => {
  const c = await connect(t, keBaseUrl);
  const base = await catalogCall(c, "get_model_details", lookup);
  assert.equal(base.jobsStatus, "NOT_REQUESTED");
  assert.equal("recentJobs" in base, false);
  assert.equal(base.factTable, "DW.ORDERS");
  assert.equal(base.status, "OFFLINE");
  assert.deepEqual(base.joins.slice(0, 2).map(j => [j.table, j.alias]), [["DIM.CUSTOMER","SHIP"],["DIM.CUSTOMER","BILL"]]);
  assert.equal(base.joins[1].nonEquiConditions[0].foreign_key, "ORDERS.TS");
  assert.equal(base.partition.column, "ORDERS.TS");
  assert.deepEqual(base.segments[0].range, { start: "0", end: "9223372036854775807" });
  const full = await catalogCall(c, "get_model_details", { ...lookup, project: "multi", includeJobs: true });
  assert.equal(full.segments.length, 101);
  assert.equal(full.jobsStatus, "AVAILABLE");
  assert.deepEqual(full.recentJobs.map(j => [j.jobId, j.tag]), [["j1",null],["j2","31289a36-5735-4134-8400-003958ba28d8"]]);
  for (const [project, status] of [["denied-jobs","FORBIDDEN"],["unavailable","UNAVAILABLE"]]) {
    const item = await catalogCall(c, "get_model_details", { ...lookup, project, includeJobs: true });
    assert.equal(item.jobsStatus, status);
    assert.equal("recentJobs" in item, false);
  }
  assert.deepEqual((await catalogCall(c, "get_model_details", { ...lookup, project: "empty" })).segments, []);
});

test("未授权、跨项目、Alias 冲突、会话失效时丢弃详情和隐藏标识", async t => {
  const c = await connect(t, keBaseUrl);
  for (const [project, expected] of [
    ["hidden","NOT_FOUND_OR_FORBIDDEN"],["missing-acl","INCOMPATIBLE_RESPONSE"],["ambiguous","INCOMPATIBLE_RESPONSE"],
    ["wrong-project","INCOMPATIBLE_RESPONSE"],["denied-model","NOT_FOUND_OR_FORBIDDEN"],
    ["changed","MODEL_CONFLICT"],["mismatch","MODEL_CONFLICT"],
    ["expired-jobs","PERMISSION_DENIED"],["segment-denied","PERMISSION_DENIED"],["revoked","NOT_FOUND_OR_FORBIDDEN"],
  ]) {
    const result = await c.callTool({ name: "get_model_details", arguments: { ...lookup, project,
      includeJobs: ["expired-jobs", "revoked"].includes(project) } });
    assert.equal(errorCode(result), expected, project);
    assert.equal(result.structuredContent, undefined);
    assert.doesNotMatch(result.content[0].text, /SENSITIVE|e2c88946/);
  }
});
