import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, chmodSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { boundedSelect } from "../dist/source-sql.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const model = { project: "sales", modelAlias: "M" };
const uuid = "a2251b68-caa8-4f99-9863-7a9c53926057";
const ref = { sourceId: null, database: "DW", table: "ORDERS" };
const query = { ...model, measureIds: [100000] };
const last = "9223372036854775807";
const buildTool = "build_model_segment";
const year1992 = { start: "694195200000", end: "725817600000" };
const orderPartition = { column: "ORDERS.ORDER_DATE", format: "yyyy-MM-dd" };
const partitionMetadata = { partition_desc: { partition_date_column: orderPartition.column, partition_date_format: orderPartition.format } };
const makeSegment = (id, start, end) => ({
  id,
  name: id,
  model_uuid: uuid,
  status: "READY",
  status_to_display: "ONLINE",
  index_count: 1,
  index_count_total: 1,
  segRange: { date_range_start: start, date_range_end: end },
});
function setup(t, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ke-mcp-test-")),
    store = join(dir, "private"),
    dbPath = join(dir, "fixture.sqlite");
  const db = new DatabaseSync(dbPath);
  db.exec("CREATE TABLE state(value TEXT); CREATE TABLE calls(method TEXT,path TEXT,body TEXT,query TEXT);");
  db.prepare("INSERT INTO state VALUES(?)").run(
    JSON.stringify({
      flags: [],
      identity: "DW.ORDERS",
      source: null,
      refresh: false,
      loaded: false,
      saved: false,
      alias: "M",
      dimensions: ["REGION"],
      segments: [],
      jobs: [],
      ...options,
    })
  );
  const clients = [];
  let stderr = "";
  t.after(async () => {
    for (const c of clients) await c.close();
    if (!t.passed) process.stderr.write(stderr); // 每次调用一行日志，只在测试失败时回放
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    store,
    async client(visibleJob) {
      const c = new Client({ name: "operations-tests", version: "1" });
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [
          "--no-warnings",
          "--import",
          fileURLToPath(new URL("./fixtures/operations-ke.mjs", import.meta.url)),
          fileURLToPath(new URL("../dist/server.js", import.meta.url)),
        ],
        env: {
          KE_BASE_URL: "https://ke.invalid/kylin",
          KE_USERNAME: "analyst",
          KE_PASSWORD: "test-only",
          KE_OPERATION_DIR: store,
          KE_FIXTURE_DB: dbPath,
          ...(visibleJob ? { KE_FIXTURE_JOB_ID: visibleJob } : {}),
        },
        stderr: "pipe",
      });
      transport.stderr.on("data", (chunk) => (stderr += chunk));
      await c.connect(transport);
      clients.push(c);
      return (name, args) => c.callTool({ name, arguments: args });
    },
    async log() {
      for (const c of clients) await c.close(); // 服务退出后 stderr 已读完
      return stderr;
    },
    set(change) {
      const s = JSON.parse(db.prepare("SELECT value FROM state").get().value);
      change(s);
      db.prepare("UPDATE state SET value=?").run(JSON.stringify(s));
    },
    calls(method, path) {
      return db
        .prepare("SELECT * FROM calls WHERE method=? AND path=? ORDER BY rowid")
        .all(method, path)
        .map((r) => ({ ...r, body: JSON.parse(r.body) }));
    },
  };
}
function data(result) {
  assert.ok(!result.isError, result.content[0].text);
  return result.structuredContent;
}
function error(result, code) {
  assert.equal(result.isError, true);
  const e = JSON.parse(result.content[0].text);
  assert.equal(e.code, code, result.content[0].text);
  assert.doesNotMatch(result.content[0].text, /PRIVATE_|90104b83/);
  return e;
}

test("第一阶段目录按来源合并多库 KE 页，绑定来源游标，保留冷缓存空页和原始标志", async (t) => {
  const f = setup(t),
    call = await f.client(),
    input = { project: "sales", pageSize: 200 };
  const first = data(await call("list_dw_tables", input));
  assert.equal(first.catalogApi, "project_table_names");
  assert.equal(first.items.length, 200);
  const end = data(await call("list_dw_tables", { ...input, cursor: first.nextCursor, sourceId: null }));
  assert.deepEqual(
    end.items.map((r) => [r.database, r.table]),
    [
      ["A", "T201"],
      ["B", "T001"],
    ]
  );
  assert.equal(end.nextCursor, null);
  const named = data(await call("list_dw_tables", { ...input, database: "b", sourceId: "B" }));
  assert.deepEqual(named.items, [
    { sourceId: "B", database: "B", table: "T001", loaded: true, nameConflict: true },
  ]);
  error(await call("list_dw_tables", { ...input, sourceId: "B", cursor: first.nextCursor }), "INVALID_ARGUMENT");
  f.set((s) => (s.flags = ["cold"]));
  assert.deepEqual(data(await call("list_dw_tables", input)).items, []);
  const calls = f.calls("GET", "/api/tables/project_table_names");
  assert.ok(calls.some((c) => c.query.includes("page_offset=1")));
  assert.ok(calls.some((c) => c.query.includes("source_id=B")));
  assert.equal(f.calls("GET", "/api/tables/warehouse_catalog").length, 0);
});

test("查询按字段取宽表 SQL、先过滤再分组，核对排序、截断、引号和高精度类型", async (t) => {
  const f = setup(t, { refresh: true, flags: ["native"] }),
    call = await f.client();
  const out = data(await call("execute_query", { ...model, measureIds: [100001], dimensionIds: [0], limit: 1 }));
  assert.deepEqual(out.rows, [["East", "10"]]);
  assert.deepEqual(out.columns, [
    { name: "REGION", dataType: "VARCHAR" },
    { name: "SUM", dataType: "VARCHAR" },
  ]);
  assert.equal(out.truncated, true);
  assert.equal(out.matchedModelId, uuid);
  assert.deepEqual(
    data(
      await call("execute_query", {
        ...query,
        filters: [{ dimensionId: 0, op: "in", values: ["East", "客户'\\西"] }],
      })
    ).rows,
    [["2"]]
  );
  const actual = f.calls("POST", "/api/query").at(-1).body;
  assert.equal(actual.forced_to_index, true);
  assert.equal(actual.forcedToPushDown, false);
  assert.ok(actual.sql.includes("CHR(92)"));
  assert.ok(actual.sql.includes("客户''"));
  assert.match(actual.sql, /MODEL_PRIORITY\(M\)/);
  f.set((s) => (s.flags = ["constants"]));
  data(
    await call("execute_query", {
      ...query,
      filters: [
        { dimensionId: 1, op: "gte", value: "2024-02-29" },
        { dimensionId: 2, op: "eq", value: "12345678901234567890.12" },
        { dimensionId: 3, op: "lte", value: last },
        { dimensionId: 0, op: "isNotNull" },
      ],
    })
  );
  const sql = f.calls("POST", "/api/query").at(-1).body.sql;
  for (const token of ["DATE '2024-02-29'", "12345678901234567890.12", last, "IS NOT NULL"])
    assert.ok(sql.includes(token));
  const count = f.calls("POST", "/api/query").length;
  for (const args of [
    { ...query, measureIds: [100000, 100000] },
    { ...query, dimensionIds: [20] },
    { ...query, filters: [{ dimensionId: 1, op: "eq", value: "2023-02-29" }] },
    { ...query, filters: [{ dimensionId: 3, op: "eq", value: "9223372036854775808" }] },
  ])
    error(await call("execute_query", args), "INVALID_ARGUMENT");
  assert.equal(f.calls("POST", "/api/query").length, count);
  const log = await f.log();
  assert.match(log, /"tool":"execute_query","ms":\d+,"status":"OK","queryId":"query-1"/);
  assert.doesNotMatch(log, /East|客户|SELECT/i);
});

test("常量结果保留原行，拒绝部分结果、下推、混合命中及不一致的执行来源", async (t) => {
  const f = setup(t, { refresh: true, flags: ["constants"] }),
    call = await f.client();
  const out = data(await call("execute_query", query));
  assert.deepEqual(out.rows, [["0"]]);
  assert.equal(out.matchedModelId, null);
  for (const [mode, code] of [
    ["wrong", "MODEL_MISMATCH"],
    ["push", "MODEL_MISMATCH"],
    ["empty-native", "INCOMPATIBLE_RESPONSE"],
    ["bad-constant", "INCOMPATIBLE_RESPONSE"],
    ["missing-source", "INCOMPATIBLE_RESPONSE"],
    ["partial", "UPSTREAM_ERROR"],
    ["error", "UPSTREAM_ERROR"],
    ["index", "NO_MATCHING_INDEX"],
  ]) {
    f.set((s) => (s.flags = [mode]));
    const e = error(await call("execute_query", query), code);
    if (mode === "index") {
      assert.equal(e.queryId, "query-1");
      assert.equal(e.upstreamCode, "KE-010012003");
    }
  }
  f.set((s) => (s.flags = ["envelope-index"]));
  assert.equal(error(await call("execute_query", query), "NO_MATCHING_INDEX").queryId, "query-err");
});

test("源表 SQL 保留查询排序、别名和 NULL，在远端限制行数、保留较小 LIMIT 和 OFFSET", async (t) => {
  const f = setup(t), call = await f.client();
  const sql = "WITH orders AS (SELECT 3 AS k UNION ALL SELECT 1 AS k UNION ALL SELECT 2 AS k) " +
    "SELECT k AS order_id, NULL AS optional FROM orders WHERE 'PRIVATE_SQL_LITERAL' = 'PRIVATE_SQL_LITERAL' ORDER BY k";
  const read = (suffix, limit) => call("query_sql", { project: "sales", sql: sql + suffix, limit });
  const page = data(await read("", 2));
  assert.deepEqual(page, { queryId: "query-1", engineType: "HIVE", pushDown: true, durationMs: 10,
    columns: [{ name: "order_id", dataType: "VARCHAR" }, { name: "optional", dataType: "VARCHAR" }],
    rows: [["1", null], ["2", null]], returnedRows: 2, truncated: true });
  assert.deepEqual(data(await read(" LIMIT 1 OFFSET 1;", 2)).rows, [["2", null]]);
  assert.equal(data(await read(" LIMIT 1 OFFSET 1", 2)).truncated, false);
  assert.deepEqual(data(await read(" LIMIT 1, 800", 1)).rows, [["2", null]]);
  assert.equal(data(await read(" LIMIT 0", 100)).returnedRows, 0);
  const sent = f.calls("POST", "/api/query").map(c => c.body);
  assert.deepEqual(sent.map(b => b.sql.match(/LIMIT .+$/)[0]), ["LIMIT 3", "LIMIT 1 OFFSET 1", "LIMIT 1 OFFSET 1", "LIMIT 1, 2", "LIMIT 0"]);
  assert.ok(sent.every(b => b.project === "sales" && b.forcedToPushDown && b.forced_to_index === false));
  assert.equal(f.calls("GET", "/api/models").length, 0);
  assert.doesNotMatch(await f.log(), /PRIVATE_SQL_LITERAL|SELECT/);
});

test("源表 SQL 在访问 KE 前拒绝写语句、多个语句、外部路径和未支持函数", async (t) => {
  const f = setup(t), call = await f.client();
  for (const sql of ["CREATE TABLE PRIVATE_test (x INT)", "SELECT 1; SELECT 2", "SELECT * INTO new_table FROM orders",
    "SELECT private_udf(x) FROM orders", "WITH a AS (SELECT private_udf(x) FROM orders) SELECT * FROM a",
    "SELECT * FROM parquet.`/private/tmp/file`", "SELECT * FROM", "SELECT 1 FOR UPDATE"]) {
    error(await call("query_sql", { project: "sales", sql }), "INVALID_ARGUMENT");
  }
  assert.equal(f.calls("POST", "/api/query").length, 0);
  const ok = data(await call("query_sql", { project: "sales", sql: "/* preview */ SELECT 'a;b''c' AS label;" }));
  assert.deepEqual(ok.rows, [["a;b'c"]]);
});

test("集合查询的上限作用于整个结果，保留分支限制、顺序与精确数字", () => {
  const plain = boundedSelect("SELECT 1 AS n UNION ALL SELECT 9223372036854775807 AS n ORDER BY n LIMIT 90", 2);
  assert.match(plain, /9223372036854775807.*ORDER BY .*LIMIT 3$/);
  const branches = "(SELECT x FROM a LIMIT 20) UNION ALL (SELECT x FROM b LIMIT 10)";
  assert.match(boundedSelect(branches, 2), /LIMIT 20\) UNION ALL \(.*LIMIT 10\) LIMIT 3$/);
  assert.match(boundedSelect(branches + " ORDER BY x LIMIT 100", 2), /LIMIT 10\) ORDER BY .*LIMIT 3$/);
});

test("源表 SQL 校验来源和结果形状，保持精度并保留失败关联 ID", async (t) => {
  const f = setup(t), call = await f.client(), args = { project: "sales", sql: "SELECT 1 AS x" };
  const run = (response) => { f.set(s => { s.sourceResponse = response; }); return call("query_sql", args); };
  for (const [response, code] of [
    [{ pushDown: false, engineType: "NATIVE", realizations: [{ modelId: uuid }], results: [["PRIVATE_ROW"]] }, "INCOMPATIBLE_RESPONSE"],
    [{ pushDown: true, realizations: [{ modelId: uuid }] }, "INCOMPATIBLE_RESPONSE"],
    [{ partial: true, exceptionMessage: "PRIVATE_QUERY" }, "UPSTREAM_ERROR"],
    [{ results: [["wrong", "width"]] }, "INCOMPATIBLE_RESPONSE"],
    [{ columnMetas: [{ name: null, columnTypeName: "BIGINT" }] }, "INCOMPATIBLE_RESPONSE"],
  ]) assert.equal(error(await run(response), code).queryId, "query-1");
  assert.equal(error(await run({ isException: true, queryId: null }), "UPSTREAM_ERROR").queryId, undefined);
  const result = data(await run({ results: [[last]], columnMetas: [{ label: "", name: "TOTAL", columnTypeName: "BIGINT" }], truncated: true }));
  assert.deepEqual(result.rows, [[last]]);
  assert.deepEqual(result.columns, [{ name: "TOTAL", dataType: "BIGINT" }]);
  assert.equal(result.truncated, null);
  assert.equal(data(await run({ engineType: "CONSTANTS", pushDown: false })).engineType, "CONSTANTS");
});

test("独立批量加载仅提交缺少的表，默认源、并发和重启重放共用发送权", async (t) => {
  const f = setup(t, { loaded: true, flags: ["expert", "load-lost"] });
  const [first, second] = await Promise.all([f.client(), f.client()]);
  const args = { project: "sales", tables: ["dw.orders", "DW.DATES", "OTHER.PART"], requestId: randomUUID() };
  const results = await Promise.all([first("load_tables", args), second("load_tables", args)]);
  assert.ok(results.some(r => !r.isError));
  for (const r of results) {
    if (r.isError) error(r, "SUBMISSION_UNKNOWN");
    else assert.deepEqual(data(r), {
      requestId: args.requestId, project: "sales", sourceId: null, loaded: ["DW.ORDERS", "DW.DATES", "OTHER.PART"],
    });
  }
  const replay = await f.client();
  const reversed = { ...args, sourceId: null, tables: [...args.tables].reverse() };
  assert.deepEqual(data(await replay("load_tables", reversed)).loaded, ["OTHER.PART", "DW.DATES", "DW.ORDERS"]);
  assert.deepEqual(data(await replay("load_tables", { ...args, requestId: randomUUID() })).loaded, ["DW.ORDERS", "DW.DATES", "OTHER.PART"]);
  error(await replay("load_tables", { ...args, tables: ["DW.ORDERS"] }), "REQUEST_CONFLICT");
  error(await replay("load_tables", { ...args, sourceId: "another" }), "REQUEST_CONFLICT");
  assert.deepEqual(f.calls("POST", "/api/tables").map(c => c.body), [{
    project: "sales", source_id: null, need_sampling: false, tables: ["DW.DATES", "OTHER.PART"],
  }]);
  assert.equal(f.calls("GET", "/api/jobs").length, 0);
  assert.equal(f.calls("GET", "/api/models").length, 0);
  assert.equal(f.calls("POST", "/api/models/suggest_model").length, 0);
  assert.ok(f.calls("GET", "/api/projects").some(c => new URLSearchParams(c.query).get("permission") === "MANAGEMENT"));
  f.set(s => { s.flags = ["denied"]; });
  error(await replay("load_tables", args), "PERMISSION_DENIED");
});

test("命名源加载逐表报告成功、拒绝与未确认，原请求复核部分结果", async (t) => {
  const f = setup(t, { rejectTables: ["DW.BAD"], omitTables: ["DW.LATE"] });
  const call = await f.client();
  const args = { project: "sales", sourceId: "jdbc", tables: ["dw.ok", "DW.BAD", "DW.LATE"], requestId: randomUUID() };
  const pending = error(await call("load_tables", args), "SUBMISSION_UNKNOWN");
  assert.deepEqual(pending.loaded, ["JDBC_DW.OK"]);
  assert.deepEqual(pending.failed, ["JDBC_DW.BAD"]);
  assert.deepEqual(pending.unknown, ["JDBC_DW.LATE"]);
  const replay = await f.client();
  assert.deepEqual(error(await replay("load_tables", args), "SUBMISSION_UNKNOWN"), pending);
  f.set(s => { s.loadedTables["JDBC_DW.LATE"] = "jdbc"; });
  const partial = error(await replay("load_tables", args), "UPSTREAM_ERROR");
  assert.deepEqual(partial.loaded, ["JDBC_DW.OK", "JDBC_DW.LATE"]);
  assert.deepEqual(partial.failed, ["JDBC_DW.BAD"]);
  assert.deepEqual(partial.unknown, []);
  assert.equal(f.calls("POST", "/api/tables").length, 1);
  assert.equal(f.calls("POST", "/api/tables")[0].body.source_id, "jdbc");
  f.set(s => { s.loadedTables["JDBC_DW.OK"] = null; });
  error(await replay("load_tables", { ...args, requestId: randomUUID() }), "MODEL_CONFLICT");
  assert.equal(f.calls("POST", "/api/tables").length, 1);
});

test("命名源回执中重名、矛盾和请求以外的标识不能证明目标结果", async (t) => {
  const tables = ["DW.T", "JDBC_DW.T", "DW.U", "DW.BAD"];
  const f = setup(t, { omitTables: tables, loadReceipt: {
    loaded: ["JDBC_DW.U"], failed: ["JDBC_DW.T", "DW.U", "JDBC_DW.BAD", "PRIVATE_TABLE"],
  } });
  const call = await f.client();
  const result = error(await call("load_tables", { project: "sales", sourceId: "jdbc", tables, requestId: randomUUID() }),
    "SUBMISSION_UNKNOWN");
  assert.deepEqual(result.loaded, []);
  assert.deepEqual(result.failed, ["JDBC_DW.BAD"]);
  assert.deepEqual(result.unknown, ["JDBC_DW.T", "JDBC_JDBC_DW.T", "JDBC_DW.U"]);
});

test("KE 明确拒绝超限批次时保留错误码，重放不再提交", async (t) => {
  const f = setup(t, { flags: ["load-limit"] });
  const args = { project: "sales", tables: ["DW.T"], requestId: randomUUID() };
  const call = await f.client();
  const denied = error(await call("load_tables", args), "UPSTREAM_ERROR");
  assert.equal(denied.upstreamCode, "KE-010007011");
  f.set(s => { s.flags = []; });
  assert.deepEqual(error(await call("load_tables", args), "UPSTREAM_ERROR"), denied);
  assert.equal(f.calls("POST", "/api/tables").length, 1);
});

test("加载回执丢失且表不可见时，重启只复核原请求", async (t) => {
  const f = setup(t, { flags: ["load-lost"], omitTables: ["DW.LATE"] });
  const args = { project: "sales", tables: ["DW.LATE"], requestId: randomUUID() };
  const call = await f.client();
  assert.deepEqual(error(await call("load_tables", args), "SUBMISSION_UNKNOWN").unknown, args.tables);
  const replay = await f.client();
  error(await replay("load_tables", args), "SUBMISSION_UNKNOWN");
  f.set(s => { s.loadedTables["DW.LATE"] = null; });
  assert.deepEqual(data(await replay("load_tables", args)).loaded, args.tables);
  assert.equal(f.calls("POST", "/api/tables").length, 1);
});

test("SQL 建模加载命名源、保存完整建议，回读别名后提交首次构建；响应丢失也不重复写", async (t) => {
  const f = setup(t, { source: "jdbc", identity: "JDBC_DW.ORDERS", flags: ["save-lost", "drop-after"] });
  const call = await f.client(),
    input = {
      ...model,
      tableRef: { ...ref, sourceId: "jdbc" },
      requestId: randomUUID(),
      dimensionColumns: ["REGION"],
    };
  const out = data(await call("quick_create_model", input));
  assert.equal(out.tableIdentity, "JDBC_DW.ORDERS");
  assert.deepEqual(out.jobIds, ["job-0"]);
  assert.equal(out.phase, "SUBMITTED");
  assert.deepEqual(f.calls("POST", "/api/tables")[0].body.tables, ["DW.ORDERS"]);
  assert.equal(
    f.calls("POST", "/api/models/suggest_model")[0].body.sqls[0],
    'SELECT "REGION", COUNT(1) FROM "JDBC_DW"."ORDERS" GROUP BY "REGION"'
  );
  const body = f.calls("POST", "/api/models/model_recommendation")[0].body;
  assert.deepEqual(body.reused_models, []);
  assert.equal(body.with_segment, false);
  assert.equal(body.with_model_online, false);
  assert.ok(body.new_models[0].with_base_index);
  assert.equal(body.new_models[0].alias, "M");
  f.set((s) => (s.jobs[0].job_status = "FINISHED"));
  const replay = await f.client();
  assert.equal(data(await replay("quick_create_model", input)).readiness, "READY");
  f.set((s) => (s.jobs = []));
  assert.equal(data(await replay("quick_create_model", input)).phase, "SUCCEEDED");
  assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 1);
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
  assert.equal(statSync(join(f.store, "operations.sqlite")).mode & 0o777, 0o600);
});

const sqlModel = "create_model_from_sql";
const sqls = [
  "SELECT C.REGION, SUM(O.AMOUNT) FROM DW.ORDERS O JOIN DW.CUSTOMER C ON O.CUSTKEY=C.ID GROUP BY C.REGION",
  "SELECT COUNT(*) FROM DW.ORDERS WHERE LABEL='PRIVATE_SQL_LITERAL'",
];
const sqlModelMetadata = {
  status: "OFFLINE",
  join_tables: [{ table: "DW.CUSTOMER", alias: "C", join: { type: "INNER", foreign_key: ["O.CUSTKEY"], primary_key: ["C.ID"] } }],
  all_named_columns: [{ id: 7, column: "C.REGION", status: "DIMENSION" }],
  all_measures: [
    { id: 100000, function: { expression: "COUNT", parameters: [{ type: "constant", value: "1" }] } },
    { id: 100001, function: { expression: "SUM", parameters: [{ type: "column", value: "O.AMOUNT" }] } },
  ],
};

test("多表 SQL 建模完整保存同一候选，并发、丢回执和重启不重复保存或启动构建", async (t) => {
  const f = setup(t, { loaded: true, flags: ["save-lost"], modelMetadata: sqlModelMetadata });
  const input = { ...model, sqls, requestId: randomUUID() };
  const a = await f.client(), b = await f.client();
  const results = await Promise.all([a(sqlModel, input), b(sqlModel, input)]);
  assert.ok(results.some(r => !r.isError));
  for (const r of results.filter(r => r.isError)) error(r, "SUBMISSION_UNKNOWN");
  const call = await f.client();
  assert.deepEqual(data(await call(sqlModel, input)), {
    requestId: input.requestId, modelId: uuid, modelAlias: "M", factTable: "DW.ORDERS", status: "OFFLINE",
  });
  assert.deepEqual(f.calls("POST", "/api/models/suggest_model")[0].body, { project: "sales", sqls, reuse_existed_model: false });
  const [save] = f.calls("POST", "/api/models/model_recommendation");
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
  const [candidate] = save.body.new_models;
  assert.equal(candidate.alias, model.modelAlias);
  assert.ok(candidate.with_base_index);
  assert.deepEqual(candidate.join_tables, sqlModelMetadata.join_tables);
  assert.deepEqual(candidate.all_measures, sqlModelMetadata.all_measures);
  assert.deepEqual(candidate.rec_items[0].sqls, sqls);
  assert.deepEqual(save.body.reused_models, []);
  assert.equal(save.body.with_segment, false);
  assert.equal(save.body.with_model_online, false);
  for (const path of ["/api/query", "/api/tables", "/api/models/" + uuid + "/segments"])
    assert.equal(f.calls("POST", path).length, 0);
  assert.equal(f.calls("GET", "/api/jobs").length, 0);
  assert.ok(f.calls("GET", "/api/projects").every(c => new URLSearchParams(c.query).get("permission") === "MANAGEMENT"));
  error(await call(sqlModel, { ...input, sqls: [sqls[0]] }), "REQUEST_CONFLICT");
  error(await call("quick_create_model", { ...model, tableRef: ref, requestId: input.requestId }), "REQUEST_CONFLICT");
  error(await call(sqlModel, { ...input, requestId: randomUUID() }), "MODEL_CONFLICT");
  f.set(s => s.flags = ["rebound"]);
  error(await call(sqlModel, input), "MODEL_CONFLICT");
  f.set(s => s.flags = ["hidden"]);
  error(await call(sqlModel, input), "NOT_FOUND_OR_FORBIDDEN");
  f.set(s => s.flags = ["denied"]);
  error(await call(sqlModel, input), "PERMISSION_DENIED");
  f.set(s => { s.flags = []; s.saved = false; });
  error(await call(sqlModel, input), "NOT_FOUND_OR_FORBIDDEN");
  const ledger = new DatabaseSync(join(f.store, "operations.sqlite"), { readOnly: true });
  try {
    assert.doesNotMatch(JSON.stringify(ledger.prepare("SELECT * FROM steps").all()), /PRIVATE_SQL_LITERAL|SELECT COUNT/);
  } finally {
    ledger.close();
  }
  assert.doesNotMatch(await f.log(), /PRIVATE_SQL_LITERAL|SELECT COUNT/);
});

test("SQL 建模拒绝歧义、跨项目、缺少索引或只覆盖部分 SQL 的建议", async (t) => {
  const f = setup(t), call = await f.client();
  for (const [overrides, code] of [
    [{ flags: ["expert"] }, "UNSUPPORTED_SEMANTIC"],
    [{ suggestionOverride: { new_models: [] } }, "UNSUPPORTED_SEMANTIC"],
    [{ suggestionOverride: { new_models: [{}, {}] } }, "UNSUPPORTED_SEMANTIC"],
    [{ suggestionOverride: { reused_models: [{}] } }, "UNSUPPORTED_SEMANTIC"],
    [{ candidateOverride: { rec_items: [{ sqls: [sqls[0]] }, { sqls: [sqls[1]], discarded: true }] } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { index_plan: { uuid, indexes: [] } } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { project: "another" } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { model_type: "STREAMING" } }, "UNSUPPORTED_SEMANTIC"],
  ]) {
    f.set(s => Object.assign(s, { flags: [], candidateOverride: {}, suggestionOverride: {} }, overrides));
    error(await call(sqlModel, { ...model, sqls, requestId: randomUUID() }), code);
  }
  f.set(s => Object.assign(s, { refresh: true, alias: "EXISTING", candidateOverride: {}, suggestionOverride: {} }));
  error(await call(sqlModel, { ...model, sqls, requestId: randomUUID() }), "MODEL_CONFLICT");
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 0);
});

test("SQL 建模的保存回执丢失时核对关联和索引，证据不足只读复核", async (t) => {
  const f = setup(t, { flags: ["save-invisible"], modelMetadata: sqlModelMetadata });
  const call = await f.client(), input = { ...model, sqls, requestId: randomUUID() };
  assert.equal(error(await call(sqlModel, input), "SUBMISSION_UNKNOWN").step, "save");
  f.set(s => { s.saved = true; s.modelMetadata.join_tables[0].join.type = "LEFT"; });
  error(await call(sqlModel, input), "SUBMISSION_UNKNOWN");
  f.set(s => {
    s.modelMetadata = structuredClone(sqlModelMetadata);
    s.modelMetadata.all_measures[1].function.parameters[0].value = "O.QUANTITY";
  });
  error(await call(sqlModel, input), "SUBMISSION_UNKNOWN");
  f.set(s => { s.modelMetadata = { ...sqlModelMetadata, has_base_agg_index: false, has_base_table_index: false }; });
  error(await call(sqlModel, input), "SUBMISSION_UNKNOWN");
  f.set(s => { s.modelMetadata = sqlModelMetadata; });
  assert.equal(data(await call(sqlModel, input)).modelId, uuid);
  assert.equal(f.calls("POST", "/api/models/suggest_model").length, 1);
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
});

test("年度分段初始化日期分区，透传精确范围，并发及双重丢回执后只构建一次", async (t) => {
  const f = setup(t, { saved: true, flags: ["partition-drop-after", "drop-after"] });
  const input = { ...model, ...year1992, partition: orderPartition, requestId: randomUUID() };
  const a = await f.client(), b = await f.client();
  const results = await Promise.all([a(buildTool, input), b(buildTool, input)]);
  assert.ok(results.some(r => !r.isError));
  for (const r of results.filter(r => r.isError)) error(r, "SUBMISSION_UNKNOWN");
  const call = await f.client();
  const out = data(await call(buildTool, input));
  assert.deepEqual(out, {
    requestId: input.requestId, modelId: uuid, modelAlias: "M", range: year1992, partition: orderPartition,
    phase: "SUBMITTED", readiness: "PENDING", jobIds: ["job-0"],
    jobs: [{ jobId: "job-0", status: "RUNNING", targetSegments: ["new-0"] }],
  });
  assert.deepEqual(f.calls("PUT", "/api/models/" + uuid + "/partition").map(c => c.body),
    [{ project: "sales", ...partitionMetadata }]);
  assert.deepEqual(f.calls("POST", "/api/models/" + uuid + "/segments").map(c => c.body),
    [{ project: "sales", ...year1992, build_all_indexes: true, tag: input.requestId }]);
  f.set(s => { s.jobs[0].job_status = "FINISHED"; });
  assert.equal(data(await call(buildTool, input)).readiness, "READY");
  f.set(s => { s.jobs = []; });
  assert.equal(data(await call(buildTool, input)).phase, "SUCCEEDED");
  error(await call(buildTool, { ...input, end: "757353600000" }), "REQUEST_CONFLICT");
  error(await call(buildTool, { ...input, requestId: randomUUID() }), "MODEL_CONFLICT");
  f.set(s => { s.flags = ["rebound"]; });
  error(await call(buildTool, input), "MODEL_CONFLICT");
  f.set(s => { s.flags = []; s.modelMetadata.partition_desc.partition_date_format = "yyyyMM"; });
  error(await call(buildTool, input), "MODEL_CONFLICT");
  assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 1);
});

test("分段追加接受相邻的左闭右开范围，已有分区和其余分段保持原状", async (t) => {
  const before = makeSegment("previous", "0", year1992.start);
  const after = makeSegment("later", year1992.end, "757353600000");
  const f = setup(t, { saved: true, modelMetadata: partitionMetadata, segments: [before, after] });
  const call = await f.client(), requestId = randomUUID();
  const result = data(await call(buildTool, { ...model, ...year1992, requestId }));
  assert.deepEqual(result.range, year1992);
  assert.equal(result.jobs[0].targetSegments.length, 1);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/partition").length, 0);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 0);
  const details = data(await call("get_model_details", model));
  assert.deepEqual(details.segments.map(s => s.id), ["previous", "later", "new-0"]);
});

test("分段构建拒绝覆盖分区、重叠范围、模型改绑和不支持的模型", async (t) => {
  const splits = [makeSegment("partial", year1992.start, "700000000000")];
  for (const [options, partition, code] of [
    [{}, undefined, "INVALID_ARGUMENT"],
    [{}, { ...orderPartition, column: "ORDERS.UNKNOWN" }, "INVALID_ARGUMENT"],
    [{ segments: splits }, orderPartition, "MODEL_CONFLICT"],
    [{ modelMetadata: partitionMetadata }, { ...orderPartition, format: "yyyyMM" }, "MODEL_CONFLICT"],
    [{ modelMetadata: partitionMetadata, segments: splits }, undefined, "MODEL_CONFLICT"],
    [{ rebindAt: 3, aliasReads: 0 }, orderPartition, "MODEL_CONFLICT"],
    [{ flags: ["stream"] }, orderPartition, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["fusion"] }, orderPartition, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["subpartition"] }, orderPartition, "UNSUPPORTED_SEMANTIC"],
  ]) {
    const f = setup(t, { saved: true, ...options }), call = await f.client();
    error(await call(buildTool, { ...model, ...year1992, partition, requestId: randomUUID() }), code);
    assert.equal(f.calls("PUT", "/api/models/" + uuid + "/partition").length, 0);
    assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 0);
  }
});

test("丢失分区回执后只读复核，确认设置成功才可提交带范围的构建", async (t) => {
  const f = setup(t, { saved: true, flags: ["partition-drop-before"] });
  const call = await f.client(), input = { ...model, ...year1992, partition: orderPartition, requestId: randomUUID() };
  for (let i = 0; i < 2; i++) assert.equal(error(await call(buildTool, input), "SUBMISSION_UNKNOWN").step, "partition");
  assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 0);
  f.set(s => { s.flags = []; s.modelMetadata = partitionMetadata; });
  assert.equal(data(await call(buildTool, input)).phase, "SUBMITTED");
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/partition").length, 1);
});

test("建段竞争的明确拒绝、服务端范围取整和未知提交分别持久复核", async (t) => {
  for (const [flags, code] of [
    [["reject-overlap"], "MODEL_CONFLICT"],
    [["normalized-start"], "MODEL_CONFLICT"],
    [["normalized-start", "drop-after"], "SUBMISSION_UNKNOWN"],
    [["unknown-500"], "SUBMISSION_UNKNOWN"],
  ]) {
    const f = setup(t, { saved: true, flags, modelMetadata: partitionMetadata }), call = await f.client();
    const input = { ...model, ...year1992, requestId: randomUUID() };
    const e = error(await call(buildTool, input), code);
    if (flags[0] === "reject-overlap") assert.equal(e.upstreamCode, "KE-010022202");
    if (flags.length === 1 && flags[0] === "normalized-start") {
      assert.deepEqual(e.actualRange, { start: "0", end: year1992.end });
      assert.deepEqual(e.jobIds, ["job-0"]);
    }
    const replay = await f.client();
    assert.deepEqual(error(await replay(buildTool, input), code), e);
    assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 1);
  }
});

test("不满足建模前提或保存结果未知时停止，空维度用 COUNT(1) 建模", async (t) => {
  for (const [flag, code] of [
    ["expert", "UNSUPPORTED_SEMANTIC"],
    ["load-fail", "UPSTREAM_ERROR"],
    ["no-candidate", "UNSUPPORTED_SEMANTIC"],
    ["save-invisible", "SUBMISSION_UNKNOWN"],
  ]) {
    const f = setup(t, { flags: [flag] }),
      call = await f.client(),
      input = { ...model, tableRef: ref, dimensionColumns: ["REGION"], requestId: randomUUID() };
    error(await call("quick_create_model", input), code);
    assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 0);
    if (flag === "save-invisible") {
      error(await call("quick_create_model", input), code);
      assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
    }
    if (flag === "expert") assert.equal(f.calls("POST", "/api/tables").length, 0);
  }
  const f = setup(t, { loaded: true, dimensions: [] }),
    call = await f.client();
  data(
    await call("quick_create_model", { ...model, tableRef: ref, dimensionColumns: [], requestId: randomUUID() })
  );
  assert.equal(f.calls("POST", "/api/models/suggest_model")[0].body.sqls[0], 'SELECT COUNT(1) FROM "DW"."ORDERS"');
});

test("并发刷新只提交一次，重启后按旧段重放，追踪新段及部分失败，终态重放重新鉴权", async (t) => {
  const f = setup(t, {
    refresh: true,
    segments: [makeSegment("S1", "0", "8"), makeSegment("S2", "8", last)],
    flags: ["drop-after"],
  });
  const a = await f.client(),
    b = await f.client(),
    input = { ...model, requestId: randomUUID(), segmentIds: ["S2", "S1"] };
  const results = await Promise.all([a("quick_refresh_model", input), b("quick_refresh_model", input)]);
  assert.ok(results.some((r) => !r.isError));
  for (const r of results) if (r.isError) error(r, "SUBMISSION_UNKNOWN");
  const put = f.calls("PUT", "/api/models/" + uuid + "/segments");
  assert.equal(put.length, 1);
  assert.deepEqual(put[0].body.ids, input.segmentIds);
  const c = await f.client();
  const replay = data(await c("quick_refresh_model", { ...input, segmentIds: ["S1", "S2"] }));
  assert.deepEqual(replay.targetSegmentIds, input.segmentIds);
  assert.deepEqual(
    replay.jobs.map((j) => j.targetSegments),
    [["new-1"], ["new-0"]]
  );
  error(await c("quick_refresh_model", { ...input, segmentIds: ["new-0"] }), "REQUEST_CONFLICT");
  f.set((s) => {
    s.jobs[0].job_status = "FINISHED";
    s.jobs[1].job_status = "ERROR";
  });
  assert.equal(data(await c("quick_refresh_model", input)).phase, "PARTIAL_FAILURE");
  f.set((s) => {
    s.flags = ["rebound"];
    s.jobs = [];
  });
  error(await c("quick_refresh_model", input), "MODEL_CONFLICT");
  f.set((s) => (s.flags = ["hidden"]));
  error(await c("quick_refresh_model", input), "NOT_FOUND_OR_FORBIDDEN");
  f.set((s) => (s.flags = ["denied"]));
  error(await c("quick_refresh_model", input), "PERMISSION_DENIED");
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
});

test("不确定发送只读核对，无法唯一覆盖全部范围时只返回已核实作业", async (t) => {
  const f = setup(t, {
    refresh: true,
    segments: [makeSegment("S1", "0", "8"), makeSegment("S2", "8", last)],
    flags: ["drop-before"],
  });
  const call = await f.client(),
    input = { ...model, requestId: randomUUID() };
  error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN");
  f.set(
    (s) =>
      (s.jobs = [
        {
          id: "partial",
          create_time: Date.now(),
          job_status: "RUNNING",
          submitter: "analyst",
          tag: input.requestId,
          project: "sales",
          target_model: uuid,
          job_name: "INDEX_REFRESH",
          target_segments: ["S3"],
          data_range_start: 0,
          data_range_end: 8,
        },
      ])
  );
  f.set((s) => (s.jobs[0].create_time = 1));
  assert.deepEqual(error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN").jobIds, []);
  f.set((s) => {
    s.jobs[0].create_time = Date.now();
    s.jobs[0].submitter = "other";
  });
  assert.deepEqual(error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN").jobIds, []);
  f.set((s) => (s.jobs[0].submitter = "analyst"));
  assert.deepEqual(error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN").jobIds, ["partial"]);
  f.set((s) => (s.jobs = []));
  const replay = await f.client();
  assert.deepEqual(error(await replay("quick_refresh_model", input), "SUBMISSION_UNKNOWN").jobIds, ["partial"]);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
});

test("不可写登记目录、空段、混合模型和非法段都不会触发远程写入", async (t) => {
  const f = setup(t, { refresh: true }),
    call = await f.client(),
    input = { ...model, requestId: randomUUID() };
  mkdirSync(f.store, { mode: 0o755 });
  chmodSync(f.store, 0o755);
  error(await call("quick_refresh_model", input), "OPERATION_STORE_UNAVAILABLE");
  chmodSync(f.store, 0o700);
  error(await call("quick_refresh_model", input), "NO_REFRESHABLE_SEGMENTS");
  error(
    await call("quick_refresh_model", { ...input, requestId: randomUUID(), segmentIds: ["gone"] }),
    "INVALID_ARGUMENT"
  );
  for (const flag of ["stream", "fusion", "subpartition"]) {
    f.set((s) => (s.flags = [flag]));
    error(await call("quick_refresh_model", { ...input, requestId: randomUUID() }), "UNSUPPORTED_SEMANTIC");
  }
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 0);
});

test("进程在领取发送权后退出，重启只核对；已落入 KE 的作业可恢复", async (t) => {
  for (const stage of ["crash-before", "crash-after"]) {
    const f = setup(t, { refresh: true, segments: [makeSegment("old", "0", last)], flags: [stage] });
    const submit = await f.client(),
      input = { ...model, requestId: randomUUID() };
    await assert.rejects(submit("quick_refresh_model", input));
    f.set((s) => (s.flags = []));
    const resume = await f.client(),
      result = await resume("quick_refresh_model", input);
    if (stage === "crash-before") error(result, "SUBMISSION_UNKNOWN");
    else assert.deepEqual(data(result).jobIds, ["job-0"]);
    assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, stage === "crash-before" ? 0 : 1);
  }
});

test("KE 部分回执保留确认的 ID，恢复全部新段后才确认整体提交", async (t) => {
  const f = setup(t, {
    refresh: true,
    segments: [makeSegment("A", "0", "8"), makeSegment("B", "8", last)],
    flags: ["partial-receipt", "no-jobs"],
  });
  const call = await f.client(),
    input = { ...model, requestId: randomUUID() };
  const incomplete = error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN");
  assert.deepEqual(incomplete.jobIds, ["job-0"]);
  f.set((s) => (s.flags = []));
  assert.deepEqual(data(await call("quick_refresh_model", input)).jobIds, ["job-0", "job-1"]);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
});

test("两个独立进程并发创建共用一次加载、一次保存和一次首次构建", async (t) => {
  const f = setup(t),
    a = await f.client(),
    b = await f.client();
  const input = { ...model, tableRef: ref, dimensionColumns: ["REGION"], requestId: randomUUID() };
  const pair = await Promise.all([a("quick_create_model", input), b("quick_create_model", input)]);
  assert.ok(pair.some((r) => !r.isError));
  for (const result of pair) if (result.isError) error(result, "SUBMISSION_UNKNOWN");
  assert.equal(data(await a("quick_create_model", input)).modelId, uuid);
  for (const path of ["/api/tables", "/api/models/model_recommendation", "/api/models/" + uuid + "/segments"])
    assert.equal(f.calls("POST", path).length, 1, path);
});

test("首次解析后 Alias 改指另一 UUID，冻结分段或提交前拒绝，重启也不会写替换模型", async (t) => {
  for (const rebindAt of [2, 3]) {
    const f = setup(t, { refresh: true, aliasReads: 0, rebindAt, segments: [makeSegment("old", "0", last)] });
    const call = await f.client(),
      input = { ...model, requestId: randomUUID() };
    error(await call("quick_refresh_model", input), "MODEL_CONFLICT");
    const replay = await f.client();
    error(await replay("quick_refresh_model", input), "MODEL_CONFLICT");
    for (const modelId of [uuid, "90104b83-6108-4eb0-97ce-f16423b02eef"])
      assert.equal(f.calls("PUT", "/api/models/" + modelId + "/segments").length, 0);
  }
});

test("段已消失的 HTTP 500 为持久拒绝，未识别的 500 仍需只读复核", async (t) => {
  for (const flag of ["reject-missing", "unknown-500"]) {
    const f = setup(t, { refresh: true, flags: [flag], segments: [makeSegment("old", "0", last)] });
    const input = { ...model, requestId: randomUUID() };
    for (let attempt = 0; attempt < 2; attempt++) {
      const call = await f.client();
      const e = error(
        await call("quick_refresh_model", input),
        flag === "reject-missing" ? "UPSTREAM_ERROR" : "SUBMISSION_UNKNOWN"
      );
      if (flag === "reject-missing") assert.equal(e.upstreamCode, "KE-010022210");
      f.set((s) => (s.flags = []));
    }
    assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
  }
});

test("首次构建被 KE 转为刷新时报告冲突与实际作业，丢回执也能恢复，清理历史后仍可重放", async (t) => {
  for (const flags of [
    ["competing-build", "no-jobs"],
    ["competing-build", "drop-after"],
  ]) {
    const f = setup(t, { flags, loaded: true }),
      input = { ...model, tableRef: ref, dimensionColumns: ["REGION"], requestId: randomUUID() };
    const call = await f.client();
    const first = error(await call("quick_create_model", input), "MODEL_CONFLICT");
    assert.deepEqual(first.jobIds, ["job-0"]);
    assert.equal(first.actualJobType, "INDEX_REFRESH");
    f.set((s) => {
      s.flags = [];
      s.jobs = [];
    });
    const replay = await f.client();
    assert.deepEqual(error(await replay("quick_create_model", input), "MODEL_CONFLICT"), first);
    f.set((s) => (s.flags = ["rebound"]));
    const changed = error(await replay("quick_create_model", input), "MODEL_CONFLICT");
    assert.equal(changed.jobIds, undefined);
    assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 1);
  }
});

test("Kafka 分段详情保留精确的 offset，流式刷新在读取分段前停止", async (t) => {
  const seg = {
    ...makeSegment("stream-part", "0", last),
    segRange: {
      "@class": "org.apache.kylin.metadata.model.SegmentRange$KafkaOffsetPartitionedSegmentRange",
      source_offset_start: 0,
      source_offset_end: last,
      source_partition_offset_start: { 0: 0 },
      source_partition_offset_end: { 0: 42 },
    },
  };
  const f = setup(t, { refresh: true, flags: ["stream"], segments: [seg] }),
    call = await f.client();
  const path = "/api/models/M/segments";
  error(await call("quick_refresh_model", { ...model, requestId: randomUUID() }), "UNSUPPORTED_SEMANTIC");
  assert.equal(f.calls("GET", path).length, 0);
  assert.deepEqual(data(await call("get_model_details", model)).segments[0].range, { start: "0", end: last });
});

test("执行前失败可缺失 queryId，成功结果仍须有非空 queryId", async (t) => {
  const f = setup(t, { refresh: true }),
    call = await f.client();
  for (const [flag, code] of [
    ["blacklist-null-id", "UPSTREAM_ERROR"],
    ["no-index-no-id", "NO_MATCHING_INDEX"],
    ["success-null-id", "INCOMPATIBLE_RESPONSE"],
  ]) {
    f.set((s) => (s.flags = [flag]));
    const e = error(await call("execute_query", query), code);
    assert.equal(Object.hasOwn(e, "queryId"), false);
    if (flag === "no-index-no-id") assert.equal(e.upstreamCode, "KE-010012003");
  }
});

test("有多个作业回执时按 ID 查询，仅在缺项时扫描历史，找齐后避开无关故障页", async (t) => {
  for (const flags of [["paged-jobs"], ["paged-jobs", "key-miss"], ["paged-jobs", "key-error"]]) {
    const f = setup(t, {
      refresh: true,
      segments: [makeSegment("s1", "0", "8"), makeSegment("s2", "8", last)],
      flags,
    });
    const c = await f.client(),
      input = { ...model, requestId: randomUUID() };
    for (let i = 0; i < 2; i++)
      assert.deepEqual(data(await c("quick_refresh_model", input)).jobIds, ["job-0", "job-1"]);
    const logs = f
      .calls("GET", "/api/jobs")
      .map((l) => new URLSearchParams(l.query))
      .filter((q) => q.get("time_filter") === "4");
    assert.deepEqual(
      new Set(logs.map((q) => q.get("key")).filter(Boolean)),
      new Set(flags.includes("key-error") ? ["job-0"] : ["job-0", "job-1"])
    );
    assert.ok(logs.every((q) => q.get("page_offset") === "0"));
    assert.equal(logs.filter((q) => !q.has("key")).length, flags.length > 1 ? 2 : 0);
  }
});

test("旧请求保留历史作业的新段，但当前同范围的后继段决定 readiness", async (t) => {
  const f = setup(t, { refresh: true, segments: [makeSegment("S1", "0", last)] }),
    call = await f.client();
  const input = { ...model, requestId: randomUUID() };
  data(await call("quick_refresh_model", input));
  f.set((s) => {
    s.jobs[0].job_status = "FINISHED";
  });
  const first = data(await call("quick_refresh_model", input));
  assert.equal(first.phase, "SUCCEEDED");
  assert.deepEqual(first.jobs[0].targetSegments, ["new-0"]);
  f.set((s) => {
    s.jobs = [];
    s.segments = [makeSegment("successor", "0", last)];
  });
  const replay = await f.client(),
    next = data(await replay("quick_refresh_model", input));
  assert.equal(next.readiness, "READY");
  assert.deepEqual(next.jobs, first.jobs);
  f.set((s) => (s.segments[0].index_count = 0));
  assert.equal(data(await replay("quick_refresh_model", input)).readiness, "UNKNOWN");
});

test("独立进程原子合并部分作业凭据，剩余范围缺证据时整体保持未知", async (t) => {
  const segs = [makeSegment("s1", "0", "10"), makeSegment("s2", "10", "20"), makeSegment("s3", "20", last)];
  const f = setup(t, { refresh: true, segments: segs, flags: ["drop-before"] });
  const input = { ...model, requestId: randomUUID() },
    call = await f.client();
  error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN");
  f.set((s) => {
    s.jobs = segs.slice(0, 2).map((x, i) => ({
      id: "J" + i,
      job_status: "RUNNING",
      create_time: Date.now(),
      submitter: "analyst",
      tag: input.requestId,
      project: "sales",
      target_model: uuid,
      job_name: "INDEX_REFRESH",
      target_segments: ["T" + i],
      data_range_start: x.segRange.date_range_start,
      data_range_end: x.segRange.date_range_end,
    }));
  });
  const [a, b] = await Promise.all([f.client("J0"), f.client("J1")]);
  for (const result of await Promise.all([a("quick_refresh_model", input), b("quick_refresh_model", input)]))
    error(result, "SUBMISSION_UNKNOWN");
  f.set((s) => (s.jobs = []));
  const persisted = error(await call("quick_refresh_model", input), "SUBMISSION_UNKNOWN");
  assert.deepEqual(persisted.jobIds.sort(), ["J0", "J1"]);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
});

test("旧登记库从冻结分段恢复初始 UUID，拒绝替换模型后原模型仍可重放", async (t) => {
  const f = setup(t, { refresh: true, segments: [makeSegment("S1", "0", last)] }),
    call = await f.client();
  const input = { ...model, requestId: randomUUID() };
  data(await call("quick_refresh_model", input));
  const legacy = new DatabaseSync(join(f.store, "operations.sqlite"));
  try {
    legacy.exec("DELETE FROM steps WHERE name='refresh-model'");
  } finally {
    legacy.close();
  }
  f.set((s) => (s.flags = ["rebound"]));
  const replay = await f.client();
  error(await replay("quick_refresh_model", input), "MODEL_CONFLICT");
  f.set((s) => (s.flags = []));
  assert.deepEqual(data(await replay("quick_refresh_model", input)).jobIds, ["job-0"]);
  assert.equal(f.calls("PUT", "/api/models/" + uuid + "/segments").length, 1);
});

test("历史构建回执在作业详情到达后仍能识别实际刷新，冲突可持久重放", async (t) => {
  const f = setup(t, { loaded: true, flags: ["no-jobs"] }),
    call = await f.client();
  const input = { ...model, tableRef: ref, dimensionColumns: ["REGION"], requestId: randomUUID() };
  assert.equal(data(await call("quick_create_model", input)).phase, "SUBMITTED");
  f.set((s) => {
    s.flags = [];
    s.jobs[0].job_name = "INDEX_REFRESH";
  });
  const conflict = error(await call("quick_create_model", input), "MODEL_CONFLICT");
  assert.deepEqual(conflict.jobIds, ["job-0"]);
  f.set((s) => (s.jobs = []));
  assert.deepEqual(error(await call("quick_create_model", input), "MODEL_CONFLICT"), conflict);
  assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 1);
});

test("首次构建最后一次回读已经出现分段时停止，KE 不会收到构建请求", async (t) => {
  const f = setup(t, { loaded: true, flags: ["segment-before-final-read"] }),
    call = await f.client();
  const input = { ...model, tableRef: ref, dimensionColumns: ["REGION"], requestId: randomUUID() };
  error(await call("quick_create_model", input), "MODEL_CONFLICT");
  assert.equal(f.calls("POST", "/api/models/" + uuid + "/segments").length, 0);
});

const recommend = "recommend_indexes_from_sql", backfill = "build_recommended_indexes";
const indexPath = "/api/models/" + uuid + "/model_segments/indexes";
const indexInput = { ...model, sqls: [
  "SELECT ORDER_DATE, COUNT(*) FROM DW.ORDERS GROUP BY ORDER_DATE",
  "SELECT ORDER_DATE, COUNT(*) FROM DW.ORDERS WHERE REGION='PRIVATE_SQL_LITERAL' GROUP BY ORDER_DATE",
] };
const twoSegments = [makeSegment("S1", "0", "10"), makeSegment("S2", "10", last)];
async function buildInput(call) {
  const { recommendationId } = data(await call(recommend, indexInput));
  return { ...indexInput, recommendationId, requestId: randomUUID() };
}

test("SQL 索引预览只读，复用目标批模型，忽略旧布局及丢弃项，提交前验证推荐标识和分段", async t => {
  const f = setup(t, { refresh: true }), call = await f.client();
  const preview = data(await call(recommend, indexInput));
  assert.equal(preview.modelId, uuid);
  assert.deepEqual(preview.newDimensions, ["ORDERS.ORDER_DATE"]);
  assert.deepEqual(preview.newMeasures, []);
  assert.deepEqual(preview.newComputedColumns, []);
  assert.match(preview.recommendationId, /^[0-9a-f]{64}$/);
  assert.deepEqual(preview.indexes, [{
    type: "AGGREGATE", columns: [{ kind: "column", name: "ORDERS.ORDER_DATE" }, { kind: "measure", name: "COUNT" }],
    shardBy: [], sortBy: [], storageType: 20,
  }]);
  assert.deepEqual(f.calls("POST", "/api/models/suggest_model")[0].body,
    { project: "sales", sqls: indexInput.sqls, reuse_existed_model: true });
  assert.equal(f.calls("GET", "/api/jobs").length, 0);
  const input = { ...indexInput, recommendationId: preview.recommendationId, requestId: randomUUID() };
  error(await call(backfill, input), "NO_BUILDABLE_SEGMENTS");
  f.set(s => { s.segments = twoSegments; });
  error(await call(backfill, { ...input, requestId: randomUUID(), segmentIds: ["S1", "S1"] }), "INVALID_ARGUMENT");
  error(await call(backfill, { ...input, requestId: randomUUID(), segmentIds: ["absent"] }), "INVALID_ARGUMENT");
  error(await call(backfill, { ...input, requestId: randomUUID(), sqls: [...input.sqls].reverse() }), "MODEL_CONFLICT");
  f.set(s => { s.candidateOverride = { index_plan: { uuid, indexes: [{ layouts: [{ id: 10001, col_order: [0, 100000] }] }] } }; });
  error(await call(backfill, input), "MODEL_CONFLICT");
  f.set(s => { s.segments[0].status_to_display = "LOADING"; });
  error(await call(backfill, input), "MODEL_CONFLICT");
  f.set(s => Object.assign(s, { candidateOverride: {}, segments: twoSegments, rebindAt: 2, aliasReads: 0 }));
  error(await call(backfill, input), "MODEL_CONFLICT");
  for (const path of ["/api/models/model_recommendation", "/api/query", indexPath])
    assert.equal(f.calls("POST", path).length, 0);
  assert.doesNotMatch(JSON.stringify(preview) + await f.log(), /PRIVATE_SQL_LITERAL|SELECT ORDER_DATE/);
});

test("索引建议拒绝新建、错模型、关联变更、无新增、覆盖不全和错误布局", async t => {
  const f = setup(t, { refresh: true }), call = await f.client();
  for (const [overrides, code] of [
    [{ flags: ["denied"] }, "PERMISSION_DENIED"],
    [{ flags: ["expert"] }, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["stream"] }, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["fusion"] }, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["subpartition"] }, "UNSUPPORTED_SEMANTIC"],
    [{ flags: ["hidden"] }, "NOT_FOUND_OR_FORBIDDEN"],
    [{ suggestionOverride: { new_models: [{}] } }, "UNSUPPORTED_SEMANTIC"],
    [{ suggestionOverride: { reused_models: [{}, {}] } }, "UNSUPPORTED_SEMANTIC"],
    [{ suggestionOverride: { reused_models: [] } }, "NO_NEW_INDEX"],
    [{ candidateOverride: { rec_items: [] } }, "NO_NEW_INDEX"],
    [{ candidateOverride: { uuid: randomUUID() } }, "MODEL_CONFLICT"],
    [{ candidateOverride: { alias: "PRIVATE_ALIAS" } }, "MODEL_CONFLICT"],
    [{ candidateOverride: { project: "PRIVATE_PROJECT" } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { join_tables: sqlModelMetadata.join_tables } }, "UNSUPPORTED_SEMANTIC"],
    [{ candidateOverride: { rec_items: [{ index_id: 10001, sqls: [indexInput.sqls[0]] }] } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { rec_items: [{ index_id: 123, sqls: indexInput.sqls }] } }, "INCOMPATIBLE_RESPONSE"],
    [{ candidateOverride: { rec_items: [{ index_id: 1, sqls: indexInput.sqls }] } }, "MODEL_CONFLICT"],
    [{ candidateOverride: { index_plan: { uuid: randomUUID(), indexes: [] } } }, "INCOMPATIBLE_RESPONSE"],
  ]) {
    f.set(s => Object.assign(s, { flags: [], candidateOverride: {}, suggestionOverride: {} }, overrides));
    error(await call(recommend, indexInput), code);
  }
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 0);
});

test("推荐索引按保存后的实际布局 ID 原段补数，丢失两步回执后跨进程复核且按段核对就绪", async t => {
  const f = setup(t, { refresh: true, segments: twoSegments, flags: ["save-lost", "drop-after"] });
  const a = await f.client(), b = await f.client(), input = await buildInput(a);
  const results = await Promise.all([a(backfill, input), b(backfill, input)]);
  assert.ok(results.some(r => !r.isError), JSON.stringify(results));
  for (const r of results.filter(r => r.isError)) error(r, "SUBMISSION_UNKNOWN");
  const call = await f.client();
  const first = data(await call(backfill, input));
  assert.equal(first.phase, "SUBMITTED");
  assert.equal(first.readiness, "PENDING");
  assert.deepEqual(first.targetSegmentIds, ["S1", "S2"]);
  assert.deepEqual(first.indexIds, ["20001"]);
  assert.deepEqual(first.jobIds, ["index-job-0", "index-job-1"]);
  assert.deepEqual(first.jobs.map(j => j.targetSegments), [["S1"], ["S2"]]);
  const [save] = f.calls("POST", "/api/models/model_recommendation");
  assert.deepEqual(save.body.new_models, []);
  assert.equal(save.body.with_segment, false);
  assert.equal(save.body.with_model_online, false);
  const [c] = save.body.reused_models;
  assert.equal(c.alias, model.modelAlias);
  assert.deepEqual(c.rec_items.map(r => r.index_id), [10001]);
  assert.equal(c.rec_items[0].dimensions[0].dimension.column, "ORDERS.ORDER_DATE");
  assert.deepEqual(f.calls("POST", indexPath)[0].body, {
    project: "sales", segment_ids: ["S1", "S2"], index_ids: ["20001"], parallel_build_by_segment: true, tag: input.requestId,
  });
  f.set(s => {
    s.jobs.forEach(j => j.job_status = "FINISHED");
    s.segments.push(makeSegment("later", "-10", "0"));
    s.ready = { S1: [20001] };
  });
  const partial = data(await call(backfill, input));
  assert.equal(partial.phase, "SUCCEEDED");
  assert.equal(partial.readiness, "UNKNOWN");
  f.set(s => {
    s.flags = ["no-jobs"];
    s.segments[1] = makeSegment("replacement", "10", last);
    s.ready.replacement = [20001];
  });
  const completed = data(await call(backfill, input));
  assert.equal(completed.readiness, "READY");
  assert.deepEqual(completed.targetSegmentIds, ["S1", "S2"]);
  assert.deepEqual(completed.jobs[1].targetSegments, ["S2"]);
  error(await call(backfill, { ...input, segmentIds: ["S1"] }), "REQUEST_CONFLICT");
  error(await call(sqlModel, { ...indexInput, requestId: input.requestId }), "REQUEST_CONFLICT");
  f.set(s => s.flags = ["rebound"]);
  error(await call(backfill, input), "MODEL_CONFLICT");
  f.set(s => s.flags = ["denied"]);
  error(await call(backfill, input), "PERMISSION_DENIED");
  assert.ok(f.calls("GET", "/api/projects").every(r => new URLSearchParams(r.query).get("permission") === "MANAGEMENT"));
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
  assert.equal(f.calls("POST", indexPath).length, 1);
  for (const method of ["POST", "PUT"]) assert.equal(f.calls(method, "/api/models/" + uuid + "/segments").length, 0);
  const ledger = new DatabaseSync(join(f.store, "operations.sqlite"), { readOnly: true });
  try {
    const records = [ledger.prepare("SELECT * FROM requests").all(), ledger.prepare("SELECT * FROM steps").all()];
    assert.doesNotMatch(JSON.stringify(records) + await f.log(), /PRIVATE_SQL_LITERAL|SELECT ORDER_DATE/);
  } finally {
    ledger.close();
  }
});

test("索引保存回执不明时只读复核，只有模型和布局均吻合才提交限定的分段", async t => {
  const f = setup(t, { refresh: true, segments: twoSegments, flags: ["save-invisible"] });
  const call = await f.client(), input = { ...await buildInput(call), segmentIds: ["S2"] };
  assert.equal(error(await call(backfill, input), "SUBMISSION_UNKNOWN").step, "save");
  f.set(s => {
    s.indexes = [{ id: 40001, project: "sales", model: uuid, storage_type: 20, status: "NO_BUILD",
      col_order: [{ key: "ORDERS.ORDER_DATE", value: "column" }, { key: "COUNT", value: "measure" }],
      shard_by_columns: [], sort_by_columns: [] }];
  });
  error(await call(backfill, input), "SUBMISSION_UNKNOWN");
  const candidate = f.calls("POST", "/api/models/model_recommendation")[0].body.reused_models[0];
  f.set(s => {
    s.modelMetadata = { all_named_columns: candidate.all_named_columns };
    s.indexes.push({ ...s.indexes[0], id: 50001 });
  });
  error(await call(backfill, input), "SUBMISSION_UNKNOWN");
  assert.equal(f.calls("POST", indexPath).length, 0);
  f.set(s => { s.indexes.pop(); s.indexes[0].status = "BUILDING"; });
  error(await call(backfill, input), "MODEL_CONFLICT");
  assert.equal(f.calls("POST", indexPath).length, 0);
  f.set(s => s.indexes[0].status = "NO_BUILD");
  assert.deepEqual(data(await call(backfill, input)).indexIds, ["40001"]);
  assert.deepEqual(f.calls("POST", indexPath)[0].body.segment_ids, ["S2"]);
  assert.equal(f.calls("POST", "/api/models/model_recommendation").length, 1);
  assert.equal(f.calls("POST", "/api/models/suggest_model").length, 2);
});

test("索引补数排除同范围刷新及目标段不符的作业，保留已证实的部分 ID", async t => {
  const f = setup(t, { refresh: true, segments: twoSegments, flags: ["partial-receipt", "no-jobs"] });
  const call = await f.client(), input = await buildInput(call);
  assert.deepEqual(error(await call(backfill, input), "SUBMISSION_UNKNOWN").jobIds, ["index-job-0"]);
  f.set(s => {
    s.flags = [];
    s.jobs[1].job_name = "INDEX_REFRESH";
  });
  assert.deepEqual(error(await call(backfill, input), "SUBMISSION_UNKNOWN").jobIds, ["index-job-0"]);
  f.set(s => {
    s.jobs[1].job_name = "INDEX_BUILD";
    s.jobs[1].target_segments = ["other"];
  });
  error(await call(backfill, input), "SUBMISSION_UNKNOWN");
  f.set(s => s.jobs[1].target_segments = ["S2"]);
  assert.deepEqual(data(await call(backfill, input)).jobIds, ["index-job-0", "index-job-1"]);
  assert.equal(f.calls("POST", indexPath).length, 1);
});

test("KE 明确拒绝部分补数时保留失败段和已提交作业，重放不重复构建", async t => {
  const f = setup(t, { refresh: true, segments: twoSegments, failedSegments: ["S1"] });
  const call = await f.client(), input = await buildInput(call);
  for (let i = 0; i < 2; i++) {
    const e = error(await call(backfill, input), "UPSTREAM_ERROR");
    assert.deepEqual(e.failedSegmentIds, ["S1"]);
    assert.deepEqual(e.jobIds, ["index-job-0"]);
  }
  assert.equal(f.calls("POST", indexPath).length, 1);
});

test("多条 SQL 同时推荐表索引和聚合索引，分页回读时按列序、分片和排序识别实际 ID", async t => {
  const sqls = ["SELECT ORDER_DATE FROM DW.ORDERS", "SELECT ORDER_DATE, SUM(AMOUNT) FROM DW.ORDERS GROUP BY ORDER_DATE"];
  const measure = { id: 100001, name: "SUM_AMOUNT", function: {
    expression: "SUM", parameters: [{ type: "column", value: "ORDERS.AMOUNT" }],
  } };
  const column = { key: "ORDERS.ORDER_DATE", value: "column" };
  const tableIndex = { id: 20000030001, project: "sales", model: uuid, storage_type: 20, status: "NO_BUILD",
    col_order: [column], shard_by_columns: [], sort_by_columns: ["ORDERS.ORDER_DATE"] };
  const agg = { ...tableIndex, id: 50001, col_order: [column, { key: "SUM_AMOUNT", value: "measure" }],
    shard_by_columns: ["ORDERS.ORDER_DATE"], sort_by_columns: [] };
  const f = setup(t, { refresh: true, segments: twoSegments, candidateOverride: {
    rec_items: [{ sqls: [sqls[0]], index_id: 20000010001 },
      { sqls: [sqls[1]], index_id: 10001, measures: [{ measure, new: true }] }],
    index_plan: { uuid, indexes: [
      { layouts: [{ id: 10001, col_order: [2, 100001], shard_by_columns: [2] }] },
      { layouts: [{ id: 20000010001, col_order: [2], sort_by_columns: [2] }] },
    ] },
    all_measures: [{ id: 100000, name: "COUNT", function: {
      expression: "COUNT", parameters: [{ type: "constant", value: "1" }],
    } }, measure],
  }, savedIndexes: [
    ...Array.from({ length: 100 }, (_, i) => ({ ...agg, id: 100 + i, shard_by_columns: [] })),
    agg, { ...tableIndex, id: 20000020001, sort_by_columns: [] }, tableIndex,
  ] });
  const call = await f.client(), preview = data(await call(recommend, { ...model, sqls }));
  assert.deepEqual(preview.newMeasures, ["SUM_AMOUNT"]);
  assert.deepEqual(preview.indexes.map(i => i.type), ["TABLE", "AGGREGATE"]);
  const input = { ...model, sqls, recommendationId: preview.recommendationId, requestId: randomUUID() };
  const result = data(await call(backfill, input));
  assert.deepEqual(result.indexIds, ["20000030001", "50001"]);
  assert.deepEqual(f.calls("POST", indexPath)[0].body.index_ids, result.indexIds);
  assert.ok(f.calls("GET", "/api/index_plans/index").some(c => c.query.includes("page_offset=1")));
  f.set(s => {
    s.jobs.forEach(j => j.job_status = "FINISHED");
    s.ready = { S1: [50001, 20000030001], S2: [20000030001] };
  });
  assert.equal(data(await call(backfill, input)).readiness, "UNKNOWN");
  f.set(s => s.ready.S2.push(50001));
  assert.equal(data(await call(backfill, input)).readiness, "READY");
});
