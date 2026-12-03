import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, chmodSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const model = { project: "sales", modelAlias: "M" };
const uuid = "a2251b68-caa8-4f99-9863-7a9c53926057";
const ref = { sourceId: null, database: "DW", table: "ORDERS" };
const query = { ...model, measureIds: [100000] };
const last = "9223372036854775807";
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
