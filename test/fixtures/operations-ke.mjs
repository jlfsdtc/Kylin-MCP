import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync(process.env.KE_FIXTURE_DB);
db.exec("PRAGMA busy_timeout=5000");
db.function("CHR", String.fromCharCode.bind(String));
const uuid = "a2251b68-caa8-4f99-9863-7a9c53926057";
const other = "90104b83-6108-4eb0-97ce-f16423b02eef";
const end = "9223372036854775807";
const page = (rows) => ({ total_size: rows.length, value: rows });
const m = (alias = "M", table = "DW.ORDERS", cols = ["REGION"]) => ({
  project: "sales",
  alias,
  uuid,
  visible: true,
  model_type: "BATCH",
  status: "ONLINE",
  fact_table: table,
  join_tables: [],
  has_base_agg_index: true,
  has_base_table_index: true,
  all_named_columns: [...cols, "AMOUNT", "ORDER_DATE", "N"].map((c, i) => ({
    id: i,
    column: "ORDERS." + c,
    status: cols.includes(c) ? "DIMENSION" : "EXIST",
  })),
  simplified_tables: [
    {
      table,
      columns: ["REGION", "AMOUNT", "ORDER_DATE", "N"].map((name, i) => ({
        name,
        datatype: ["varchar", "decimal(30,2)", "date", "bigint"][i],
        is_computed_column: false,
      })),
    },
  ],
  all_measures: [
    {
      id: 100000,
      name: "COUNT",
      type: "NORMAL",
      function: { expression: "COUNT", parameters: [{ type: "constant", value: "1" }] },
    },
  ],
  simplified_dimensions: [
    ["REGION", "varchar"],
    ["ORDER_DATE", "date"],
    ["AMOUNT", "decimal(30,2)"],
    ["N", "bigint"],
  ].map(([c, type], id) => ({ id, name: c, column: "ORDERS." + c, type })),
  simplified_measures: [
    {
      id: 100000,
      name: "COUNT",
      expression: "COUNT",
      parameter_value: [{ type: "constant", value: "1" }],
      return_type: "bigint",
    },
    {
      id: 100001,
      name: "SUM",
      expression: "SUM",
      parameter_value: [{ type: "column", value: "ORDERS.AMOUNT" }],
      return_type: "decimal(30,2)",
    },
  ],
});
const segment = (id, start, stop) => ({
  id,
  model_uuid: uuid,
  name: id,
  status: "READY",
  status_to_display: "ONLINE",
  index_count: 1,
  index_count_total: 1,
  segRange: { date_range_start: start, date_range_end: stop },
});
const flat =
  "SELECT 'East' AS ORDERS_REGION, 3 AS ORDERS_AMOUNT, '2025-01-01' AS ORDERS_ORDER_DATE, 1 AS ORDERS_N UNION ALL SELECT 'East', 7, '2025-01-02', 2 UNION ALL SELECT 'West', 5, '2025-01-03', 3";
const index = (id, column) => ({
  id, project: "sales", model: uuid, status: "NO_BUILD", storage_type: 20,
  col_order: [{ key: column, value: "column" }, { key: "COUNT", value: "measure" }],
  shard_by_columns: [], sort_by_columns: [],
});
function serve(s, path, q, body, method) {
  const flags = s.flags ?? [];
  if (path === "/api/user/authentication") return { username: "analyst" };
  if (path === "/api/projects")
    return page(flags.includes("denied") ? [] : [{ name: "sales", permission: "MANAGEMENT" }]);
  if (path.endsWith("/project_config")) return { semi_automatic_mode: !flags.includes("expert") };
  if (path === "/api/models") {
    const row = s.refresh || s.saved ? { ...m(s.alias, s.identity, s.dimensions), ...s.modelMetadata } : null;
    if (row && q.has("model_name") && s.rebindAt && ++s.aliasReads >= s.rebindAt) {
      row.uuid = other;
      for (const seg of s.segments) seg.model_uuid = other;
    }
    if (row && flags.includes("rebound")) row.uuid = other;
    if (row) row.has_segments = s.segments.length > 0;
    if (row && flags.includes("hidden")) row.visible = false;
    if (row && flags.includes("stream")) row.model_type = "STREAMING";
    if (row && flags.includes("fusion")) row.fusion_id = other;
    if (row && flags.includes("subpartition")) row.multi_partition_desc = { columns: ["REGION"] };
    return page(row && (!q.get("model_id") || row.uuid === q.get("model_id")) ? [row] : []);
  }
  if (path === "/api/tables/project_table_names") {
    if (flags.includes("cold")) return { databases: [] };
    const source = q.get("source_id"),
      size = Number(q.get("page_size")),
      offset = Number(q.get("page_offset")) * size;
    return {
      databases: ["B", "A"].flatMap((dbname) => {
        const count = dbname === "A" ? 201 : 1;
        return offset >= count
          ? []
          : [
              {
                source_id: source,
                dbname,
                size: count,
                tables: Array.from({ length: Math.min(size, count - offset) }, (_, i) => ({
                  table_name: "T" + String(count - i - offset).padStart(3, "0"),
                  loaded: i % 2 === 0,
                  existed: i % 3 === 0,
                })),
              },
            ];
      }),
    };
  }
  if (path === "/api/tables/project_tables") {
    const identity = q.get("table");
    const [database, name] = identity.split(".");
    const catalog = s.loadedTables ?? {};
    const seeded = s.loaded && s.identity === identity;
    return {
      databases: seeded || Object.hasOwn(catalog, identity)
        ? [
            {
              dbname: database,
              source_id: seeded ? s.source : catalog[identity],
              tables: [
                {
                  database,
                  name, identity,
                  source_type: 9,
                  columns: [
                    { name: "REGION", datatype: "varchar(30)" },
                    { name: "AMOUNT", datatype: "decimal(30,2)" },
                    { name: "CC", datatype: "bigint", cc_expr: "x" },
                  ],
                },
              ],
            },
          ]
        : [],
    };
  }
  if (path === "/api/tables") {
    assert.equal(method, "POST");
    assert.equal(body.need_sampling, false);
    if (flags.includes("load-limit")) return Response.json({ code: "999", error_code: "KE-010007011" }, { status: 500 });
    const loaded = [], failed = [];
    s.loadedTables ??= {};
    for (const table of body.tables) {
      const identity = ((body.source_id ? body.source_id + "_" : "") + table).toUpperCase();
      if (flags.includes("load-fail") || s.rejectTables?.includes(table)) failed.push(table);
      else if (!s.omitTables?.includes(table)) {
        s.loadedTables[identity] = body.source_id;
        loaded.push(identity);
      }
    }
    return s.loadReceipt ?? { failed, loaded };
  }
  if (path.endsWith("/suggest_model")) {
    if (body.reuse_existed_model) {
      const row = { ...m(s.alias), ...s.modelMetadata };
      row.all_named_columns[2].status = "DIMENSION";
      return {
        new_models: [],
        reused_models: [{
          ...row, sentinel: "preserve",
          index_plan: { uuid, indexes: [{ layouts: [
            { id: 1, col_order: [0, 100000] }, { id: 10001, col_order: [2, 100000] },
          ] }] },
          rec_items: [{ sqls: body.sqls, index_id: 10001, dimensions: [{ dimension: row.all_named_columns[2], new: true }] },
            { sqls: body.sqls, index_id: 1, discarded: true }],
          ...s.candidateOverride,
        }],
        ...s.suggestionOverride,
      };
    }
    if (flags.includes("no-candidate")) return { new_models: [], reused_models: [{}] };
    const row = { ...m("CANDIDATE", s.identity, s.dimensions), ...s.modelMetadata };
    return {
      new_models: [
        {
          ...row,
          index_plan: {
            uuid,
            indexes: [
              {
                layouts: [
                  {
                    id: 1,
                    col_order: [
                      ...row.all_named_columns.filter((c) => c.status === "DIMENSION").map((c) => c.id),
                      ...row.all_measures.map(m => m.id),
                    ],
                  },
                ],
              },
            ],
          },
          rec_items: [{ sqls: body.sqls, index_id: -1 }],
          sentinel: "preserve",
          ...s.candidateOverride,
        },
      ],
      ...s.suggestionOverride,
    };
  }
  if (path.endsWith("/model_recommendation")) {
    if (body.reused_models.length) {
      assert.deepEqual(body.new_models, []);
      assert.equal(body.reused_models.length, 1);
      const [candidate] = body.reused_models;
      assert.equal(candidate.uuid, uuid);
      assert.equal(candidate.sentinel, "preserve");
      if (!flags.includes("save-invisible")) {
        s.modelMetadata = { ...s.modelMetadata, all_named_columns: candidate.all_named_columns,
          all_measures: candidate.all_measures, computed_columns: candidate.computed_columns };
        s.indexes = s.savedIndexes ?? [index(20001, "ORDERS.ORDER_DATE"), index(30001, "ORDERS.N")];
      }
      return "";
    }
    assert.equal(body.new_models[0].sentinel, "preserve");
    if (!flags.includes("save-invisible")) {
      s.saved = true;
      s.alias = body.new_models[0].alias;
    }
    return "";
  }
  if (path === "/api/index_plans/index") {
    assert.equal(method, "GET");
    assert.equal(q.get("model"), uuid);
    assert.equal(q.get("project"), "sales");
    const ids = q.get("ids")?.split(","), segmentId = q.get("segment_id");
    const rows = [{ ...index(1, "ORDERS.REGION"), status: "ONLINE" }, ...(s.indexes ?? [])]
      .filter(row => !ids || ids.includes(String(row.id)))
      .map(row => segmentId && s.ready?.[segmentId]?.includes(row.id) ? { ...row, status: "ONLINE" } : row);
    const size = Number(q.get("page_size")), offset = Number(q.get("page_offset")) * size;
    return { total_size: rows.length, value: rows.slice(offset, offset + size) };
  }
  if (path.endsWith("/model_segments/indexes")) {
    assert.equal(method, "POST");
    assert.equal(path, "/api/models/" + uuid + "/model_segments/indexes");
    assert.ok(body.parallel_build_by_segment && body.index_ids.length);
    if (flags.includes("drop-before")) return null;
    const failed = s.failedSegments ?? [];
    s.jobs = body.segment_ids.filter(id => !failed.includes(id)).map((id, i) => {
      const { segRange } = s.segments.find(seg => seg.id === id);
      return {
        id: "index-job-" + i, job_name: "INDEX_BUILD", job_status: "RUNNING", project: "sales", create_time: Date.now(),
        target_model: uuid, target_segments: [id], data_range_start: segRange.date_range_start,
        data_range_end: segRange.date_range_end, submitter: "analyst", tag: body.tag,
      };
    });
    const acknowledged = flags.includes("partial-receipt") ? s.jobs.slice(0, 1) : s.jobs;
    return { jobs: acknowledged.map(j => ({ job_id: j.id, job_name: j.job_name })),
      failed_segments: failed.map(id => ({ id, error: { msg: "PRIVATE_PAYLOAD" } })) };
  }
  if (path === "/api/jobs") {
    if (flags.includes("no-jobs")) return page([]);
    if (process.env.KE_FIXTURE_JOB_ID) return page(s.jobs.filter((j) => j.id === process.env.KE_FIXTURE_JOB_ID));
    if (q.get("time_filter") === "4" && flags.includes("paged-jobs")) {
      if (Number(q.get("page_offset")) > 0) return Response.json({}, { status: 503 });
      const key = q.get("key");
      if (key && flags.includes("key-miss")) return page([]);
      if (key && flags.includes("key-error")) return Response.json({}, { status: 503 });
      const rows = key ? s.jobs.filter((j) => j.id === key) : s.jobs;
      return { total_size: 201, value: rows };
    }
    return page(s.jobs);
  }
  if (path.endsWith("/partition") && method === "PUT") {
    assert.equal(path, "/api/models/" + uuid + "/partition");
    if (!flags.includes("partition-drop-before")) {
      s.modelMetadata ??= {};
      s.modelMetadata.partition_desc = { ...body.partition_desc, partition_type: "APPEND" };
    }
    return "";
  }
  if (path.endsWith("/segments")) {
    if (method === "GET") {
      assert.equal(path, "/api/models/" + s.alias + "/segments");
      const rows = s.segments;
      if (!rows.length && flags.includes("segment-before-final-read")) s.segments = [segment("racing", "0", end)];
      return page(rows);
    }
    assert.equal(path, "/api/models/" + (s.rebindAt && s.aliasReads >= s.rebindAt ? other : uuid) + "/segments");
    if (flags.includes("reject-overlap")) return Response.json({ code: "999", error_code: "KE-010022202" }, { status: 500 });
    if (flags.includes("reject-missing") || flags.includes("unknown-500")) {
      return Response.json(
        {
          code: "999",
          error_code: flags.includes("reject-missing") ? "KE-010022210" : "KE-999999999",
          msg: "PRIVATE_PAYLOAD",
        },
        { status: 500 }
      );
    }
    if (flags.includes("drop-before")) return null;
    const refresh = method === "PUT",
      old = refresh ? s.segments.filter((x) => body.ids.includes(x.id))
        : [segment("", flags.includes("normalized-start") ? "0" : body.start ?? "0", body.end ?? end)];
    const jobs = old.map((seg, i) => ({
      id: "job-" + i,
      job_name: refresh || flags.includes("competing-build") ? "INDEX_REFRESH" : "INC_BUILD",
      job_status: "RUNNING",
      project: "sales",
      create_time: Date.now(),
      target_model: uuid,
      target_segments: ["new-" + i],
      data_range_start: seg.segRange.date_range_start,
      data_range_end: seg.segRange.date_range_end,
      submitter: "analyst",
      tag: body.tag,
    }));
    s.segments = [
      ...s.segments.filter((x) => !old.some((o) => o.id === x.id)),
      ...old.map((seg, i) => segment("new-" + i, seg.segRange.date_range_start, seg.segRange.date_range_end)),
    ];
    s.jobs = jobs;
    const acknowledged = flags.includes("partial-receipt") ? jobs.slice(0, 1) : jobs;
    return { jobs: acknowledged.map((j) => ({ job_id: j.id, job_name: j.job_name })) };
  }
  if (path.endsWith("/sql")) {
    assert.equal(path, "/api/models/" + uuid + "/sql");
    return flat;
  }
  if (path === "/api/query") {
    const base = {
      queryId: "query-1",
      duration: 10,
      isException: false,
      partial: false,
      pushDown: false,
      engineType: "NATIVE",
      realizations: [{ modelId: uuid }],
      results: [["0"]],
      columnMetas: [{ label: "m_100000", name: "m_100000", columnTypeName: "BIGINT" }],
    };
    if (body.forcedToPushDown) {
      assert.equal(body.forced_to_index, false);
      const stmt = db.prepare(body.sql);
      const columns = stmt.columns().map(c => ({ label: c.name, name: c.name, columnTypeName: "VARCHAR" }));
      return { ...base, pushDown: true, engineType: "HIVE", realizations: [], columnMetas: columns,
        results: stmt.all().map(row => columns.map(c => row[c.name] === null ? null : String(row[c.name]))),
        ...s.sourceResponse };
    }
    if (flags.includes("blacklist-null-id"))
      return { isException: true, queryId: null, is_refused: true, exceptionMessage: "PRIVATE_PAYLOAD" };
    if (flags.includes("no-index-no-id"))
      return { isException: true, error_code: "KE-010012003", exceptionMessage: "No matching index" };
    if (flags.includes("success-null-id")) return { ...base, queryId: null };
    if (flags.includes("native")) {
      const stmt = db.prepare(body.sql),
        rows = stmt.all();
      return {
        ...base,
        results: rows.map((row) => Object.values(row).map((v) => (v === null ? null : String(v)))),
        columnMetas: stmt.columns().map((c) => ({ label: c.name, name: c.name, columnTypeName: "VARCHAR" })),
      };
    }
    if (flags.includes("wrong"))
      return { ...base, realizations: [{ modelId: uuid }, { modelId: other }], results: [["PRIVATE_ROW"]] };
    if (flags.includes("push")) return { ...base, pushDown: true, engineType: "PUSHDOWN" };
    if (flags.includes("constants")) return { ...base, engineType: "CONSTANTS", realizations: null };
    if (flags.includes("partial")) return { ...base, partial: true };
    if (flags.includes("index"))
      return {
        ...base,
        isException: true,
        error_code: "KE-010012003",
        exceptionMessage: "No realization found for PRIVATE_ALIAS",
      };
    if (flags.includes("error")) return { ...base, isException: true, exceptionMessage: "PRIVATE_ALIAS: failure" };
    if (flags.includes("empty-native")) return { ...base, realizations: [] };
    if (flags.includes("bad-constant")) return { ...base, engineType: "CONSTANTS" };
    if (flags.includes("missing-source")) {
      delete base.pushDown;
      return base;
    }
    return base;
  }
  throw Error("Unexpected route " + path);
}
globalThis.fetch = async (url, opts) => {
  assert.equal(url.origin, "https://ke.invalid");
  const path = url.pathname.slice("/kylin".length),
    method = opts.method ?? "GET",
    body = opts.body ? JSON.parse(opts.body) : null;
  assert.equal(
    opts.headers.Accept,
    "application/vnd.apache.kylin-v4" +
      (path === "/api/projects" || path === "/api/query" || (method === "GET" && path.endsWith("/segments"))
        ? "-public"
        : "") +
      "+json"
  );
  const flags = JSON.parse(db.prepare("SELECT value FROM state").get().value).flags;
  if (method === "PUT" && flags.includes("crash-before")) process.kill(process.pid, "SIGKILL");
  db.exec("BEGIN IMMEDIATE");
  let data, lost;
  try {
    const s = JSON.parse(db.prepare("SELECT value FROM state").get().value);
    db.prepare("INSERT INTO calls(method,path,body,query) VALUES(?,?,?,?)").run(
      method,
      path,
      JSON.stringify(body),
      String(url.searchParams)
    );
    data = serve(s, path, url.searchParams, body, method);
    lost =
      (path === "/api/tables" && flags.includes("load-lost")) ||
      (path.endsWith("/partition") && s.flags.some(f => f === "partition-drop-before" || f === "partition-drop-after")) ||
      ((path.endsWith("/segments") || path.endsWith("/model_segments/indexes")) &&
        method !== "GET" &&
        (s.flags.includes("drop-before") || s.flags.includes("drop-after"))) ||
      (path.endsWith("/model_recommendation") && s.flags.some((f) => ["save-lost", "save-invisible"].includes(f)));
    db.prepare("UPDATE state SET value=?").run(JSON.stringify(s));
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  if (method === "PUT" && flags.includes("crash-after")) process.kill(process.pid, "SIGKILL");
  if (path === "/api/query" && flags.includes("envelope-index"))
    return Response.json(
      {
        code: "999",
        error_code: "KE-010012003",
        msg: "No matching index: PRIVATE_ALIAS",
        data: { queryId: "query-err" },
      },
      { status: 400 }
    );
  if (data instanceof Response) return data;
  if (lost) throw Error("simulated disconnect");
  return Response.json({ code: "000", data });
};
