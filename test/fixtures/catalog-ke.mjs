import assert from "node:assert/strict";

const uuid = "fae582ca-c8c6-30cb-f13d-2dd6c33c00ff";
const other = "e2c88946-9199-42ca-8a67-69988738b76e";
const alias = "SALES + ORDERS";
const ok = data => Response.json({ code: "000", data });
const page = (rows, total = rows.length) => ok({ value: rows, total_size: total });
const occurrences = new Map();
function times(key) {
  const next = (occurrences.get(key) ?? 0) + 1;
  occurrences.set(key, next);
  return next;
}

function model(project, normal) {
  const physical = (name, datatype = "varchar", computed = false) => ({ name, datatype, is_computed_column: computed });
  const col = (id, name, column, comment) => ({ id, name, column, comment, status: "DIMENSION" });
  const dims = [
    col(0, "收货地区", "SHIP.REGION", " 注释\n原文 "), col(3, "金额表达式", "ORDERS.CC", ""),
    col(4, "冲突", "A_B.C"), col(2, "开票地区", "BILL.REGION", null), col(9, "已删除", "ORDERS.OLD"),
  ];
  const measure = (id, expression, ref, return_type = "bigint", comment) => ({ id, name: "m" + id, expression, return_type, comment,
    parameter_value: [{ type: ref === "1" ? "constant" : "column", value: ref }] });
  const measures = [
    measure(1, "SUM", "ORDERS.AMOUNT", "decimal(20,2)", " 实付\n金额 "), measure(2, "COUNT", "1", "bigint", ""),
    measure(3, "SUM", "ORDERS.CC"), measure(4, "COUNT_DISTINCT", "SHIP.REGION", "bitmap"),
    measure(5, "COUNT_DISTINCT", "SHIP.REGION", "hllc(10)"), measure(6, "COUNT", "A.B_C"),
    measure(7, "SUM", "ORDERS.AMOUNT"), measure(8, "SUM", "ORDERS.AMOUNT"), measure(10, "SUM", "ORDERS.AMOUNT"),
  ];
  const join = (alias, table) => ({ alias, table, flattenable: alias === "BILL" ? "normalized" : "flatten",
    join: { type: "LEFT", foreign_key: ["ORDERS." + alias + "_FK"], primary_key: [alias + ".ID"],
      simplified_non_equi_join_conditions: alias === "BILL" ? [{ foreign_key: "ORDERS.TS", primary_key: "BILL.TS", op: "GREATER_THAN" }] : [] } });
  return { visible: true, project, uuid, alias, status: "OFFLINE", model_type: "BATCH", description: null,
    fact_table: "DW.ORDERS", join_tables: [join("SHIP", "DIM.CUSTOMER"), join("BILL", "DIM.CUSTOMER"), join("A", "DW.TA"), join("A_B", "DW.TB")],
    partition_desc: { partition_date_column: "ORDERS.TS", partition_date_format: "yyyy-MM-dd", partition_type: "APPEND" },
    simplified_dimensions: dims.filter(d => !(normal && d.id === 2)), simplified_measures: measures,
    all_measures: measures.map(m => ({ id: m.id, type: m.id === 7 ? "INTERNAL" : "NORMAL", tomb: m.id === 8,
      internal_ids: m.id === 1 ? [10] : [] })),
    all_named_columns: [...dims.map(d => ({ ...d, status: d.id === 9 ? "TOMB" : "DIMENSION" })),
      { id: 5, column: "A.B_C" }, { id: 6, column: "ORDERS.AMOUNT" }],
    simplified_tables: [
      { table: "DW.ORDERS", columns: [physical("CC", "bigint", true), physical("AMOUNT", "decimal(20,2)")] },
      { table: "DIM.CUSTOMER", columns: [physical("REGION")] },
      { table: "DW.TA", columns: [physical("B_C")] }, { table: "DW.TB", columns: [physical("C")] },
    ],
    private_metadata: "SENSITIVE", };
}

export function catalogResponse(url, options) {
  const path = url.pathname.slice("/kylin".length);
  const q = url.searchParams;
  const project = q.get("project");
  const publicApi = path === "/api/projects" || path.endsWith("/segments");
  assert.equal(options.headers.Accept, "application/vnd.apache.kylin-v4" + (publicApi ? "-public" : "") + "+json");
  const offset = Number(q.get("page_offset"));
  const size = Number(q.get("page_size"));
  if (path === "/api/projects") {
    assert.equal(q.get("permission"), "READ");
    assert.equal(q.get("exact"), "true");
    return page([{ name: project, override_kylin_properties: { "kylin.source.default": "42", "kylin.source.provider.61": "custom" } }]);
  }
  if (path === "/api/tables/project_tables") {
    assert.equal(q.get("ext"), "false");
    const types = q.get("source_type").split(",");
    for (const type of ["1", "8", "9", "13", "16", "42", "61"]) assert.ok(types.includes(type));
    const row = i => ({ name: "T" + String(i).padStart(3, "0"), database: "B", source_type: 42 });
    const many = Array.from({ length: 201 }, (_, i) => row(200 - i)).slice(offset * size, (offset + 1) * size);
    const groups = many.length ? [{ dbname: "B", size: 201, tables: many }] : [];
    if (offset === 0) groups.push({ dbname: "A", size: 1, source_id: "named",
      tables: [{ name: "same", database: "A", source_type: 8, identity: "NAMED_A.SAME", sample_rows: ["SENSITIVE"] }] });
    return ok({ databases: groups });
  }
  if (path === "/api/models") {
    if (q.get("lite") === "true") {
      assert.ok(q.get("status"));
      if (!offset) return page([{ visible: false, alias: "SENSITIVE" }], size + 1);
      return page([{ visible: true, project, uuid, alias, status: q.get("status"), model_type: "BATCH" }], size + 1);
    }
    assert.equal(q.get("exact"), "true");
    assert.equal(q.get("lite"), "false");
    assert.equal(q.has("status"), false);
    const normal = q.get("only_normal_dim") === "true";
    const m = model(project, normal);
    const count = times("model:" + project);
    if (project === "denied-model") return new Response("", { status: 403 });
    if (project === "hidden" || (project === "revoked" && count > 1)) {
      return page([{ visible: false, alias: "SENSITIVE" }, { ...m, alias: alias + " _COPY" }]);
    }
    if (project === "ambiguous") return page([m, { ...m, uuid: other }]);
    if (project === "missing-acl") { delete m.visible; return page([m]); }
    if (project === "wrong-project") return page([{ ...m, project: "elsewhere" }]);
    if (((project === "changed" || project === "cursor-change") && count > 1) ||
        (project === "dimension-cursor-change" && count > 2)) m.uuid = other;
    assert.equal(q.get("model_name").toUpperCase(), alias);
    return page([m]);
  }
  if (path.endsWith("/segments")) {
    assert.equal(path, "/api/models/" + encodeURIComponent(alias) + "/segments");
    assert.equal(q.get("start"), "0");
    if (project === "empty") return page([]);
    if (project === "segment-denied") return new Response("", { status: 403 });
    let rows = Array.from({ length: project === "multi" ? 101 : 1 }, (_, i) => ({
      id: "seg-" + i, name: "part" + i, status: "READY", status_to_display: "ONLINE",
      model_uuid: project === "mismatch" ? other : project === "changed" ? null : uuid,
      segRange: { date_range_start: 0, date_range_end: "MAX" }, additionalInfo: { hidden: "SENSITIVE" },
    }));
    return new Response(JSON.stringify({ code: "000", data: { total_size: rows.length,
      value: rows.slice(offset * size, (offset + 1) * size) } }).replaceAll('"MAX"', '9223372036854775807'));
  }
  if (path === "/api/jobs") {
    assert.equal(q.get("time_filter"), "1");
    assert.equal(q.get("reverse"), "true");
    if (project === "denied-jobs" || project === "revoked") return Response.json({ code: "999", error_code: "KE-010024001" }, { status: 400 });
    if (project === "unavailable") return new Response("", { status: 503 });
    if (project === "expired-jobs") return Response.json({ code: "401" });
    if (project !== "multi") throw new Error("Unexpected job lookup");
    const row = { target_model: uuid, project, id: "j1", job_name: "INDEX_BUILD", job_status: "FINISHED", target_segments: ["seg-0"] };
    const jobs = [...Array.from({ length: 100 }, () => ({ target_model: other, project, id: "SENSITIVE" })),
      { ...row, project: "elsewhere" }, { ...row, tag: { value: "SENSITIVE" } }, { ...row, id: "j2", tag: "31289a36-5735-4134-8400-003958ba28d8" }];
    return page(jobs.slice(offset * size, (offset + 1) * size), jobs.length);
  }
  throw new Error("Unexpected fixture endpoint");
}
