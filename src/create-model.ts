import { z } from "zod";
import { keGet, keWrite } from "./ke-client.js";
import { sourceTypes } from "./loaded-tables.js";
import { findModel, checkIdentity, joinTable } from "./model-reader.js";
import { kePages } from "./catalog-pages.js";
import { identifier } from "./sql.js";
import { digest, OperationStore, unknownSubmission } from "./operation-store.js";
import { keModelId, model, nonblank, tableRef, ToolError } from "./tools.js";

export const createInput = z.strictObject({
  ...model,
  tableRef,
  dimensionColumns: z.array(nonblank).optional(),
  requestId: z.uuid(),
});
type Input = z.output<typeof createInput>;
export const sqlCreateInput = z.strictObject({ ...model, sqls: z.array(nonblank).min(1), requestId: z.uuid() });
type Create = Input | z.output<typeof sqlCreateInput>;
const upper = (s: string) => s.toUpperCase();
const column = z.object({ name: nonblank, datatype: nonblank, cc_expr: z.string().nullish() });
const loaded = z.object({
  databases: z.array(
    z.object({
      dbname: nonblank,
      source_id: z.string().nullish(),
      tables: z.array(
        z.object({
          database: nonblank,
          name: nonblank,
          source_id: z.string().nullish(),
          identity: nonblank.optional(),
          source_type: z.int(),
          columns: z.array(column),
        })
      ),
    })
  ),
});

async function lookupTable(input: Input, signal: AbortSignal) {
  const ref = input.tableRef;
  if ([ref.database, ref.table].some((s) => s.includes(".")))
    throw new ToolError("UNSUPPORTED_SEMANTIC", "KE 表加载接口要求分别提供库名和表名。");
  const db = (ref.sourceId ? ref.sourceId.toUpperCase() + "_" : "") + ref.database;
  const identity = upper(db + "." + ref.table);
  const query = new URLSearchParams({
    project: input.project,
    table: identity,
    source_type: await sourceTypes(input.project, signal),
    ext: "false",
    is_fuzzy: "false",
    page_offset: "0",
    page_size: "2",
  });
  const data = loaded.parse(await keGet("/api/tables/project_tables", query, "v4", signal));
  const matches = data.databases.flatMap((g) =>
    g.tables
      .filter((t) => upper(t.database + "." + t.name) === identity)
      .map((t) => ({ ...t, source: t.source_id === undefined ? g.source_id : t.source_id }))
  );
  if (!matches.length) return;
  const t = matches[0];
  if (matches.length !== 1 || (t.source || null) !== ref.sourceId || upper(t.identity ?? identity) !== identity) {
    throw new ToolError("MODEL_CONFLICT", "加载表的来源或标识与请求不符。");
  }
  if (t.source_type === 1) throw new ToolError("UNSUPPORTED_SEMANTIC", "流式来源不支持单表批建模。");
  return { identity, database: t.database, name: t.name, columns: t.columns };
}

const rawModel = z.object({
  uuid: keModelId,
  fact_table: nonblank,
  model_type: nonblank,
  join_tables: z.array(z.unknown()),
  partition_desc: z.object({ partition_date_column: z.string().nullish(), partition_date_format: z.string().nullish() }).nullish(),
  multi_partition_desc: z.object({ columns: z.array(z.string()).nullish() }).nullish(),
  filter_condition: z.string().nullish(),
  all_named_columns: z.array(
    z.object({ id: z.int().nonnegative(), column: nonblank, status: z.string().optional() })
  ),
  all_measures: z.array(
    z.object({
      id: z.int().nonnegative(),
      tomb: z.boolean().optional(),
      type: z.string().optional(),
      function: z
        .object({
          expression: nonblank,
          parameters: z.array(z.object({ type: nonblank, value: z.string() })).nullish(),
          returntype: z.string().nullish(),
          configuration: z.record(z.string(), z.string()).nullish(),
        })
        .nullish(),
    })
  ),
});
const candidate = z.looseObject({
  uuid: keModelId,
  project: nonblank.nullish(),
  index_plan: z.looseObject({
    uuid: keModelId,
    indexes: z.array(
      z.looseObject({
        layouts: z.array(
          z.looseObject({ id: z.union([z.int(), z.string().regex(/^\d+$/)]), col_order: z.array(z.int()) })
        ),
      })
    ),
  }),
  rec_items: z.array(
    z.looseObject({
      sqls: z.array(z.string()),
      discarded: z.boolean().optional(),
    })
  ),
});
const planIdentity = { uuid: keModelId, tableIdentity: nonblank };
const savedPlan = z.union([
  z.object({ ...planIdentity, dimensions: z.array(nonblank) }),
  z.object({ ...planIdentity, shapeDigest: nonblank }),
]);
const sqlModel = rawModel.extend({
  join_tables: z.array(joinTable),
  computed_columns: z.array(z.object({
    tableIdentity: nonblank, tableAlias: z.string().nullish(), columnName: nonblank, expression: nonblank, datatype: nonblank,
  })).nullish(),
});

// 只比较建模语义。KE 的建议和回读应答还带有不同的展示字段和运行状态。
function sqlModelShape(raw: unknown) {
  const m = sqlModel.parse(raw);
  if (m.model_type !== "BATCH") throw new ToolError("UNSUPPORTED_SEMANTIC", "SQL 建模仅支持批模型。");
  const joins = m.join_tables.sort((a, b) => a.alias.localeCompare(b.alias)).map(({ table, alias, join }) => [
    upper(alias), upper(table), upper(join.type), join.foreign_key.map(upper), join.primary_key.map(upper),
    join.non_equi_join_condition?.expr || join.simplified_non_equi_join_conditions || [],
  ]);
  const dimensions = m.all_named_columns.filter(c => c.status === "DIMENSION").sort((a, b) => a.id - b.id)
    .map(c => [c.id, upper(c.column)]);
  const measures = m.all_measures.filter(x => !x.tomb && x.type !== "INTERNAL").sort((a, b) => a.id - b.id)
    .map(({ id, function: fn }) => {
      if (!fn) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 建议或模型中的度量缺少聚合定义。");
      return [id, fn.expression, fn.parameters ?? [], fn.returntype ?? null,
        Object.entries(fn.configuration ?? {}).sort(([a], [b]) => a.localeCompare(b))];
    });
  const computed = (m.computed_columns ?? []).sort((a, b) =>
    a.tableIdentity.localeCompare(b.tableIdentity) || a.columnName.localeCompare(b.columnName));
  return {
    tableIdentity: m.fact_table,
    shapeDigest: digest([upper(m.fact_table), joins, dimensions, measures, computed, m.filter_condition || null,
      m.partition_desc?.partition_date_column || null, m.partition_desc?.partition_date_format || null,
      m.multi_partition_desc?.columns ?? []]),
  };
}

function verifyShape(raw: unknown, table: string, dims: string[]) {
  const m = rawModel.parse(raw);
  const actual = m.all_named_columns
    .filter((c) => c.status === "DIMENSION")
    .map((c) => upper(c.column))
    .sort();
  const role = table.split(".").at(-1)!;
  const expected = dims.map((d) => upper(role + "." + d)).sort();
  const count = m.all_measures.find(
    (x) =>
      !x.tomb &&
      x.type !== "INTERNAL" &&
      x.function?.expression.toUpperCase() === "COUNT" &&
      x.function.parameters?.length === 1 &&
      x.function.parameters[0].type.toLowerCase() === "constant" &&
      x.function.parameters[0].value === "1"
  );
  if (
    upper(m.fact_table) !== upper(table) ||
    m.model_type !== "BATCH" ||
    m.join_tables.length ||
    m.partition_desc?.partition_date_column ||
    m.multi_partition_desc?.columns?.length ||
    m.filter_condition?.trim() ||
    JSON.stringify(actual) !== JSON.stringify(expected) ||
    !count
  ) {
    throw new ToolError("UNSUPPORTED_SEMANTIC", "KE 模型的事实表、维度、分区或计数口径与建模 SQL 不一致。");
  }
  return {
    dimensions: m.all_named_columns.filter((c) => c.status === "DIMENSION").map((c) => c.id),
    count: count.id,
  };
}

async function checkProjectMode(project: string, signal: AbortSignal) {
  const config = z
    .object({ semi_automatic_mode: z.boolean() })
    .parse(
      await keGet(
        "/api/projects/" + encodeURIComponent(project) + "/project_config",
        new URLSearchParams(),
        "v4",
        signal
      )
    );
  if (!config.semi_automatic_mode) throw new ToolError("UNSUPPORTED_SEMANTIC", "SQL 建模要求半自动项目。");
}

async function tablePlan(input: Input, store: OperationStore, signal: AbortSignal) {
  let table = await lookupTable(input, signal);
  const ref = input.tableRef;
  if (!table) {
    const raw = ref.database + "." + ref.table;
    const expected = upper((ref.sourceId ? ref.sourceId + "_" : "") + raw);
    await store.send("load", ref, async () => {
      const data = z
        .object({ loaded: z.array(nonblank), failed: z.array(nonblank) })
        .parse(
          await keWrite(
            "POST",
            "/api/tables",
            { project: input.project, tables: [raw], source_id: ref.sourceId, need_sampling: false },
            "v4",
            signal
          )
        );
      if (data.failed.length) throw new ToolError("UPSTREAM_ERROR", "KE 报告目标表加载失败。", 422);
      if (!data.loaded.some((v) => upper(v) === expected || upper(v) === upper(raw))) throw Error();
      return expected;
    });
    store.read("load");
    table = await lookupTable(input, signal);
    if (!table) unknownSubmission(input.requestId, [], "load");
  }
  if (store.read("load")?.state === "SENDING") store.confirm("load", table.identity);
  const eligible = table.columns.filter(
    (c) =>
      !c.cc_expr &&
      /^(?:(?:var)?char|string|boolean|tinyint|smallint|int|integer|bigint|float|double|real|decimal|numeric|date|timestamp|datetime)(?:\(.*\))?$/i.test(
        c.datatype
      )
  );
  const dims =
    input.dimensionColumns === undefined
      ? eligible.map((c) => c.name)
      : input.dimensionColumns.map((name) => {
          const cols = eligible.filter((c) => upper(c.name) === upper(name));
          if (cols.length !== 1)
            throw new ToolError("INVALID_ARGUMENT", "指定的维度列不可见、不是可建维度的标量列或不唯一。");
          return cols[0].name;
        });
  if (new Set(dims.map(upper)).size !== dims.length) throw new ToolError("INVALID_ARGUMENT", "维度列重复。");
  const columns = dims.map(identifier);
  const sql =
    "SELECT " +
    [...columns, "COUNT(1)"].join(", ") +
    " FROM " +
    identifier(table.database) +
    "." +
    identifier(table.name) +
    (columns.length ? " GROUP BY " + columns.join(", ") : "");
  const c = await suggest(input.project, [sql], signal);
  const fields = verifyShape(c, table.identity, dims);
  const coversSql = c.index_plan.indexes.some((index) =>
    index.layouts.some(
      (layout) =>
        fields.dimensions.every((id) => layout.col_order.includes(id)) &&
        (BigInt(layout.id) >= 20_000_000_000n || layout.col_order.includes(fields.count))
    )
  );
  if (!coversSql) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 建议未包含匹配 SQL 的索引计划。");
  return { candidate: c, uuid: c.uuid, tableIdentity: table.identity, dimensions: dims };
}

async function suggest(project: string, sqls: string[], signal: AbortSignal) {
  const rec = z
    .object({ new_models: z.array(z.unknown()), reused_models: z.array(z.unknown()).optional() })
    .parse(
      await keWrite(
        "POST",
        "/api/models/suggest_model",
        { project, sqls, reuse_existed_model: false },
        "v4",
        signal
      )
    );
  if (rec.new_models.length !== 1 || rec.reused_models?.length)
    throw new ToolError("UNSUPPORTED_SEMANTIC", "这些 SQL 未生成唯一的新模型建议。");
  const c = candidate.parse(rec.new_models[0]);
  if (c.project && upper(c.project) !== upper(project))
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 建议中的项目与请求不符。");
  if (c.index_plan.uuid !== c.uuid || !c.index_plan.indexes.some(index => index.layouts.length))
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 建议缺少对应模型的索引布局。");
  const covered = new Set(c.rec_items.filter(r => !r.discarded).flatMap(r => r.sqls));
  if (sqls.some(sql => !covered.has(sql)))
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 的新模型建议未覆盖全部建模 SQL。");
  return c;
}

async function newPlan(input: Create, store: OperationStore, signal: AbortSignal) {
  await checkProjectMode(input.project, signal);
  if ("tableRef" in input) return tablePlan(input, store, signal);
  const c = await suggest(input.project, input.sqls, signal);
  return { candidate: c, uuid: c.uuid, ...sqlModelShape(c) };
}

async function saveCandidate(input: Create, store: OperationStore, signal: AbortSignal) {
  if (await findModel(input, signal)) throw new ToolError("MODEL_CONFLICT", "模型 Alias 已被使用。");
  const { candidate, ...plan } = await newPlan(input, store, signal);
  if (store.read("save")) return;
  // 保存建议的接口也可更新现存 UUID，因此同时检查目标 Alias 和候选 UUID。
  if (await findModel(input, signal)) throw new ToolError("MODEL_CONFLICT", "模型 Alias 已被使用。");
  for await (const rows of kePages(
    "/api/models",
    { project: input.project, model_id: plan.uuid, lite: "true" },
    "v4",
    signal
  )) {
    if (rows.length) throw new ToolError("MODEL_CONFLICT", "KE 建议中的模型标识已被使用。");
  }
  await store.send("save", plan, async () => {
    const result = await keWrite(
      "POST",
      "/api/models/model_recommendation",
      {
        project: input.project,
        new_models: [{ ...candidate, alias: input.modelAlias, with_base_index: true }],
        reused_models: [],
        with_segment: false,
        with_model_online: false,
      },
      "v4",
      signal
    );
    if (result !== "") throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 保存建议返回了非预期应答。");
    return plan.uuid;
  });
}

export async function ensureCreated(input: Create, store: OperationStore, signal: AbortSignal) {
  if (!store.read("save")) {
    try {
      await saveCandidate(input, store, signal);
    } catch (error) {
      // 并发调用可能在准备建议期间保存了模型。后续只使用持久化的获胜候选。
      if (!store.read("save")) throw error;
    }
  }
  const step = store.read("save");
  if (!step) unknownSubmission(input.requestId, [], "save");
  const plan = savedPlan.parse(JSON.parse(step.payload));
  const match = await findModel(input, signal);
  if (!match) {
    if ("sqls" in input ? step.state === "SENDING" : !store.read("segments"))
      unknownSubmission(input.requestId, [], "save");
    throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
  }
  if (step.state === "SENDING" && match.uuid !== plan.uuid) unknownSubmission(input.requestId, [], "save");
  checkIdentity(plan.uuid, match.uuid);
  try {
    if ("dimensions" in plan) verifyShape(match.raw, plan.tableIdentity, plan.dimensions);
    else if (sqlModelShape(match.raw).shapeDigest !== plan.shapeDigest)
      throw new ToolError("MODEL_CONFLICT", "模型的事实表、关联、维度或度量与保存的 SQL 建议不符。");
  } catch (error) {
    if (step.state === "SENDING") unknownSubmission(input.requestId, [], "save");
    throw error;
  }
  const indexes = z
    .object({ has_base_agg_index: z.boolean(), has_base_table_index: z.boolean() })
    .parse(match.raw);
  if (!indexes.has_base_agg_index && !indexes.has_base_table_index) unknownSubmission(input.requestId, [], "save");
  if (step.state === "SENDING") store.confirm("save", plan.uuid);
  return { match, tableIdentity: plan.tableIdentity };
}
