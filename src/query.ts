import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { fieldId, keModelId, model, nonblank, readResult, ToolError } from "./tools.js";

import { keGet, keWrite, missingIndex } from "./ke-client.js";
import { resolveModel } from "./model-reader.js";
import { dimensionsOf, measuresOf } from "./model-fields.js";
import { identifier, literal } from "./sql.js";
import { boundedSelect } from "./source-sql.js";

const scalar = z.union([z.string(), z.number(), z.boolean()]);
const filter = z.discriminatedUnion("op", [
  z.strictObject({ dimensionId: fieldId, op: z.enum(["eq", "ne", "gt", "gte", "lt", "lte"]), value: scalar }),
  z.strictObject({ dimensionId: fieldId, op: z.literal("in"), values: z.array(scalar).min(1) }),
  z.strictObject({ dimensionId: fieldId, op: z.enum(["isNull", "isNotNull"]) }),
]);

const inputSchema = z.strictObject({
  ...model,
  measureIds: z.array(fieldId).min(1),
  dimensionIds: z.array(fieldId).optional(),
  filters: z.array(filter).optional(),
  limit: z.int().min(1).max(1000).default(100),
});
const outputSchema = z.object({
  queryId: nonblank,
  columns: z.array(z.object({ name: z.string(), dataType: z.string() })),
  rows: z.array(z.array(z.string().nullable())),
  returnedRows: z.int().nonnegative(),
  truncated: z.boolean().nullable(),
  durationMs: z.number().nonnegative(),
  engineType: z.enum(["NATIVE", "CONSTANTS"]),
  matchedModelId: keModelId.nullable(),
});
export const sourceQueryInput = z.strictObject({
  project: nonblank, sql: nonblank.max(65536), limit: inputSchema.shape.limit,
});
const sourceQueryOutput = outputSchema.omit({ matchedModelId: true }).extend({ engineType: nonblank, pushDown: z.boolean() });

type Query = z.output<typeof inputSchema>;
const opSql = { eq: "=", ne: "<>", gt: ">", gte: ">=", lt: "<", lte: "<=" };

function requireField<T extends { id: number; queryable: boolean; reason?: string }>(fields: T[], id: number) {
  const matches = fields.filter((f) => f.id === id);
  if (!matches.length) throw new ToolError("INVALID_ARGUMENT", "指定的字段 ID 不可用。");
  if (matches.length !== 1) throw new ToolError("INCOMPATIBLE_RESPONSE", "模型字段 ID 不唯一。");
  const field = matches[0];
  if (!field.queryable) throw new ToolError("UNSUPPORTED_SEMANTIC", field.reason ?? "字段不支持查询。");
  return field;
}

function buildSql(input: Query, match: Awaited<ReturnType<typeof resolveModel>>, flat: string) {
  const dims = dimensionsOf(match.raw);
  const measures = measuresOf(match.raw);
  const dim = (id: number) => requireField(dims, id);
  const column = (id: number) => {
    const d = dim(id);
    return identifier((d.tableAlias + "_" + d.column).toUpperCase());
  };
  const groups = (input.dimensionIds ?? []).map(column);
  const select = groups.map((col, i) => col + ' AS "d_' + input.dimensionIds![i] + '"');
  // 对外列名用字段名称，顺序与 SELECT 一致：维度在前，度量在后。
  const names = (input.dimensionIds ?? []).map((id) => dim(id).name);
  for (const id of input.measureIds) {
    const m = requireField(measures, id);
    names.push(m.name);
    const p = m.parameters[0];
    const dot = p.value.lastIndexOf(".");
    const col =
      p.type.toLowerCase() === "constant"
        ? "1"
        : identifier((p.value.slice(0, dot) + "_" + p.value.slice(dot + 1)).toUpperCase());
    const expr = m.expression.toUpperCase();
    select.push(
      (expr === "COUNT_DISTINCT" ? "COUNT(DISTINCT " + col + ")" : expr + "(" + col + ")") + ' AS "m_' + id + '"'
    );
  }
  const where = (input.filters ?? []).map((f) => {
    const col = column(f.dimensionId),
      type = dim(f.dimensionId).dataType;
    if ("values" in f) return col + " IN (" + f.values.map((v) => literal(v, type)).join(", ") + ")";
    if ("value" in f) return col + " " + opSql[f.op] + " " + literal(f.value, type);
    return col + (f.op === "isNull" ? " IS NULL" : " IS NOT NULL");
  });
  if (/[\r\n(),*/\u0000]/.test(match.alias))
    throw new ToolError("UNSUPPORTED_SEMANTIC", "模型 Alias 无法用于 KE 查询提示。");
  if (!/^\s*select\b/i.test(flat)) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 未返回模型宽表 SELECT。");
  const sql = [
    "SELECT /*+ MODEL_PRIORITY(" + match.alias + ") */ " + select.join(", "),
    "FROM (\n" + flat.trim().replace(/;$/, "") + '\n) AS "ke_model"',
    where.length && "WHERE " + where.join(" AND "),
    groups.length && "GROUP BY " + groups.join(", "),
    groups.length && "ORDER BY " + groups.join(", "),
    "LIMIT " + (input.limit + 1),
  ]
    .filter(Boolean)
    .join("\n");
  return { sql, names };
}

const outcome = z.object({
  queryId: z.string().nullish(),
  isException: z.boolean(),
  exceptionMessage: z.string().nullish(),
  partial: z.boolean().optional(),
  isPartial: z.boolean().optional(),
  is_timeout: z.boolean().optional(),
  is_refused: z.boolean().optional(),
  is_stop_by_user: z.boolean().optional(),
  is_prepare: z.boolean().optional(),
  is_explain: z.boolean().optional(),
  vacant: z.boolean().optional(),
  error_code: z.string().nullish(),
  truncated: z.boolean().nullish(),
});
const provenance = z.object({
  pushDown: z.boolean(),
  engineType: z.enum(["NATIVE", "CONSTANTS"]),
  realizations: z.array(z.object({ modelId: keModelId })).nullable(),
});
const resultRows = z.object({
  columnMetas: z.array(z.object({ columnTypeName: nonblank })),
  results: z.array(z.array(z.string().nullable())),
  duration: z.number().nonnegative(),
  resultRowCount: z.int().nonnegative().optional(),
});

function completedQuery(raw: unknown) {
  const o = outcome.parse(raw);
  const diagnostics: Record<string, string> = {};
  if (o.queryId?.trim()) diagnostics.queryId = o.queryId;
  if (o.error_code && /^(?:KE-\d{9}|\d{3})$/.test(o.error_code)) diagnostics.upstreamCode = o.error_code;
  if (
    o.isException ||
    o.partial ||
    o.isPartial ||
    o.is_timeout ||
    o.is_refused ||
    o.is_stop_by_user ||
    o.is_prepare ||
    o.is_explain ||
    o.vacant
  ) {
    const noIndex = o.isException && missingIndex(o.exceptionMessage, o.error_code);
    throw new ToolError(
      noIndex ? "NO_MATCHING_INDEX" : "UPSTREAM_ERROR",
      noIndex ? "KE 未找到匹配索引。" : "KE 未完成完整查询。",
      undefined,
      diagnostics
    );
  }
  const queryId = nonblank.parse(o.queryId);
  return { queryId, diagnostics, truncated: o.truncated };
}

function rowPage(data: z.output<typeof resultRows>, count: number, limit: number, upstreamTruncated: boolean | null | undefined, queryId: string) {
  if (data.results.some(row => row.length !== count))
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回的行宽与列数不符。", undefined, { queryId });
  const rows = data.results.slice(0, limit);
  const upstreamCut = upstreamTruncated === true || (data.resultRowCount ?? 0) > data.results.length;
  return { rows, returnedRows: rows.length, truncated: data.results.length > limit ? true : upstreamCut ? null : false, durationMs: data.duration };
}

async function execute(input: Query, signal: AbortSignal) {
  for (const ids of [input.measureIds, input.dimensionIds ?? []]) {
    if (new Set(ids).size !== ids.length) throw new ToolError("INVALID_ARGUMENT", "选择的字段 ID 重复。");
  }
  const model = await resolveModel(input, signal, false);
  const flat = nonblank.parse(
    await keGet("/api/models/" + model.uuid + "/sql", new URLSearchParams({ project: model.project }), "v4", signal)
  );
  const { sql, names } = buildSql(input, model, flat);
  const raw = await keWrite("POST", "/api/query",
    { project: model.project, sql, forced_to_index: true, forcedToPushDown: false }, "public", signal);
  const { queryId, diagnostics, truncated } = completedQuery(raw);
  const pushDown = z.object({ pushDown: z.boolean() }).safeParse(raw);
  if (!pushDown.success)
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 未提供查询来源。", undefined, diagnostics);
  if (pushDown.data.pushDown) throw new ToolError("MODEL_MISMATCH", "查询发生下推。", undefined, diagnostics);
  const source = provenance.safeParse(raw);
  if (!source.success)
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 未提供有效的执行引擎或应答模型。", undefined, diagnostics);
  const p = source.data;
  if (
    (p.engineType === "CONSTANTS" && p.realizations?.length) ||
    (p.engineType === "NATIVE" && !p.realizations?.length)
  ) {
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 执行引擎与应答模型信息不一致。", undefined, diagnostics);
  }
  if (p.realizations?.some((r) => r.modelId !== model.uuid))
    throw new ToolError("MODEL_MISMATCH", "查询命中了其他模型。", undefined, diagnostics);
  const data = resultRows.parse(raw);
  const columns = data.columnMetas.map((c, i) => ({ name: names[i], dataType: c.columnTypeName }));
  if (columns.length !== input.measureIds.length + (input.dimensionIds?.length ?? 0)) {
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回的列数不符。", undefined, diagnostics);
  }
  return {
    queryId,
    columns,
    ...rowPage(data, columns.length, input.limit, truncated, queryId),
    engineType: p.engineType,
    matchedModelId: p.engineType === "NATIVE" ? model.uuid : null,
  };
}

const sourceRows = resultRows.extend({
  columnMetas: z.array(z.object({ label: z.string().nullish(), name: z.string().nullish(), columnTypeName: nonblank })).min(1),
  pushDown: z.boolean(), engineType: nonblank,
  realizations: z.array(z.unknown()).nullish(),
});

async function querySource(input: z.output<typeof sourceQueryInput>, signal: AbortSignal) {
  const sql = boundedSelect(input.sql, input.limit);
  const raw = await keWrite("POST", "/api/query",
    { project: input.project, sql, forced_to_index: false, forcedToPushDown: true }, "public", signal);
  const { queryId, diagnostics, truncated } = completedQuery(raw);
  const result = sourceRows.safeParse(raw);
  if (!result.success) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 源表查询应答缺少有效字段。", undefined, diagnostics);
  const data = result.data;
  const constants = data.engineType === "CONSTANTS" && !data.realizations?.length;
  if ((!data.pushDown && !constants) || data.engineType === "NATIVE" || data.realizations?.length)
    throw new ToolError("INCOMPATIBLE_RESPONSE", "无法确认源表查询的执行来源。", undefined, diagnostics);
  const columns = data.columnMetas.map(col => {
    const name = col.label?.trim() ? col.label : col.name;
    if (!name?.trim()) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回的列缺少名称。", undefined, diagnostics);
    return { name, dataType: col.columnTypeName };
  });
  return { queryId, columns, ...rowPage(data, columns.length, input.limit, truncated, queryId),
    engineType: data.engineType, pushDown: data.pushDown };
}

export function registerQuery(server: McpServer) {
  server.registerTool("query_sql", {
    description: "通过 KE 查询源表明细或聚合，接受单条只读 SELECT（可含 CTE），支持 ORDER BY。默认返回 100 行，最多 1000 行。",
    inputSchema: sourceQueryInput, outputSchema: sourceQueryOutput, annotations: { readOnlyHint: true },
  }, (input, { signal }) => readResult(() => querySource(input, signal)));
  server.registerTool(
    "execute_query",
    {
      description: "按模型 Alias 执行结构化指标查询并核对应答模型。",
      inputSchema,
      outputSchema,
      annotations: { readOnlyHint: true },
    },
    (input, { signal }) => readResult(() => execute(input, signal))
  );
}
