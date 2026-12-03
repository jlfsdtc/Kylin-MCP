import { z } from "zod";
import { slicePage } from "./catalog-pages.js";
import { checkIdentity, resolveModel, roleTable } from "./model-reader.js";
import { fieldId, model, nonblank, pagination, ToolError } from "./tools.js";

export const measureInput = z.strictObject({ ...model, measureId: fieldId.optional(), ...pagination });
export const dimensionInput = z.strictObject({ ...model, dimensionId: fieldId.optional(), ...pagination });
const field = {
  id: fieldId, name: z.string(), description: z.string().nullable(), comment: z.string().nullable(),
  queryable: z.boolean(), reason: z.string().optional(),
};
const parameter = z.object({ type: nonblank, value: z.string() });
export const measureItem = z.object({ ...field, expression: nonblank, parameters: z.array(parameter), returnType: nonblank });
export const dimensionItem = z.object({ ...field, tableAlias: nonblank, column: nonblank, dataType: nonblank, derived: z.boolean() });

const namedColumn = z.object({ id: fieldId, column: nonblank, status: z.enum(["EXIST", "DIMENSION", "TOMB"]).optional() });
const physicalColumn = z.object({ name: nonblank, datatype: nonblank.nullish(), is_computed_column: z.boolean() });
const columnData = z.object({
  fact_table: nonblank, join_tables: z.array(roleTable),
  all_named_columns: z.array(namedColumn),
  simplified_tables: z.array(z.object({ table: nonblank, columns: z.array(physicalColumn) })),
});
const annotations = { id: fieldId, name: z.string(), comment: z.string().nullish(), description: z.string().nullish() };
const dimensionData = z.object({ simplified_dimensions: z.array(z.object({
  ...annotations, column: nonblank, type: z.string().nullish(), status: z.string().optional(),
})) });
const measureData = z.object({
  all_measures: z.array(z.object({ id: fieldId, type: z.string().optional(), tomb: z.boolean().optional(),
    internal_ids: z.array(fieldId).nullish() })),
  simplified_measures: z.array(z.object({
    ...annotations, expression: nonblank, parameter_value: z.array(parameter), return_type: nonblank,
  })),
});

function splitColumn(ref: string) {
  const dot = ref.lastIndexOf(".");
  if (dot <= 0 || dot === ref.length - 1) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 模型列缺少角色名或列名。");
  return { tableAlias: ref.slice(0, dot), column: ref.slice(dot + 1) };
}

function columnIndex(raw: unknown) {
  const data = columnData.parse(raw);
  const roleTables = new Map(data.join_tables.map(j => [j.alias.toUpperCase(), j.table.toUpperCase()]));
  // KE 用事实表物理短名构造 root TableRef（NDataModel.initTableAlias）。
  roleTables.set(data.fact_table.split(".").at(-1)!.toUpperCase(), data.fact_table.toUpperCase());
  const physical = new Map<string, z.output<typeof physicalColumn>>();
  for (const table of data.simplified_tables) {
    for (const col of table.columns) physical.set((table.table + "." + col.name).toUpperCase(), col);
  }
  const byName = new Map<string, z.output<typeof physicalColumn> | undefined>();
  const aliases = new Map<string, number>();
  const deleted = new Set<number>();
  for (const col of data.all_named_columns) {
    if (col.status === "TOMB") { deleted.add(col.id); continue; }
    const { tableAlias, column } = splitColumn(col.column.toUpperCase());
    const physicalColumn = physical.get(roleTables.get(tableAlias) + "." + column);
    byName.set(col.column.toUpperCase(), physicalColumn);
    if (physicalColumn && !physicalColumn.is_computed_column) {
      const projection = tableAlias + "_" + column;
      aliases.set(projection, (aliases.get(projection) ?? 0) + 1);
    }
  }
  function resolve(ref: string) {
    const { tableAlias, column } = splitColumn(ref);
    const col = byName.get(ref.toUpperCase());
    let reason: string | undefined;
    if (!col) reason = "模型宽表中缺少此普通列。";
    else if (col.is_computed_column) reason = "首版查询不支持计算列。";
    else if (aliases.get((tableAlias + "_" + column).toUpperCase()) !== 1) reason = "模型宽表投影别名冲突。";
    return { tableAlias, column, dataType: col?.datatype, reason };
  }
  return { deleted, resolve, hasNormalizedJoin: data.join_tables.some(j => j.flattenable?.toLowerCase() === "normalized") };
}

function commentFields(row: { id: number; name: string; description?: string | null; comment?: string | null }) {
  return { id: row.id, name: row.name, description: row.description ?? null, comment: row.comment ?? null };
}

function fieldPage<T extends { id: number }>(rows: T[], id: number | undefined, input: { cursor?: string; pageSize: number },
  scope: (string | number | null)[]) {
  const selected = id === undefined ? rows : rows.filter(row => row.id === id);
  if (id !== undefined && !selected.length) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "字段不存在或当前用户不可见。");
  selected.sort((a, b) => a.id - b.id);
  if (selected.some((row, index) => index > 0 && row.id === selected[index - 1].id)) {
    throw new ToolError("INCOMPATIBLE_RESPONSE", "同一模型内存在重复字段 ID。");
  }
  return slicePage(selected, input, [...scope, id ?? null]);
}

function eligibility(reason?: string) {
  return reason ? { queryable: false, reason } : { queryable: true };
}

export async function measureDetails(input: z.output<typeof measureInput>, signal: AbortSignal) {
  const match = await resolveModel(input, signal);
  return fieldPage(measuresOf(match.raw), input.measureId, input, ["get_measure_details", input.project, match.alias, match.uuid]);
}

export function measuresOf(raw: unknown) {
  const data = measureData.parse(raw);
  const columns = columnIndex(raw);
  const blocked = new Set<number>();
  for (const m of data.all_measures) {
    if (m.tomb || m.type === "INTERNAL") blocked.add(m.id);
    for (const id of m.internal_ids ?? []) blocked.add(id);
  }
  return data.simplified_measures.filter(m => !blocked.has(m.id)).map(m => {
    const expression = m.expression.toUpperCase();
    const params = m.parameter_value;
    const p = params[0];
    let reason: string | undefined;
    if (params.length !== 1 || !p) reason = "首版查询仅支持单参数聚合。";
    else if (expression === "COUNT" && p.type.toLowerCase() === "constant" && p.value === "1") reason = undefined;
    else if (p.type.toLowerCase() !== "column" || !p.value.includes(".")) reason = "无法按原口径映射该聚合参数。";
    else if (["SUM", "COUNT", "MIN", "MAX"].includes(expression) ||
        (expression === "COUNT_DISTINCT" && m.return_type.toLowerCase() === "bitmap")) reason = columns.resolve(p.value).reason;
    else reason = "首版查询不支持该聚合函数或去重口径。";
    return { ...commentFields(m), expression: m.expression, parameters: params, returnType: m.return_type, ...eligibility(reason) };
  });
}

export async function dimensionDetails(input: z.output<typeof dimensionInput>, signal: AbortSignal) {
  const match = await resolveModel(input, signal, false);
  const columns = columnIndex(match.raw);
  let normalIds: Set<number> | undefined;
  if (columns.hasNormalizedJoin) {
    // enrichDerivedDimension 会把派生列也标为 DIMENSION，只能与同一模型的普通维度清单对照。
    const normal = await resolveModel(input, signal, true);
    checkIdentity(match.uuid, normal.uuid);
    normalIds = new Set(dimensionData.parse(normal.raw).simplified_dimensions.map(d => d.id));
  }
  const rows = dimensionsOf(match.raw, normalIds, columns);
  return fieldPage(rows, input.dimensionId, input, ["get_dimension_details", input.project, match.alias, match.uuid]);
}

export function dimensionsOf(raw: unknown, normalIds?: Set<number>, columns = columnIndex(raw)) {
  const data = dimensionData.parse(raw);
  return data.simplified_dimensions.filter(d => d.status !== "TOMB" && !columns.deleted.has(d.id)).map(d => {
    const col = columns.resolve(d.column);
    const type = d.type || col.dataType;
    return { ...commentFields(d), tableAlias: col.tableAlias, column: col.column, dataType: type || "UNKNOWN",
      derived: normalIds !== undefined && !normalIds.has(d.id), ...eligibility(col.reason ?? (!type ? "缺少列类型。" : undefined)) };
  });
}
