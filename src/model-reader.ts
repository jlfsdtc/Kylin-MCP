import { z } from "zod";
import { kePage, kePages, pageNumber, pageResult } from "./catalog-pages.js";
import { keModelId, model, nonblank, pagination, ToolError } from "./tools.js";

const status = z.enum(["ONLINE", "OFFLINE", "WARNING", "BROKEN"]);
const textOrNull = z.string().nullable().default(null);
const names = z.array(nonblank);
export const modelListInput = z.strictObject({ project: nonblank, status: status.default("ONLINE"), ...pagination });
export const modelItem = z.object({ modelId: keModelId, alias: nonblank, modelType: nonblank, status, description: textOrNull });
export const detailInput = z.strictObject({ ...model, includeJobs: z.boolean().default(false) });
type Lookup = Pick<z.output<typeof detailInput>, "project" | "modelAlias">;

const header = z.object({ uuid: keModelId, alias: nonblank, project: nonblank, model_type: nonblank, status, description: textOrNull });
const visible = z.object({ visible: z.boolean() });
const sameName = (a: string, b: string) => a.toUpperCase() === b.toUpperCase();

function visibleHeader(raw: unknown, project: string) {
  if (!visible.parse(raw).visible) return;
  const item = header.parse(raw);
  if (!sameName(item.project, project)) throw new ToolError("INCOMPATIBLE_RESPONSE", "模型项目与请求不一致。");
  return item;
}

export async function listModels(input: z.output<typeof modelListInput>, signal: AbortSignal) {
  const scope = ["list_models", input.project, input.status];
  const page = pageNumber(input, scope);
  const data = await kePage("/api/models", { project: input.project, status: input.status, lite: "true" },
    "v4", page, input.pageSize, signal);
  const items = [];
  for (const raw of data.value) {
    const row = visibleHeader(raw, input.project);
    if (row && row.status === input.status) {
      items.push({ modelId: row.uuid, alias: row.alias, modelType: row.model_type, status: row.status, description: row.description });
    }
  }
  return pageResult(items, data.total_size, page, input.pageSize, scope);
}

export async function resolveModel(input: Lookup, signal: AbortSignal, normalOnly = true) {
  const match = await findModel(input, signal, normalOnly, false);
  if (!match) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
  return match;
}

export async function findModel(input: Lookup, signal: AbortSignal, normalOnly = true, creating = true) {
  const params = { project: input.project, model_name: input.modelAlias, exact: "true", lite: "false", only_normal_dim: String(normalOnly) };
  let match;
  try {
    for await (const rows of kePages("/api/models", params, "v4", signal)) {
      for (const raw of rows) {
        if (creating && !visible.parse(raw).visible) {
          const alias = z.object({ alias: z.string().optional() }).parse(raw).alias;
          if (!alias || sameName(alias, input.modelAlias)) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
          continue;
        }
        const row = visibleHeader(raw, input.project);
        if (!row || !sameName(row.alias, input.modelAlias)) continue;
        if (match) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回了多个可见的同名模型。");
        match = { ...row, raw };
      }
    }
  } catch (error) {
    if (!(error instanceof ToolError && error.httpStatus === 403)) throw error;
    throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
  }
  return match;
}

export function checkIdentity(first: string, current: string) {
  if (first !== current) throw new ToolError("MODEL_CONFLICT", "读取期间 Alias 对应的模型发生变化，请重新查询。");
}

export const roleTable = z.object({ table: nonblank, alias: nonblank, flattenable: z.string().nullish() });
const nonEqui = z.object({ foreign_key: nonblank, primary_key: nonblank, op: nonblank });
export const joinTable = roleTable.extend({ join: z.object({
  type: nonblank, foreign_key: names, primary_key: names, simplified_non_equi_join_conditions: z.array(nonEqui).nullish(),
  non_equi_join_condition: z.object({ expr: z.string().nullish() }).nullish(),
}) });
const partition = z.object({ partition_date_column: z.string().nullish(), partition_date_format: z.string().nullish(),
  partition_type: z.string().nullish() });
const details = z.object({ fact_table: nonblank, join_tables: z.array(joinTable), partition_desc: partition.nullish(),
  multi_partition_desc: z.object({ columns: names.nullish() }).nullish() });

const boundary = z.union([z.int(), z.string().regex(/^-?\d+$/)]).transform(String);
const range = z.union([
  z.object({ date_range_start: boundary, date_range_end: boundary })
    .transform(r => ({ start: r.date_range_start, end: r.date_range_end })),
  z.object({ source_offset_start: boundary, source_offset_end: boundary })
    .transform(r => ({ start: r.source_offset_start, end: r.source_offset_end })),
]);
const segment = z.object({ id: nonblank, name: z.string().nullish(), model_uuid: keModelId.nullish(),
  status: nonblank, status_to_display: nonblank.nullish(), index_count: z.int().nonnegative().optional(), index_count_total: z.int().nonnegative().optional(),
  segRange: range.nullish() });
const segmentItem = z.object({ id: nonblank, name: textOrNull, status: nonblank, statusToDisplay: textOrNull,
  range: z.object({ start: z.string(), end: z.string() }).nullable() });
const jobItem = z.object({ jobId: nonblank, type: nonblank, status: nonblank, tag: z.uuid().nullable(), targetSegments: names });
const jobScope = z.object({ project: nonblank, target_model: z.string().nullish() });
const job = z.object({ id: nonblank, job_name: nonblank, job_status: nonblank, tag: z.unknown(), target_segments: names.nullish() });
const joinItem = z.object({ table: nonblank, alias: nonblank, type: nonblank, foreignKeys: names, primaryKeys: names,
  nonEquiConditions: z.array(nonEqui), nonEquiExpression: textOrNull });
const partitionItem = z.object({ column: textOrNull, format: textOrNull, type: textOrNull, subpartitionColumns: names });
export const detailOutput = z.object({
  alias: nonblank, description: textOrNull, factTable: nonblank, joins: z.array(joinItem), partition: partitionItem.nullable(),
  status, segments: z.array(segmentItem), jobsStatus: z.enum(["NOT_REQUESTED", "AVAILABLE", "FORBIDDEN", "UNAVAILABLE"]),
  recentJobs: z.array(jobItem).optional(),
});

async function recentJobs(project: string, uuid: string, signal: AbortSignal) {
  const jobs: z.output<typeof jobItem>[] = [];
  const params = { project, time_filter: "1", sort_by: "last_modified", reverse: "true" };
  for await (const rows of kePages("/api/jobs", params, "v4", signal)) {
    for (const raw of rows) {
      const scope = jobScope.parse(raw);
      if (!sameName(scope.project, project) || scope.target_model !== uuid) continue;
      const row = job.parse(raw);
      const tag = z.uuid().safeParse(row.tag);
      jobs.push({ jobId: row.id, type: row.job_name, status: row.job_status, tag: tag.success ? tag.data : null,
        targetSegments: row.target_segments ?? [] });
      if (jobs.length === 10) return jobs;
    }
  }
  return jobs;
}

export async function modelDetails(input: z.output<typeof detailInput>, signal: AbortSignal) {
  const match = await resolveModel(input, signal);
  const data = details.parse(match.raw);
  const { segments, missingParent } = await readSegments(match, signal);
  const joins = data.join_tables.map(({ table, alias, join }) => ({ table, alias, type: join.type,
    foreignKeys: join.foreign_key, primaryKeys: join.primary_key, nonEquiConditions: join.simplified_non_equi_join_conditions ?? [],
    nonEquiExpression: join.non_equi_join_condition?.expr ?? null }));
  const p = data.partition_desc;
  const subpartitionColumns = data.multi_partition_desc?.columns ?? [];
  const output: z.output<typeof detailOutput> = {
    alias: match.alias, description: match.description, status: match.status, factTable: data.fact_table, joins, segments: segments.map(s => segmentItem.parse(s)),
    partition: p?.partition_date_column || subpartitionColumns.length
      ? { column: p?.partition_date_column ?? null, format: p?.partition_date_format ?? null, type: p?.partition_type ?? null, subpartitionColumns } : null,
    jobsStatus: "NOT_REQUESTED",
  };
  if (input.includeJobs) {
    try {
      output.recentJobs = await recentJobs(input.project, match.uuid, signal);
      output.jobsStatus = "AVAILABLE";
    } catch (error) {
      if (!(error instanceof ToolError) || signal.aborted) throw error;
      if (error.code === "PERMISSION_DENIED" && error.httpStatus === 403) output.jobsStatus = "FORBIDDEN";
      else if (error.code === "UPSTREAM_ERROR" && (!error.httpStatus || error.httpStatus === 429 || error.httpStatus >= 500)) output.jobsStatus = "UNAVAILABLE";
      else throw error;
    }
  }
  if (missingParent || !segments.length || input.includeJobs) checkIdentity(match.uuid, (await resolveModel(input, signal)).uuid);
  return output;
}


export async function readSegments(match: Awaited<ReturnType<typeof resolveModel>>, signal: AbortSignal) {
  const segments: (z.output<typeof segmentItem> & { indexCount?: number; indexCountTotal?: number })[] = [];
  let missingParent = false;
  if (match.alias === "." || match.alias === "..") throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回了无效的模型路径。");
  const path = "/api/models/" + encodeURIComponent(match.alias) + "/segments";
  for await (const rows of kePages(path, { project: match.project, start: "0", end: "9223372036854775807" }, "public", signal)) {
    for (const raw of rows) {
      const row = segment.parse(raw);
      if (row.model_uuid) checkIdentity(match.uuid, row.model_uuid);
      else missingParent = true;
      segments.push({ indexCount: row.index_count, indexCountTotal: row.index_count_total, id: row.id, name: row.name ?? null, status: row.status, statusToDisplay: row.status_to_display ?? null,
        range: row.segRange ?? null });
    }
  }
  return { segments, missingParent };
}
