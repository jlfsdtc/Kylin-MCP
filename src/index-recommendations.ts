import { z } from "zod";
import { checkBatchModel, selectTargets } from "./build-segment.js";
import { kePages } from "./catalog-pages.js";
import { checkProjectMode, saveRecommendation, sqlCreateInput, sqlModelShape, suggest } from "./create-model.js";
import { keWrite } from "./ke-client.js";
import { checkIdentity, readSegments, resolveModel } from "./model-reader.js";
import { DefinitiveWriteError, digest, OperationStore, unknownSubmission } from "./operation-store.js";
import { fieldId, keModelId, nonblank, ToolError } from "./tools.js";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const recommendInput = sqlCreateInput.omit({ requestId: true });
export const backfillInput = sqlCreateInput.extend({
  recommendationId: hash,
  segmentIds: z.array(nonblank).min(1).optional(),
});
export type Backfill = z.output<typeof backfillInput>;
type Preview = z.output<typeof recommendInput>;
type Match = Awaited<ReturnType<typeof resolveModel>>;
const definition = z.object({
  type: z.enum(["AGGREGATE", "TABLE"]),
  columns: z.array(z.object({ kind: z.enum(["column", "measure"]), name: nonblank })).min(1),
  shardBy: z.array(nonblank), sortBy: z.array(nonblank), storageType: z.int(),
});
export const recommendOutput = z.object({
  modelAlias: nonblank, modelId: keModelId, recommendationId: hash, indexes: z.array(definition).min(1),
  newDimensions: z.array(nonblank), newMeasures: z.array(nonblank), newComputedColumns: z.array(nonblank),
});
const indexId = z.union([z.int().positive(), z.string().regex(/^[1-9]\d{0,18}$/)]).transform(String)
  .refine(s => BigInt(s) <= 9223372036854775807n);
const indexType = (id: string) => BigInt(id) >= 20_000_000_000n ? "TABLE" : "AGGREGATE";
const layout = z.object({
  col_order: z.array(fieldId).min(1), shard_by_columns: z.array(fieldId).default([]),
  sort_by_columns: z.array(fieldId).default([]), storage_type: z.int().default(20),
  layout_override_indexes: z.record(z.string(), z.unknown()).optional(),
});
const fields = z.object({
  all_named_columns: z.array(z.object({ id: fieldId, column: nonblank, status: z.string().optional() })),
  all_measures: z.array(z.object({ id: fieldId, name: nonblank, tomb: z.boolean().optional(), type: z.string().optional() })),
  computed_columns: z.array(z.object({ tableIdentity: nonblank, columnName: nonblank })).nullish(),
});
const indexRow = z.object({
  id: indexId, model: keModelId, project: nonblank, status: z.enum(["ONLINE", "NO_BUILD", "BUILDING", "LOCKED"]),
  col_order: z.array(z.object({ key: nonblank, value: z.enum(["column", "measure"]) })).min(1),
  shard_by_columns: z.array(nonblank), sort_by_columns: z.array(nonblank), storage_type: z.int(),
});

async function readIndexes(match: Match, signal: AbortSignal, segmentId?: string, ids?: string[]) {
  const params = { project: match.project, model: match.uuid, ...(segmentId && { segment_id: segmentId }),
    ...(ids && { ids: ids.join(",") }) };
  const rows = [];
  const seen = new Set<string>();
  for await (const page of kePages("/api/index_plans/index", params, "v4", signal)) {
    for (const raw of page) {
      const row = indexRow.parse(raw);
      if (row.model !== match.uuid || row.project.toUpperCase() !== match.project.toUpperCase() || seen.has(row.id))
        throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 索引目录的模型、项目或索引 ID 不一致。");
      seen.add(row.id);
      const signature = digest({
        type: indexType(row.id), columns: row.col_order.map(c => ({ kind: c.value, name: c.key })),
        shardBy: row.shard_by_columns, sortBy: row.sort_by_columns, storageType: row.storage_type,
      });
      rows.push({ id: row.id, status: row.status, signature });
    }
  }
  return rows;
}

async function recommendation(input: Preview, match: Match, signal: AbortSignal) {
  checkBatchModel(match);
  await checkProjectMode(input.project, signal);
  const c = await suggest(input.project, input.sqls, signal, match);
  const before = sqlModelShape(match.raw), after = sqlModelShape(c);
  if (before.sourceDigest !== after.sourceDigest)
    throw new ToolError("UNSUPPORTED_SEMANTIC", "索引建议不能更改事实表、关联、过滤条件或分区。");
  const original = fields.parse(match.raw);
  const { all_named_columns, all_measures, computed_columns } = fields.parse(c);
  const existingDims = new Set(original.all_named_columns.filter(d => d.status === "DIMENSION").map(d => d.id));
  const existingMeasures = new Set(original.all_measures.filter(m => !m.tomb).map(m => m.id));
  const existingCCs = new Set(original.computed_columns?.map(cc => cc.tableIdentity + "." + cc.columnName));
  const newDimensions: string[] = [], newMeasures: string[] = [];
  const newComputedColumns = (computed_columns ?? []).map(cc => cc.tableIdentity + "." + cc.columnName)
    .filter(name => !existingCCs.has(name));
  const names = new Map<number, { kind: "column" | "measure"; name: string }>();
  for (const col of all_named_columns) {
    if (col.status === "TOMB") continue;
    if (col.status === "DIMENSION" && !existingDims.has(col.id)) newDimensions.push(col.column);
    names.set(col.id, { kind: "column", name: col.column });
  }
  for (const m of all_measures) {
    if (m.tomb || m.type === "INTERNAL") continue;
    if (!existingMeasures.has(m.id)) newMeasures.push(m.name);
    names.set(m.id, { kind: "measure", name: m.name });
  }
  function field(id: number) {
    const item = names.get(id);
    if (!item) throw new ToolError("INCOMPATIBLE_RESPONSE", "推荐布局引用了无效字段。");
    return item;
  }
  const layouts = c.index_plan.indexes.flatMap(i => i.layouts);
  const indexes = c.rec_items.map(item => {
    const id = indexId.parse(item.index_id);
    const matches = layouts.filter(l => String(l.id) === id);
    if (matches.length !== 1 || !item.sqls.length || item.sqls.some(sql => !input.sqls.includes(sql)))
      throw new ToolError("INCOMPATIBLE_RESPONSE", "推荐项与索引布局或输入 SQL 不匹配。");
    const l = layout.parse(matches[0]);
    if (Object.keys(l.layout_override_indexes ?? {}).length)
      throw new ToolError("UNSUPPORTED_SEMANTIC", "无法复核带列级覆盖设置的索引。");
    return {
      type: indexType(id), columns: l.col_order.map(field),
      shardBy: l.shard_by_columns.map(i => field(i).name), sortBy: l.sort_by_columns.map(i => field(i).name),
      storageType: l.storage_type,
    };
  });
  // KE 保存时可重新分配布局 ID，按列顺序、分片、排序和存储类型核对实际布局。
  const signatures = indexes.map(digest);
  if (new Set(signatures).size !== signatures.length)
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回了重复的索引建议。");
  const existing = await readIndexes(match, signal);
  if (existing.some(row => signatures.includes(row.signature)))
    throw new ToolError("MODEL_CONFLICT", "推荐布局已经存在，请重新核对模型索引。");
  const latest = await resolveModel(input, signal);
  checkIdentity(match.uuid, latest.uuid);
  checkBatchModel(latest);
  if (digest(sqlModelShape(latest.raw)) !== digest(before))
    throw new ToolError("MODEL_CONFLICT", "生成索引建议期间模型定义已改变。");
  const recommendationId = digest([match.project, match.uuid, input.sqls, before, after,
    newDimensions, newMeasures, newComputedColumns, [...signatures].sort()]);
  return {
    candidate: c, shapeDigest: digest(after), signatures,
    preview: { modelId: match.uuid, modelAlias: match.alias, recommendationId, indexes, newDimensions, newMeasures, newComputedColumns },
  };
}

export async function previewIndexes(input: Preview, signal: AbortSignal) {
  return (await recommendation(input, await resolveModel(input, signal), signal)).preview;
}

const saved = z.object({
  uuid: keModelId, signatures: z.array(hash).min(1), shapeDigest: hash,
  targets: z.array(z.object({ oldId: nonblank, start: nonblank, end: nonblank })).min(1),
});

export async function ensureIndexes(input: Backfill, match: Match, store: OperationStore, signal: AbortSignal) {
  checkBatchModel(match);
  if (!store.read("save")) {
    try {
      const targets = selectTargets(input.segmentIds, (await readSegments(match, signal)).segments, true);
      const { candidate, shapeDigest, signatures, preview } = await recommendation(input, match, signal);
      if (input.recommendationId !== preview.recommendationId)
        throw new ToolError("MODEL_CONFLICT", "模型、SQL 或索引建议已改变，请重新获取推荐。");
      await store.send("save", { uuid: match.uuid, targets, shapeDigest, signatures }, async () => {
        await saveRecommendation(input.project, { new_models: [], reused_models: [candidate] }, signal);
        return match.uuid;
      });
    } catch (error) {
      if (!store.read("save")) throw error;
    }
  }
  const step = store.read("save")!;
  const plan = saved.parse(JSON.parse(step.payload));
  const latest = await resolveModel(input, signal);
  checkIdentity(plan.uuid, latest.uuid);
  checkBatchModel(latest);
  const rows = await readIndexes(latest, signal);
  const indexes = plan.signatures.map(sig => rows.filter(r => r.signature === sig && r.status !== "LOCKED"));
  if (digest(sqlModelShape(latest.raw)) !== plan.shapeDigest || indexes.some(items => items.length !== 1))
    unknownSubmission(input.requestId, [], "save");
  if (step.state === "SENDING") store.confirm("save", plan.uuid);
  const ids = plan.targets.map(t => t.oldId);
  const targets = selectTargets(ids, (await readSegments(latest, signal)).segments, true);
  const indexIds = indexes.map(([row]) => row.id);
  if (digest(targets) !== digest(plan.targets))
    throw new ToolError("MODEL_CONFLICT", "补数前分段范围已改变。");
  if (indexes.some(([row]) => row.status !== "NO_BUILD")) {
    for (const id of ids) {
      if (!await checkSegmentIndexes(latest, id, indexIds, plan.signatures, "NO_BUILD", signal))
        throw new ToolError("MODEL_CONFLICT", "推荐索引在目标段已构建、正在构建或已改变。");
    }
  }
  const confirmed = await resolveModel(input, signal);
  checkIdentity(plan.uuid, confirmed.uuid);
  checkBatchModel(confirmed);
  if (digest(sqlModelShape(confirmed.raw)) !== plan.shapeDigest)
    throw new ToolError("MODEL_CONFLICT", "补数前模型定义已改变。");
  return { targets, indexIds, signatures: plan.signatures };
}

export async function submitIndexes(input: Backfill, uuid: string, segmentIds: string[], indexIds: string[],
  store: OperationStore, signal: AbortSignal) {
  const result = await keWrite("POST", "/api/models/" + uuid + "/model_segments/indexes", {
    project: input.project, segment_ids: segmentIds, index_ids: indexIds, parallel_build_by_segment: true, tag: input.requestId,
  }, "v4", signal);
  const { jobs, failed_segments } = z.object({
    jobs: z.array(z.object({ job_id: nonblank, job_name: z.literal("INDEX_BUILD") })),
    failed_segments: z.array(z.object({ id: nonblank })).default([]),
  }).parse(result);
  const jobIds = jobs.map(j => j.job_id);
  const failed = failed_segments.map(s => s.id);
  if (new Set(jobIds).size !== jobIds.length || new Set(failed).size !== failed.length ||
      failed.some(id => !segmentIds.includes(id)) || jobIds.length + failed.length > segmentIds.length)
    unknownSubmission(input.requestId);
  if (jobIds.length + failed.length < segmentIds.length) {
    store.recordJobHints(jobIds);
    unknownSubmission(input.requestId, jobIds);
  }
  if (failed.length)
    throw new DefinitiveWriteError("UPSTREAM_ERROR", "KE 拒绝了部分或全部分段的索引补数。", undefined,
      { requestId: input.requestId, step: "segments", indexIds, jobIds, failedSegmentIds: failed });
  return jobIds;
}

export async function checkSegmentIndexes(match: Match, segmentId: string, ids: string[], signatures: string[],
  status: "NO_BUILD" | "ONLINE", signal: AbortSignal) {
  const rows = await readIndexes(match, signal, segmentId, ids);
  return ids.every((id, i) => rows.some(r => r.id === id && r.signature === signatures[i] && r.status === status));
}
