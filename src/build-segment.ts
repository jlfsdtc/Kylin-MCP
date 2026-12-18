import { z } from "zod";
import { keWrite } from "./ke-client.js";
import { checkIdentity, readSegments, resolveModel } from "./model-reader.js";
import { OperationStore, unknownSubmission } from "./operation-store.js";
import { model, nonblank, ToolError } from "./tools.js";

const epochMillis = z.string().regex(/^(0|[1-9]\d{0,18})$/)
  .refine(s => s.length < 19 || s <= "9223372036854775807", "边界超出有符号 64 位整数范围");
export const buildRange = z.strictObject({ start: epochMillis, end: epochMillis });
const requestedPartition = z.strictObject({ column: nonblank, format: nonblank });
export const buildSegmentInput = z.strictObject({
  ...model, ...buildRange.shape, partition: requestedPartition.optional(), requestId: z.uuid(),
}).refine(({ start, end }) => start.length < end.length || (start.length === end.length && start < end),
  "分段起点必须早于终点");
export type SegmentBuild = z.output<typeof buildSegmentInput>;
export const buildPartition = z.object({ column: nonblank, format: z.string().nullable() });
type Partition = z.output<typeof buildPartition>;
type Match = Awaited<ReturnType<typeof resolveModel>>;

type Segments = Awaited<ReturnType<typeof readSegments>>["segments"];

export function selectTargets(segmentIds: string[] | undefined, segments: Segments, backfill = false) {
  const selected = segmentIds
    ? segmentIds.map((id) => {
        const row = segments.find((s) => s.id === id);
        if (!row) throw new ToolError("INVALID_ARGUMENT", "指定分段不属于该模型或已被替换。");
        return row;
      })
    : segments;
  if (!selected.length && backfill) throw new ToolError("NO_BUILDABLE_SEGMENTS", "模型没有可补数的既有分段。");
  if (!selected.length) throw new ToolError("NO_REFRESHABLE_SEGMENTS", "模型没有可刷新的既有分段。");
  const targets = selected.map((s) => {
    if (!s.range || BigInt(s.range.start) >= BigInt(s.range.end))
      throw new ToolError("INCOMPATIBLE_RESPONSE", "无法确认分段范围。");
    if (!["READY", "WARNING"].includes(s.status) || !["ONLINE", "WARNING"].includes(s.statusToDisplay ?? "")) {
      throw new ToolError("MODEL_CONFLICT", "选中的分段存在构建、刷新、合并或不可刷新状态。");
    }
    return { oldId: s.id, ...s.range };
  });
  if (new Set(targets.map(t => t.oldId)).size !== targets.length ||
      new Set(targets.map(t => t.start + ":" + t.end)).size !== targets.length)
    throw new ToolError("MODEL_CONFLICT", "目标分段 ID 或范围不唯一。");
  return targets;
}

export function checkBatchModel(match: Match) {
  const metadata = z.object({
    fusion_id: z.string().nullish(), multi_partition_desc: z.object({ columns: z.array(z.string()).nullish() }).nullish(),
  }).parse(match.raw);
  if (match.model_type !== "BATCH" || metadata.fusion_id || metadata.multi_partition_desc?.columns?.length)
    throw new ToolError("UNSUPPORTED_SEMANTIC", "该分段操作仅支持普通批模型。");
}

function existingPartition(match: Match): Partition | undefined {
  const p = z.object({ partition_desc: z.object({
    partition_date_column: z.string().nullish(), partition_date_format: z.string().nullish(),
  }).nullish() }).parse(match.raw).partition_desc;
  if (p?.partition_date_column) return { column: p.partition_date_column, format: p.partition_date_format ?? null };
}

export function checkBuildPartition(match: Match, expected: Partition) {
  checkBatchModel(match);
  const actual = existingPartition(match);
  if (actual?.column.toUpperCase() !== expected.column.toUpperCase() || actual.format !== expected.format)
    throw new ToolError("MODEL_CONFLICT", "模型的时间分区列或格式与构建目标不符。");
}

export async function ensureBuildPartition(input: SegmentBuild, first: Match, store: OperationStore, signal: AbortSignal) {
  checkBatchModel(first);
  const wanted = input.partition ?? existingPartition(first);
  if (!wanted) throw new ToolError("INVALID_ARGUMENT", "模型尚无时间分区，请提供 partition.column 和 partition.format。");
  let match = await resolveModel(input, signal);
  checkIdentity(first.uuid, match.uuid);
  checkBatchModel(match);
  const step = store.read("partition");
  if (!existingPartition(match)) {
    if (step) unknownSubmission(input.requestId, [], "partition");
    if (!input.partition || existingPartition(first))
      throw new ToolError("MODEL_CONFLICT", "模型原有的时间分区已改变。");
    const { segments } = await readSegments(match, signal);
    match = await resolveModel(input, signal);
    checkIdentity(first.uuid, match.uuid);
    checkBatchModel(match);
    if (!existingPartition(match)) {
      const m = z.object({
        has_segments: z.boolean().optional(), segments: z.array(z.unknown()).nullish(),
        all_named_columns: z.array(z.object({ column: nonblank, status: z.string().optional() })),
      }).parse(match.raw);
      if (segments.length || m.has_segments || m.segments?.length)
        throw new ToolError("MODEL_CONFLICT", "只有无分段模型才能初始化时间分区。");
      const columns = m.all_named_columns.filter(c => c.status !== "TOMB" && c.column.toUpperCase() === wanted.column.toUpperCase());
      if (columns.length !== 1) throw new ToolError("INVALID_ARGUMENT", "指定的分区列在模型中不存在或不唯一。");
      const desc = { partition_date_column: columns[0].column, partition_date_format: wanted.format };
      await store.send("partition", { uuid: match.uuid, ...desc }, async () => {
        const result = await keWrite("PUT", "/api/models/" + match.uuid + "/partition",
          { project: input.project, partition_desc: desc }, "v4", signal);
        if (result !== "") throw new Error("Unexpected partition receipt");
        return desc;
      });
      store.read("partition");
      match = await resolveModel(input, signal);
      checkIdentity(first.uuid, match.uuid);
      if (!existingPartition(match)) unknownSubmission(input.requestId, [], "partition");
    }
  }
  checkBuildPartition(match, wanted);
  if (store.read("partition")?.state === "SENDING") store.confirm("partition", wanted);
  return existingPartition(match)!;
}

export async function checkBuildRange(input: SegmentBuild, match: Match, expected: Partition, signal: AbortSignal) {
  checkBuildPartition(match, expected);
  const { segments } = await readSegments(match, signal);
  const start = BigInt(input.start), end = BigInt(input.end);
  for (const s of segments) {
    if (!s.range || BigInt(s.range.start) >= BigInt(s.range.end))
      throw new ToolError("INCOMPATIBLE_RESPONSE", "无法确认既有分段的范围。");
    if (BigInt(s.range.start) < end && start < BigInt(s.range.end))
      throw new ToolError("MODEL_CONFLICT", "构建范围与已有分段重叠。");
  }
  const latest = await resolveModel(input, signal);
  checkIdentity(match.uuid, latest.uuid);
  checkBuildPartition(latest, expected);
}
