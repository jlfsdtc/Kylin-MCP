import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { connection, keGet, keWrite } from "./ke-client.js";
import { kePage, kePages } from "./catalog-pages.js";
import { createInput, ensureCreated, sqlCreateInput } from "./create-model.js";
import { backfillInput, checkSegmentIndexes, ensureIndexes, previewIndexes, recommendInput, recommendOutput,
  submitIndexes, type Backfill } from "./index-recommendations.js";
import { loadTables, loadTablesInput, loadTablesOutput } from "./load-tables.js";
import { buildPartition, buildRange, buildSegmentInput, checkBatchModel, checkBuildPartition, checkBuildRange, ensureBuildPartition, selectTargets, type SegmentBuild } from "./build-segment.js";
import { checkIdentity, findModel, modelItem, readSegments, resolveModel } from "./model-reader.js";
import { DefinitiveWriteError, digest, OperationStore, unknownSubmission } from "./operation-store.js";
import { keModelId, model, nonblank, readResult, ToolError } from "./tools.js";

const refreshInput = z.strictObject({
  ...model,
  segmentIds: z.array(nonblank).min(1).optional(),
  requestId: z.uuid(),
});
type Create = z.output<typeof createInput>;
type Refresh = z.output<typeof refreshInput>;
type JobInput = Create | Refresh | SegmentBuild | Backfill;
type WriteInput = JobInput | z.output<typeof sqlCreateInput> | z.output<typeof loadTablesInput>;
type OperationInput = WriteInput | z.output<typeof recommendInput>;
type Match = Awaited<ReturnType<typeof resolveModel>>;
type Segments = Awaited<ReturnType<typeof readSegments>>["segments"];
const phases = z.enum(["SUBMITTED", "SUCCEEDED", "PARTIAL_FAILURE", "FAILED"]);
const job = z.object({ jobId: nonblank, status: nonblank, targetSegments: z.array(nonblank) });
const progress = z.object({ phase: phases, jobs: z.array(job), jobIds: z.array(nonblank) });
const operation = {
  requestId: z.uuid(),
  modelAlias: nonblank,
  modelId: keModelId,
  phase: phases,
  jobIds: z.array(nonblank),
  readiness: z.enum(["PENDING", "READY", "OFFLINE", "UNKNOWN"]),
};
const target = z.object({ oldId: nonblank.nullable(), start: z.string(), end: z.string() });
const frozen = z.object({
  since: z.int().nonnegative(),
  uuid: keModelId,
  alias: nonblank,
  tableIdentity: nonblank.optional(),
  partition: buildPartition.optional(),
  indexIds: z.array(nonblank).min(1).optional(),
  signatures: z.array(nonblank).min(1).optional(),
  targets: z.array(target).min(1),
});
type Plan = z.output<typeof frozen>;
const idList = z.array(nonblank).min(1);
const receipt = z.object({ jobs: z.array(z.object({ job_id: nonblank, job_name: nonblank.optional() })).min(1) });
const millis = z.union([z.int(), z.string().regex(/^-?\d+$/)]).transform(String);
const jobScope = z.object({
  project: nonblank,
  target_model: z.string().nullish(),
  tag: z.unknown(),
  submitter: z.string().nullish(),
  job_name: nonblank,
});
const jobData = z.object({
  create_time: z.int().nonnegative().optional(),
  id: nonblank,
  job_status: nonblank,
  target_segments: z.array(nonblank).length(1),
  data_range_start: millis,
  data_range_end: millis,
});

async function authorize(input: OperationInput, signal: AbortSignal) {
  const { url } = connection();
  let since = Date.now();
  const me = z.object({ username: nonblank }).parse(
    await keGet("/api/user/authentication", new URLSearchParams(), "v4", signal, (date) => {
      const serverTime = Date.parse(date ?? "");
      if (Number.isFinite(serverTime)) since = serverTime;
    })
  );
  const permission = "tableRef" in input || "sqls" in input || "tables" in input ? "MANAGEMENT" : "OPERATION";
  const data = await kePage(
    "/api/projects",
    { project: input.project, exact: "true", permission },
    "public",
    0,
    2,
    signal
  );
  const rows = z.array(z.object({ name: nonblank })).parse(data.value);
  if (rows.length !== 1 || rows[0].name.toUpperCase() !== input.project.toUpperCase())
    throw new ToolError("PERMISSION_DENIED", "当前用户没有该项目所需的操作权限。");
  // 仅提交或重放作业需要读取项目作业。
  if ("recommendationId" in input || (!("sqls" in input) && !("tables" in input)))
    await kePage("/api/jobs", { project: rows[0].name, time_filter: "0" }, "v4", 0, 1, signal);
  return { instance: url.href.replace(/\/$/, ""), project: rows[0].name, principal: me.username, since };
}

// ModelBuildService 在创建任何刷新段或作业前检查这些条件。
const refreshPreflightCodes = new Set(["KE-010022210", "KE-010022216", "KE-010022217"]);

function buildBecameRefresh(requestId: string, jobIds: string[]) {
  return new DefinitiveWriteError("MODEL_CONFLICT", "构建与并发建段冲突，KE 已提交刷新作业。", undefined, {
    requestId,
    step: "segments",
    actualJobType: "INDEX_REFRESH",
    jobIds,
  });
}

async function prepare(
  input: JobInput,
  store: OperationStore,
  since: number,
  signal: AbortSignal,
  first: Match | undefined
) {
  let plan: Plan;
  if ("tableRef" in input) {
    const { match, tableIdentity } = await ensureCreated(input, store, signal);
    const { segments } = await readSegments(match, signal);
    if (segments.length) throw new ToolError("MODEL_CONFLICT", "首次构建前模型已存在分段。");
    plan = {
      since,
      uuid: match.uuid,
      alias: match.alias,
      tableIdentity,
      targets: [{ oldId: null, start: "0", end: "9223372036854775807" }],
    };
  } else if ("start" in input) {
    if (!first) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
    const partition = await ensureBuildPartition(input, first, store, signal);
    plan = { since, uuid: first.uuid, alias: first.alias, partition, targets: [{ oldId: null, start: input.start, end: input.end }] };
  } else if ("recommendationId" in input) {
    if (!first) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
    const indexes = await ensureIndexes(input, first, store, signal);
    await store.send("segments", { since, uuid: first.uuid, alias: first.alias, ...indexes }, () =>
      submitIndexes(input, first.uuid, indexes.targets.map(t => t.oldId), indexes.indexIds, store, signal));
    return;
  } else {
    const match = await resolveModel(input, signal);
    if (!first) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
    checkIdentity(first.uuid, match.uuid);
    checkBatchModel(match);
    const { segments } = await readSegments(match, signal);
    plan = { since, uuid: match.uuid, alias: match.alias, targets: selectTargets(input.segmentIds, segments) };
  }
  const confirmed = await resolveModel(input, signal);
  checkIdentity(plan.uuid, confirmed.uuid);
  const build = "tableRef" in input || "start" in input;
  if ("start" in input) {
    await checkBuildRange(input, confirmed, plan.partition!, signal);
  } else if ("tableRef" in input) {
    const latest = z
      .object({ has_segments: z.boolean().optional(), segments: z.array(z.unknown()).nullish() })
      .parse(confirmed.raw);
    if (latest.has_segments || latest.segments?.length)
      throw new ToolError("MODEL_CONFLICT", "首次构建前模型已存在分段。");
  }
  const body = build
    ? { project: input.project, build_all_indexes: true, tag: input.requestId,
        ...("start" in input ? { start: input.start, end: input.end } : {}) }
    : {
        project: input.project,
        ids: plan.targets.map((t) => t.oldId),
        type: "REFRESH",
        refresh_all_indexes: true,
        tag: input.requestId,
      };
  await store.send("segments", plan, async () => {
    let response;
    try {
      response = await keWrite(
        build ? "POST" : "PUT",
        "/api/models/" + confirmed.uuid + "/segments",
        body,
        "v4",
        signal
      );
    } catch (error) {
      if ("start" in input && error instanceof ToolError && error.details?.upstreamCode === "KE-010022202")
        throw new DefinitiveWriteError("MODEL_CONFLICT", "KE 在创建作业前发现分段范围重叠。", error.httpStatus, error.details);
      if ("start" in input && error instanceof ToolError && ["KE-010043202", "KE-010043203", "KE-010043205", "KE-010043206"].includes(String(error.details?.upstreamCode)))
        throw new DefinitiveWriteError("INVALID_ARGUMENT", "KE 拒绝了该时间分区的范围。", error.httpStatus, error.details);
      if (!build && error instanceof ToolError && refreshPreflightCodes.has(String(error.details?.upstreamCode))) {
        throw new DefinitiveWriteError(
          error.code,
          "KE 在创建作业前拒绝了刷新请求。",
          error.httpStatus,
          error.details
        );
      }
      throw error;
    }
    const result = receipt.parse(response);
    const ids = result.jobs.map((j) => j.job_id);
    if (build && result.jobs.some((j) => j.job_name === "INDEX_REFRESH"))
      throw buildBecameRefresh(input.requestId, ids);
    if (
      result.jobs.some((j) => j.job_name && j.job_name !== (build ? "INC_BUILD" : "INDEX_REFRESH")) ||
      new Set(ids).size !== ids.length ||
      ids.length > plan.targets.length
    )
      throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回了不一致的作业凭据。");
    if (ids.length < plan.targets.length || (build && result.jobs.some((j) => !j.job_name))) {
      store.recordJobHints(ids);
      unknownSubmission(input.requestId, ids);
    }
    return ids;
  });
}

async function reconcile(
  input: JobInput,
  plan: Plan,
  principal: string,
  known: string[] | undefined,
  signal: AbortSignal
) {
  const found = new Map<string, z.output<typeof job>[]>();
  const expected = new Map(plan.targets.map((t) => [t.start + ":" + t.end, t.oldId]));
  const oldIds = new Set(plan.targets.map((t) => t.oldId));
  const backfill = "recommendationId" in input;
  const verifiedIds = new Set<string>();
  const knownIds = known && new Set(known);
  const build = "tableRef" in input || "start" in input;
  const jobType = build ? "INC_BUILD" : backfill ? "INDEX_BUILD" : "INDEX_REFRESH";
  const params = { project: input.project, time_filter: "4" };

  function evidence() {
    const jobs = plan.targets.flatMap((t) => {
      const matches = found.get(t.start + ":" + t.end) ?? [];
      return matches.length === 1 ? matches : [];
    });
    const ids = jobs.map((j) => j.jobId);
    const complete =
      jobs.length === plan.targets.length &&
      new Set(ids).size === ids.length &&
      new Set(jobs.map((j) => j.targetSegments[0])).size === jobs.length &&
      (!knownIds || (knownIds.size === ids.length && ids.every((id) => knownIds.has(id))));
    return { jobs, ids, complete };
  }

  async function scan(key?: string) {
    const filter = key ? { ...params, key, exact: "true" } : params;
    for await (const rows of kePages("/api/jobs", filter, "v4", signal)) {
      for (const raw of rows) {
        const scope = jobScope.parse(raw);
        if (
          scope.project !== input.project ||
          scope.target_model !== plan.uuid ||
          scope.submitter !== principal ||
          scope.tag !== input.requestId
        )
          continue;
        const unexpectedRefresh = build && scope.job_name === "INDEX_REFRESH";
        if (!unexpectedRefresh && scope.job_name !== jobType) continue;
        const j = jobData.safeParse(raw);
        if (!j.success || (!knownIds && (j.data.create_time ?? -1) < plan.since)) continue;
        const { id, job_status, target_segments, data_range_start, data_range_end } = j.data;
        if ((key && id !== key) || (knownIds && !knownIds.has(id))) continue;
        const range = data_range_start + ":" + data_range_end;
        if ("start" in input && knownIds?.has(id) && !expected.has(range)) {
          throw new DefinitiveWriteError("MODEL_CONFLICT", "KE 作业的实际分段范围与请求不符。", undefined, {
            requestId: input.requestId, step: "segments", jobIds: [id], actualJobType: scope.job_name,
            actualRange: { start: data_range_start, end: data_range_end },
          });
        }
        if (!expected.has(range)) continue;
        if (backfill ? expected.get(range) !== target_segments[0] : oldIds.has(target_segments[0])) continue;
        if (unexpectedRefresh) throw buildBecameRefresh(input.requestId, [id]);
        const bucket = found.get(range) ?? [];
        if (!bucket.some((previous) => previous.jobId === id)) {
          bucket.push({ jobId: id, status: job_status, targetSegments: target_segments });
          found.set(range, bucket);
          verifiedIds.add(id);
        }
      }
      if (key && verifiedIds.has(key)) return;
      // 完整回执限定了所有可能的作业。丢回执时则需要读完历史才能排除同范围的多义匹配。
      if (knownIds && verifiedIds.size === knownIds.size && evidence().complete) return;
    }
  }

  if (knownIds) {
    for (const id of knownIds) {
      try {
        await scan(id);
      } catch (error) {
        if (!(error instanceof ToolError) || error.code !== "UPSTREAM_ERROR" || signal.aborted) throw error;
        break; // 单个 key 查询故障时用项目分页补足证据。
      }
    }
    const result = evidence();
    if (result.complete) return result;
  }
  await scan();
  return evidence();
}

function phaseOf(jobs: z.output<typeof job>[]): z.output<typeof phases> {
  const success = jobs.filter((j) => j.status === "FINISHED").length;
  const failed = jobs.filter((j) =>
    ["ERROR", "DISCARDED", "SUICIDAL", "LAUNCHING_ERROR"].includes(j.status)
  ).length;
  if (success + failed < jobs.length) return "SUBMITTED";
  return !failed ? "SUCCEEDED" : success ? "PARTIAL_FAILURE" : "FAILED";
}

async function readiness(match: Match, plan: Plan, segments: Segments, phase: z.output<typeof phases>, signal: AbortSignal) {
  if (plan.indexIds) {
    if (phase === "SUBMITTED") return "PENDING";
    if (match.status !== "ONLINE") return match.status === "OFFLINE" ? "OFFLINE" : "UNKNOWN";
    for (const t of plan.targets) {
      const current = segments.filter(s => s.range?.start === t.start && s.range.end === t.end &&
        s.status === "READY" && ["ONLINE", "REFRESHING", "LOCKED"].includes(s.statusToDisplay ?? ""));
      if (current.length !== 1 || !await checkSegmentIndexes(match, current[0].id, plan.indexIds, plan.signatures!, "ONLINE", signal))
        return "UNKNOWN";
    }
    return "READY";
  }
  if ((plan.tableIdentity || plan.partition) && phase === "SUBMITTED") return "PENDING";
  if (
    match.status === "ONLINE" &&
    plan.targets.every((t) =>
      segments.some(
        (s) =>
          s.range?.start === t.start &&
          s.range.end === t.end &&
          s.status === "READY" &&
          ["ONLINE", "REFRESHING", "LOCKED"].includes(s.statusToDisplay ?? "") &&
          (s.indexCount ?? 0) > 0 &&
          s.indexCount === s.indexCountTotal
      )
    )
  )
    return "READY";
  if (phase === "SUBMITTED") return "PENDING";
  return match.status === "OFFLINE" ? "OFFLINE" : "UNKNOWN";
}

async function run(original: OperationInput, signal: AbortSignal) {
  const auth = await authorize(original, signal);
  if (!("requestId" in original)) return previewIndexes({ ...original, project: auth.project }, signal);
  const input = { ...original, project: auth.project, requestId: original.requestId.toLowerCase() };
  const key = digest([auth.instance, auth.principal, auth.project, input.requestId]);
  if ("tables" in input) return loadTables(input, key, signal);
  const alias = input.modelAlias.toUpperCase();
  const createFromSql = "sqls" in input && !("recommendationId" in input);
  let params: unknown[];
  if ("tableRef" in input) {
    const { sourceId, database, table } = input.tableRef;
    params = ["create", alias, sourceId, database.toUpperCase(), table.toUpperCase(),
      input.dimensionColumns?.map(d => d.toUpperCase()) ?? null];
  } else if (createFromSql) {
    params = ["create-sql", alias, input.sqls];
  } else if ("start" in input) {
    params = ["build-segment", alias, input.start, input.end, input.partition?.column.toUpperCase() ?? null, input.partition?.format ?? null];
  } else {
    if (input.segmentIds && new Set(input.segmentIds).size !== input.segmentIds.length)
      throw new ToolError("INVALID_ARGUMENT", "分段 ID 重复。");
    const ids = input.segmentIds?.slice().sort() ?? null;
    params = "recommendationId" in input
      ? ["build-recommended-indexes", alias, input.sqls, input.recommendationId, ids]
      : ["refresh", alias, ids];
  }
  // 在检查本地摘要前先确认当前调用者对目标模型的可见性。
  const creating = "tableRef" in input || createFromSql;
  const first = creating ? await findModel(input, signal) : await resolveModel(input, signal);
  const store = await OperationStore.open(
    key,
    digest(params),
    creating ? undefined : first?.uuid
  );
  try {
    if (createFromSql) {
      const { match, tableIdentity } = await ensureCreated(input, store, signal);
      return {
        requestId: input.requestId, modelAlias: match.alias, modelId: match.uuid,
        factTable: tableIdentity, status: match.status,
      };
    }
    let step = store.step("segments");
    const initial = !step;
    if (!step) {
      try {
        await prepare(input, store, auth.since, signal, first);
      } catch (error) {
        // 另一个进程可能已提交并替换了旧段；此时仅复核已登记的目标。
        if (!store.step("segments")) throw error;
      }
      step = store.step("segments");
    } else if (!first) {
      throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "模型不存在或当前用户不可见。");
    }
    if (!step) unknownSubmission(input.requestId);
    const plan = frozen.parse(JSON.parse(step.payload));
    if (first) checkIdentity(plan.uuid, first.uuid);
    const match = await resolveModel(input, signal);
    checkIdentity(plan.uuid, match.uuid);
    // 已登记的错误可能包含作业 ID，核对模型身份后才可重放。
    const verified = store.read("segments")!;
    if (plan.partition) checkBuildPartition(match, plan.partition);
    let hints = verified.receipt ? idList.parse(JSON.parse(verified.receipt)) : [];
    let known = verified.state === "CONFIRMED" ? hints : undefined;
    const observedAt = Date.now();
    let recovered;
    try {
      recovered = await reconcile(input, plan, auth.principal, known, signal);
    } catch (error) {
      if (error instanceof DefinitiveWriteError) {
        store.fail("segments", error, true);
        checkIdentity(plan.uuid, (await resolveModel(input, signal)).uuid);
      }
      if (error instanceof ToolError && error.code === "UPSTREAM_ERROR") {
        const latest = store.read("segments");
        unknownSubmission(input.requestId, latest?.receipt ? idList.parse(JSON.parse(latest.receipt)) : hints);
      }
      throw error;
    }
    if (!known) {
      if (recovered.complete) store.confirm("segments", recovered.ids);
      else store.recordJobHints(recovered.ids);
      const latest = store.read("segments")!;
      hints = latest.receipt ? idList.parse(JSON.parse(latest.receipt)) : [];
      known = latest.state === "CONFIRMED" ? hints : undefined;
    }
    let current: z.output<typeof progress>;
    if (recovered.complete && known && known.every((id) => recovered.ids.includes(id))) {
      const ids = known;
      current = { jobIds: ids, jobs: recovered.jobs, phase: phaseOf(recovered.jobs) };
      store.remember(current, observedAt);
    } else {
      const previous = progress.safeParse(store.terminal());
      const past = previous.success ? previous.data : undefined;
      if (
        past &&
        past.phase !== "SUBMITTED" &&
        recovered.jobs.every((j) =>
          past.jobs.some(
            (old) =>
              old.jobId === j.jobId && old.status === j.status && old.targetSegments[0] === j.targetSegments[0]
          )
        )
      )
        current = past;
      else if (initial && known && "tableRef" in input && !recovered.jobs.length)
        current = { jobIds: known, jobs: [], phase: "SUBMITTED" };
      else unknownSubmission(input.requestId, hints);
    }
    const { segments, missingParent } = await readSegments(match, signal);
    if (missingParent || !segments.length) checkIdentity(plan.uuid, (await resolveModel(input, signal)).uuid);
    const result = {
      requestId: input.requestId,
      modelAlias: match.alias,
      modelId: match.uuid,
      phase: current.phase,
      jobIds: current.jobIds,
      readiness: await readiness(match, plan, segments, current.phase, signal),
    };
    if ("start" in input)
      return { ...result, range: { start: input.start, end: input.end }, partition: plan.partition!, jobs: current.jobs };
    return "tableRef" in input
      ? { ...result, tableIdentity: plan.tableIdentity! }
      : { ...result, targetSegmentIds: plan.targets.map((t) => t.oldId!), jobs: current.jobs,
          ...(plan.indexIds && { indexIds: plan.indexIds }) };
  } finally {
    store.close();
  }
}

export function registerModelOperations(server: McpServer) {
  server.registerTool("load_tables", {
    description: "从一个数据源按库名.表名批量加载项目表元数据。省略 sourceId 使用默认源。用原 requestId 复核已加载表。",
    inputSchema: loadTablesInput, outputSchema: loadTablesOutput, annotations: { readOnlyHint: false },
  }, (input, { signal }) => readResult(() => run(input, signal)));
  server.registerTool(
    "quick_create_model",
    {
      description: "加载表并通过 SQL 建模，按 Alias 核对模型后提交首次分段构建。相同 requestId 可复核作业。",
      inputSchema: createInput,
      outputSchema: z.object({ ...operation, tableIdentity: nonblank }),
      annotations: { readOnlyHint: false },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
  server.registerTool(
    "create_model_from_sql",
    {
      description: "用一条或多条查询 SQL 为已加载表创建批模型，支持多表关联及聚合。保存一个覆盖全部 SQL 的新模型，不提交构建。原 requestId 可复核。",
      inputSchema: sqlCreateInput,
      outputSchema: z.object({
        requestId: z.uuid(), modelAlias: nonblank, modelId: keModelId, factTable: nonblank, status: modelItem.shape.status,
      }),
      annotations: { readOnlyHint: false },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
  server.registerTool(
    "recommend_indexes_from_sql",
    {
      description: "为已有普通批模型预览 SQL 推荐的新索引。只读，返回布局定义和 recommendationId，确认后用 build_recommended_indexes 保存并补数。",
      inputSchema: recommendInput, outputSchema: recommendOutput, annotations: { readOnlyHint: true },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
  server.registerTool(
    "build_recommended_indexes",
    {
      description: "用原 SQL 和 recommendationId 核对并保存推荐，可能新增维度、度量或计算列。只为新索引补数，省略 segmentIds 选择全部已有分段。用原 requestId 复核。",
      inputSchema: backfillInput,
      outputSchema: z.object({ ...operation, indexIds: idList, targetSegmentIds: idList, jobs: z.array(job) }),
      annotations: { readOnlyHint: false },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
  server.registerTool(
    "build_model_segment",
    {
      description: "为普通批模型构建一个时间分段的全部索引。start、end 是毫秒十进制字符串，左闭右开。空模型可用 partition 初始化时间分区，同一 requestId 可复核。",
      inputSchema: buildSegmentInput,
      outputSchema: z.object({ ...operation, range: buildRange, partition: buildPartition, jobs: z.array(job) }),
      annotations: { readOnlyHint: false },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
  server.registerTool(
    "quick_refresh_model",
    {
      description: "按 Alias 解析模型并刷新选中的既有分段。省略 segmentIds 选择全部，重复调用沿用原 requestId。",
      inputSchema: refreshInput,
      outputSchema: z.object({ ...operation, targetSegmentIds: z.array(nonblank), jobs: z.array(job) }),
      annotations: { readOnlyHint: false },
    },
    (input, { signal }) => readResult(() => run(input, signal))
  );
}
