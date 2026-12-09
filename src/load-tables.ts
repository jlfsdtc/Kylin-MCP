import { z } from "zod";
import { keWrite } from "./ke-client.js";
import { findLoadedTable, sourceTypes, tableIdentity } from "./loaded-tables.js";
import { DefinitiveWriteError, digest, OperationStore, unknownSubmission } from "./operation-store.js";
import { nonblank, tableRef, ToolError } from "./tools.js";

const qualifiedTable = nonblank.regex(/^[^.*\r\n]+\.[^.*\r\n]+$/, "表名应为 库名.表名").refine(
  name => name.split(".").every(part => part === part.trim()), "库名和表名首尾不能含空白"
);
export const loadTablesInput = z.strictObject({
  project: nonblank, sourceId: tableRef.shape.sourceId.default(null),
  tables: z.array(qualifiedTable).min(1).refine(
    names => new Set(names.map(name => name.toUpperCase())).size === names.length, "表名不能重复"
  ),
  requestId: z.uuid(),
});
export const loadTablesOutput = z.object({
  requestId: z.uuid(), project: nonblank, sourceId: tableRef.shape.sourceId, loaded: z.array(nonblank),
});
const receipt = z.object({ loaded: z.array(nonblank), failed: z.array(nonblank) });

export async function submitTableLoad(project: string, sourceId: string | null, tables: string[], signal: AbortSignal) {
  try {
    return receipt.parse(await keWrite("POST", "/api/tables", {
      project, tables, source_id: sourceId, need_sampling: false,
    }, "v4", signal));
  } catch (error) {
    // TableExtService 在加载任一表之前检查本批表数。
    if (error instanceof ToolError && error.details?.upstreamCode === "KE-010007011")
      throw new DefinitiveWriteError("UPSTREAM_ERROR", "超过 KE 单批加载表数上限。", error.httpStatus, error.details);
    throw error;
  }
}

function failedTables(sent: string[], sourceId: string | null, result: z.output<typeof receipt>) {
  // KE 可返回原库名或带源前缀的标识。只有能唯一归属且回执一致的失败才可重放。
  const aliases = new Map<string, string | null>();
  for (const table of sent) {
    for (const name of new Set([table, tableIdentity(sourceId, table)]))
      aliases.set(name, aliases.has(name) ? null : table);
  }
  const loaded = new Set(result.loaded.map(name => aliases.get(name.toUpperCase())));
  return result.failed.flatMap(name => {
    const table = aliases.get(name.toUpperCase());
    return table && !loaded.has(table) ? [table] : [];
  });
}

export async function loadTables(input: z.output<typeof loadTablesInput>, key: string, signal: AbortSignal) {
  const { project, sourceId, requestId } = input;
  const tables = input.tables.map(table => table.toUpperCase());
  const types = await sourceTypes(project, signal);
  const store = await OperationStore.open(key, digest(["load-tables", sourceId, [...tables].sort()]));
  try {
    const existing = store.read("load");
    const findMissing = async () => {
      const missing: string[] = [];
      try {
        for (const table of tables) {
          const found = await findLoadedTable(project, sourceId, table, types, signal);
          if (!found) missing.push(table);
        }
      } catch (error) {
        if (error instanceof ToolError && error.code === "UPSTREAM_ERROR" && store.step("load"))
          unknownSubmission(requestId, [], "load");
        throw error;
      }
      return missing;
    };
    let missing = await findMissing();
    if (!existing) {
      await store.send("load", missing, async () => {
        if (!missing.length) return [];
        const result = await submitTableLoad(project, sourceId, missing, signal);
        return failedTables(missing, sourceId, result);
      });
      if (missing.length) missing = await findMissing();
    }
    const step = store.read("load")!;
    const absent = new Set(missing);
    const rejected = new Set<string>(step.receipt ? JSON.parse(step.receipt) : []);
    const loaded: string[] = [], failed: string[] = [], unknown: string[] = [];
    for (const table of tables) {
      const id = tableIdentity(sourceId, table);
      if (!absent.has(table)) loaded.push(id);
      else if (rejected.has(table)) failed.push(id);
      else unknown.push(id);
    }
    const result = { requestId, project, sourceId, loaded };
    if (missing.length) {
      const details = { ...result, step: "load", failed, unknown };
      if (unknown.length) throw new ToolError("SUBMISSION_UNKNOWN", "部分表尚无法确认，请使用原 requestId 复核。", undefined, details);
      throw new ToolError("UPSTREAM_ERROR", "KE 报告表加载失败。", 422, details);
    }
    if (step.state === "SENDING") store.confirm("load", []);
    return result;
  } finally {
    store.close();
  }
}
