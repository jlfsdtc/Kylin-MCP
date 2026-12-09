import { z } from "zod";
import { kePage, slicePage } from "./catalog-pages.js";
import { keGet } from "./ke-client.js";
import { nonblank, pagination, tableRef, ToolError } from "./tools.js";

export const tableInput = z.strictObject({ project: nonblank, database: nonblank.optional(), ...pagination });
export const tableItem = tableRef.extend({ identity: nonblank, sourceType: z.int() });
const loadedTable = z.object({
  name: nonblank, database: nonblank.optional(), identity: nonblank.optional(),
  source_id: z.string().nullish(), source_type: z.int(), columns: z.unknown().optional(),
});
const group = z.object({ dbname: nonblank, source_id: z.string().nullish(), tables: z.array(loadedTable) });
const groups = z.object({ databases: z.array(group.extend({ size: z.int32().nonnegative() })) });
const exactResult = z.object({ databases: z.array(group) });
const projectConfig = z.object({ name: nonblank, override_kylin_properties: z.record(z.string(), z.unknown()).nullish() });

export async function sourceTypes(project: string, signal: AbortSignal) {
  const data = await kePage("/api/projects", { project, exact: "true", permission: "READ" }, "public", 0, 2, signal);
  const rows = data.value.map(row => projectConfig.parse(row));
  if (!rows.length) throw new ToolError("NOT_FOUND_OR_FORBIDDEN", "项目不存在或当前用户不可见。");
  if (rows.length !== 1 || data.total_size !== 1 || rows[0].name.toUpperCase() !== project.toUpperCase()) {
    throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回的项目与精确查找范围不一致。");
  }
  // ISourceAware 的类型加上 KE Studio 的 RDBMS (16)。KE 自行筛选实际加载且已授权的表。
  const types = new Set([0, 1, 5, 7, 8, 9, 11, 13, 16]);
  const props = rows[0].override_kylin_properties ?? {};
  const add = (s: string, configError: boolean) => {
    if (!/^\d+$/.test(s) || !z.int32().nonnegative().safeParse(Number(s)).success) {
      throw new ToolError(configError ? "CONFIGURATION_ERROR" : "INCOMPATIBLE_RESPONSE", "数仓来源类型应为非负整数。");
    }
    types.add(Number(s));
  };
  if (props["kylin.source.default"] != null && props["kylin.source.default"] !== "null") {
    add(String(props["kylin.source.default"]), false);
  }
  for (const key of Object.keys(props)) {
    const match = /^kylin\.source\.(?:provider|provider-family)\.(\d+)$/.exec(key);
    if (match) add(match[1], false);
  }
  if (process.env.KE_EXTRA_SOURCE_TYPES) {
    for (const type of process.env.KE_EXTRA_SOURCE_TYPES.split(",")) add(type.trim(), true);
  }
  return [...types].sort((a, b) => a - b).join(",");
}

function compare(left: string, right: string) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function tableIdentity(sourceId: string | null, raw: string) {
  return ((sourceId ? sourceId + "_" : "") + raw).toUpperCase();
}

export async function findLoadedTable(project: string, sourceId: string | null, raw: string, types: string, signal: AbortSignal) {
  const identity = tableIdentity(sourceId, raw);
  const query = new URLSearchParams({
    project, table: identity, source_type: types, ext: "false", is_fuzzy: "false", page_offset: "0", page_size: "2",
  });
  const data = exactResult.parse(await keGet("/api/tables/project_tables", query, "v4", signal));
  const matches = data.databases.flatMap(g => g.tables.flatMap(t => {
    const database = t.database ?? g.dbname;
    if ((database + "." + t.name).toUpperCase() !== identity) return [];
    const source = t.source_id === undefined ? g.source_id : t.source_id;
    if ((source || null) !== sourceId || (t.identity ?? identity).toUpperCase() !== identity ||
        database.toUpperCase() !== g.dbname.toUpperCase())
      throw new ToolError("MODEL_CONFLICT", "加载表的来源或标识与请求不符。");
    return [{ ...t, database, identity }];
  }));
  if (matches.length > 1) throw new ToolError("MODEL_CONFLICT", "已加载表的标识不唯一。");
  return matches.at(0);
}

export async function listTables(input: z.output<typeof tableInput>, signal: AbortSignal) {
  const types = await sourceTypes(input.project, signal);
  const scope = ["list_tables", input.project, input.database ?? null, types];
  const rows: z.output<typeof tableItem>[] = [];
  const size = 200;
  for (let page = 0; ; page++) {
    const params = new URLSearchParams({
      project: input.project, source_type: types, ext: "false", page_offset: String(page), page_size: String(size),
    });
    const data = groups.parse(await keGet("/api/tables/project_tables", params, "v4", signal));
    let more = false;
    for (const group of data.databases) {
      if (input.database !== undefined && group.dbname.toUpperCase() !== input.database.toUpperCase()) continue;
      for (const item of group.tables) {
        const database = item.database ?? group.dbname;
        if (database.toUpperCase() !== group.dbname.toUpperCase()) throw new ToolError("INCOMPATIBLE_RESPONSE", "表所属库与 KE 分组不一致。");
        const source = item.source_id === undefined ? group.source_id : item.source_id;
        rows.push({ sourceId: source || null, database, table: item.name, sourceType: item.source_type,
          identity: item.identity ?? (database + "." + item.name).toUpperCase() });
      }
      if ((page + 1) * size < group.size) more = true;
    }
    if (!more) break;
  }
  rows.sort((a, b) => compare(a.sourceId ?? "", b.sourceId ?? "") || compare(a.database, b.database) || compare(a.table, b.table));
  return slicePage(rows, input, scope);
}
