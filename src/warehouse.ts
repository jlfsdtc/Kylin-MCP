import { z } from "zod";
import { keGet } from "./ke-client.js";
import { pageNumber, pageResult } from "./catalog-pages.js";
import { nonblank, pageOf, pagination, tableRef, ToolError } from "./tools.js";

const api = "project_table_names";
const item = tableRef.extend({ loaded: z.boolean(), nameConflict: z.boolean() });
export const warehouseInput = z.strictObject({
  project: nonblank,
  sourceId: tableRef.shape.sourceId.optional(),
  database: nonblank.optional(),
  ...pagination,
});
export const warehouseOutput = pageOf(item).extend({ catalogApi: z.literal(api) });
const response = z.object({
  databases: z.array(
    z.object({
      dbname: nonblank,
      source_id: z.string().nullish(),
      size: z.int32().nonnegative(),
      tables: z.array(z.object({ table_name: nonblank, loaded: z.boolean(), existed: z.boolean() })),
    })
  ),
});

export async function warehouseRows(
  project: string,
  sourceId: string | null,
  database: string | undefined,
  signal: AbortSignal
) {
  const rows: z.output<typeof item>[] = [];
  const size = 200;
  for (let page = 0; ; page++) {
    const q = new URLSearchParams({ project, page_offset: String(page), page_size: String(size) });
    if (sourceId !== null) q.set("source_id", sourceId);
    const data = response.parse(await keGet("/api/tables/" + api, q, "v4", signal));
    let more = false;
    for (const group of data.databases) {
      if ((group.source_id || null) !== sourceId)
        throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 返回了其他来源的目录。");
      if (database !== undefined && database.toUpperCase() !== group.dbname.toUpperCase()) continue;
      for (const row of group.tables)
        rows.push({
          sourceId,
          database: group.dbname,
          table: row.table_name,
          loaded: row.loaded,
          nameConflict: row.existed,
        });
      if ((page + 1) * size < group.size) {
        if (!group.tables.length) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 数据库分页缺少表数据。");
        more = true;
      }
    }
    if (!more) break;
  }
  return rows;
}

export async function listWarehouse(input: z.output<typeof warehouseInput>, signal: AbortSignal) {
  const source = input.sourceId ?? null;
  const scope = ["list_dw_tables", api, input.project, source, input.database ?? null];
  const page = pageNumber(input, scope);
  const rows = await warehouseRows(input.project, source, input.database, signal);
  const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  rows.sort((a, b) => compare(a.database, b.database) || compare(a.table, b.table));
  const start = page * input.pageSize;
  return {
    ...pageResult(rows.slice(start, start + input.pageSize), rows.length, page, input.pageSize, scope),
    catalogApi: api,
  };
}
