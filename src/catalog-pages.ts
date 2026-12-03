import { z } from "zod";
import { keGet } from "./ke-client.js";
import { ToolError } from "./tools.js";

type Scope = (string | number | null)[];
type Paging = { cursor?: string; pageSize: number };

export function pageNumber({ cursor, pageSize }: Paging, scope: Scope): number {
  if (!cursor) return 0;
  try {
    const parts: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
    if (Array.isArray(parts)) {
      const page = parts.at(-1);
      if (Number.isInteger(page) && page > 0 && (page + 1) * pageSize <= 2_147_483_647 &&
          JSON.stringify(parts) === JSON.stringify([...scope, pageSize, page])) return page;
    }
  } catch {
    // 所有失效情形对外使用同一错误。
  }
  throw new ToolError("INVALID_ARGUMENT", "游标无效，或工具、范围、模型、过滤条件或页大小已改变。");
}

export function pageResult<T>(items: T[], total: number, page: number, size: number, scope: Scope) {
  const next = page + 1;
  const nextCursor = next * size < total
    ? Buffer.from(JSON.stringify([...scope, size, next])).toString("base64url") : null;
  return { items, nextCursor };
}

export function slicePage<T>(rows: T[], paging: Paging, scope: Scope) {
  const page = pageNumber(paging, scope);
  const offset = page * paging.pageSize;
  return pageResult(rows.slice(offset, offset + paging.pageSize), rows.length, page, paging.pageSize, scope);
}

const dataPage = z.object({ total_size: z.int32().nonnegative(), value: z.array(z.unknown()) });

export async function kePage(path: string, params: Record<string, string>, media: "v4" | "public",
  page: number, size: number, signal: AbortSignal) {
  const query = new URLSearchParams({ ...params, page_offset: String(page), page_size: String(size) });
  return dataPage.parse(await keGet(path, query, media, signal));
}

export async function* kePages(path: string, params: Record<string, string>, media: "v4" | "public", signal: AbortSignal) {
  const size = 100;
  for (let page = 0; ; page++) {
    const data = await kePage(path, params, media, page, size, signal);
    yield data.value;
    if ((page + 1) * size >= data.total_size) return;
  }
}
