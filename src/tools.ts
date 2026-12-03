import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

export const nonblank = z.string().regex(/\S/, "必须包含非空白字符");
export const model = { project: nonblank, modelAlias: nonblank };
// 存量 KE 元数据使用 8-4-4-4-12 的十六进制 ID，版本位和变体位可以任意取值。
export const keModelId = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
export const fieldId = z.int().nonnegative();
export const pagination = {
  cursor: nonblank.optional(),
  pageSize: z.int().min(1).max(200).default(50),
};
export const tableRef = z.strictObject({
  sourceId: nonblank.nullable(),
  database: nonblank,
  table: nonblank,
});

export function pageOf<T extends z.ZodType>(item: T) {
  return z.strictObject({ items: z.array(item), nextCursor: z.string().nullable() });
}

export class ToolError extends Error {
  constructor(readonly code: string, message: string, readonly httpStatus?: number, readonly details?: Record<string, unknown>) {
    super(message);
  }
}

export function errorResult(code: string, message: string, details?: Record<string, unknown>): CallToolResult {
  return { isError: true, content: [{ type: "text", text: JSON.stringify({ code, message, ...details }) }] };
}

export async function readResult(read: () => Promise<Record<string, unknown>>): Promise<CallToolResult> {
  try {
    const data = await read();
    return { structuredContent: data, content: [{ type: "text", text: JSON.stringify(data) }] };
  } catch (error) {
    if (error instanceof ToolError) return errorResult(error.code, error.message, error.details);
    if (error instanceof z.ZodError) return errorResult("INCOMPATIBLE_RESPONSE", "KE 应答字段不符合契约。");
    return errorResult("INTERNAL_ERROR", "处理 KE 请求时发生内部错误。");
  }
}
