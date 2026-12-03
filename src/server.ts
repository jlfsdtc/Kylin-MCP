import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { registerCatalog } from "./catalog.js";
import { registerQuery } from "./query.js";
import { registerModelOperations } from "./model-operations.js";
import { errorResult } from "./tools.js";

const server = new McpServer({ name: "ke-mcp", version: "0.1.0" });
registerCatalog(server);
registerQuery(server);
registerModelOperations(server);

// SDK 在进入工具处理器前校验输入，且没有公开的调用拦截点，这里包住它注册的 tools/call 处理器：
// 输入校验失败统一为 INVALID_ARGUMENT，每次调用向 stderr 记录工具、耗时、状态和关联 ID。
// 依赖 SDK 私有的处理器表和校验错误前缀，升级 SDK 时由 stdio 测试把关。
type CallTool = (
  request: { params?: { name?: unknown; arguments?: { requestId?: unknown } } },
  extra: unknown
) => Promise<CallToolResult>;
const handlers: Map<string, CallTool> = server.server["_requestHandlers"];
const callTool = handlers.get("tools/call")!;
const textOf = (result: CallToolResult) => (result.content[0]?.type === "text" ? result.content[0].text : "");
handlers.set("tools/call", async (request, extra) => {
  const started = performance.now();
  let result = await callTool(request, extra);
  if (result.isError && textOf(result).startsWith("MCP error -32602: Input validation error")) {
    result = errorResult("INVALID_ARGUMENT", textOf(result));
  }
  // 入参只记录通过 UUID 校验的 requestId，其余入参、SQL 和结果行不进日志。
  let info: Record<string, unknown> = result.structuredContent ?? {};
  if (result.isError) {
    try {
      info = JSON.parse(textOf(result)) ?? {};
    } catch {
      info = {}; // SDK 生成的非 JSON 错误文本
    }
  }
  console.error(
    JSON.stringify({
      tool: request.params?.name,
      ms: Math.round(performance.now() - started),
      status: result.isError ? (info.code ?? "ERROR") : "OK",
      requestId: z.uuid().safeParse(request.params?.arguments?.requestId).data?.toLowerCase(),
      queryId: info.queryId,
      jobIds: info.jobIds,
    })
  );
  return result;
});

await server.connect(new StdioServerTransport());
