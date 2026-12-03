// 联调用的 stdio 客户端：启动 dist/server.js，调用一个工具并打印结果。
//   node test/live/call.mjs                         列出工具
//   node test/live/call.mjs list_projects '{}'      调用工具
// KE_BASE_URL、KE_USERNAME、KE_PASSWORD 取自当前环境。KE_LIVE_HTTP=1 时预加载 http-bridge.mjs。
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const [tool, args = "{}"] = process.argv.slice(2);
const client = new Client({ name: "ke-mcp-live", version: "1.0.0" });
await client.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: [...(process.env.KE_LIVE_HTTP ? ["--import", path("./http-bridge.mjs")] : []), path("../../dist/server.js")],
    env: process.env,
    stderr: "inherit",
  })
);
try {
  if (!tool) {
    console.log((await client.listTools()).tools.map((t) => t.name).join("\n"));
  } else {
    const result = await client.callTool({ name: tool, arguments: JSON.parse(args) });
    console.log(JSON.stringify(result.isError ? { isError: true, ...JSON.parse(result.content[0].text) } : result.structuredContent, null, 2));
  }
} finally {
  await client.close();
}
