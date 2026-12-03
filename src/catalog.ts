import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { kePage, pageNumber, pageResult } from "./catalog-pages.js";
import { listTables, tableInput, tableItem } from "./loaded-tables.js";
import { detailInput, detailOutput, listModels, modelDetails, modelItem, modelListInput } from "./model-reader.js";
import { dimensionDetails, dimensionInput, dimensionItem, measureDetails, measureInput, measureItem } from "./model-fields.js";
import { listWarehouse, warehouseInput, warehouseOutput } from "./warehouse.js";
import { nonblank, pageOf, pagination, readResult } from "./tools.js";

const projectInput = z.strictObject({ name: nonblank.optional(), ...pagination });
const project = z.object({ name: nonblank, permission: nonblank, description: z.string().nullable() });
const projectRow = project.extend({ description: project.shape.description.default(null) });
const readOnly = { readOnlyHint: true };

export function registerCatalog(server: McpServer) {
  server.registerTool("list_projects", {
    description: "列出当前 KE 用户可读的项目及本人权限，可按名称过滤并翻页。",
    inputSchema: projectInput, outputSchema: pageOf(project), annotations: readOnly,
  }, (input, { signal }) => readResult(async () => {
    const scope = ["list_projects", input.name ?? null];
    const page = pageNumber(input, scope);
    const params: Record<string, string> = { permission: "READ" };
    if (input.name !== undefined) params.project = input.name;
    const data = await kePage("/api/projects", params, "public", page, input.pageSize, signal);
    return pageResult(data.value.map(row => projectRow.parse(row)), data.total_size, page, input.pageSize, scope);
  }));

  server.registerTool("list_tables", { description: "按库筛选并枚举项目中已加载且当前用户可见的表。",
    inputSchema: tableInput, outputSchema: pageOf(tableItem), annotations: readOnly,
  }, (input, { signal }) => readResult(() => listTables(input, signal)));

  server.registerTool("list_models", { description: "按状态列出项目中的可见模型，默认 ONLINE，返回后续读取使用的 Alias。",
    inputSchema: modelListInput, outputSchema: pageOf(modelItem), annotations: readOnly,
  }, (input, { signal }) => readResult(() => listModels(input, signal)));

  server.registerTool("get_model_details", { description: "按项目和 Alias 获取模型、关联和分段，可选最近一周的 10 个作业。",
    inputSchema: detailInput, outputSchema: detailOutput, annotations: readOnly,
  }, (input, { signal }) => readResult(() => modelDetails(input, signal)));

  server.registerTool("get_measure_details", { description: "按模型 Alias 枚举业务度量或按 ID 精确读取，逐项返回 comment。",
    inputSchema: measureInput, outputSchema: pageOf(measureItem), annotations: readOnly,
  }, (input, { signal }) => readResult(() => measureDetails(input, signal)));

  server.registerTool("get_dimension_details", { description: "按模型 Alias 枚举普通和派生维度或按 ID 精确读取，逐项返回 comment。",
    inputSchema: dimensionInput, outputSchema: pageOf(dimensionItem), annotations: readOnly,
  }, (input, { signal }) => readResult(() => dimensionDetails(input, signal)));

  server.registerTool("list_dw_tables", { description: "使用现有 API 枚举单源数仓目录。省略 sourceId 或传 null 查询默认源；冷缓存可返回空页。",
    inputSchema: warehouseInput, outputSchema: warehouseOutput, annotations: readOnly,
  }, (input, { signal }) => readResult(() => listWarehouse(input, signal)));
}
