import { z } from "zod";
import { ToolError } from "./tools.js";

const mediaTypes = {
  public: "application/vnd.apache.kylin-v4-public+json",
  v4: "application/vnd.apache.kylin-v4+json",
};
const envelope = z.object({ code: z.string(), error_code: z.string().nullish(), data: z.unknown().optional() });

function accessDenied(status: number) {
  return new ToolError("PERMISSION_DENIED", "KE 拒绝了当前身份的访问。", status);
}

export function connection() {
  const { KE_BASE_URL: base, KE_USERNAME: user, KE_PASSWORD: password } = process.env;
  const url = base && URL.canParse(base) ? new URL(base) : undefined;
  if (!url || !["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new ToolError("CONFIGURATION_ERROR", "KE_BASE_URL 必须是 HTTP 或 HTTPS 服务地址，可包含 context path。");
  }
  if (!user || user.includes(":") || !password) {
    throw new ToolError("CONFIGURATION_ERROR", "请检查宿主配置中的 KE_USERNAME 和 KE_PASSWORD。");
  }
  url.pathname = url.pathname.replace(/\/+$/, "");
  return { url, user, password };
}

export function keGet(path: string, query: URLSearchParams, media: keyof typeof mediaTypes, signal: AbortSignal, observeDate?: (date: string | null) => void) {
  return request("GET", path, query, media, signal, undefined, observeDate);
}

export function keWrite(method: "POST" | "PUT", path: string, body: unknown, media: keyof typeof mediaTypes, signal: AbortSignal) {
  return request(method, path, new URLSearchParams(), media, signal, body);
}

async function request(method: string, path: string, query: URLSearchParams, media: keyof typeof mediaTypes, signal: AbortSignal, payload?: unknown, observeDate?: (date: string | null) => void): Promise<unknown> {
  const { url, user, password } = connection();
  url.pathname = url.pathname.replace(/\/$/, "") + path;
  url.search = query.toString();

  let response: Response;
  try {
    response = await fetch(url, {
      method, body: payload === undefined ? undefined : JSON.stringify(payload),
      headers: {
        ...(payload === undefined ? {} : { "Content-Type": "application/json" }),
        Accept: mediaTypes[media],
        Authorization: "Basic " + Buffer.from(user + ":" + password).toString("base64"),
        "User-Agent": "ke-mcp",
      },
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]),
    });
  } catch {
    throw new ToolError("UPSTREAM_ERROR", "KE 请求失败、超时或已取消。");
  }
  observeDate?.(response.headers.get("date"));
  if (response.status === 401 || response.status === 403) {
    await response.body?.cancel();
    throw accessDenied(response.status);
  }

  let body: unknown;
  try {
    // KE 的全量段结束于 Long.MAX_VALUE，解析 JSON 时保留超出 JS 安全整数范围的十进制原文。
    body = JSON.parse(await response.text(), (_key, value: unknown, context?: { source: string }) =>
      typeof value === "number" && !Number.isSafeInteger(value) && context && /^-?\d+$/.test(context.source)
        ? context.source : value);
  } catch (error) {
    if (!response.ok) throw new ToolError("UPSTREAM_ERROR", "KE 返回 HTTP " + response.status + "。", response.status);
    if (error instanceof SyntaxError) {
      throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 应答不是有效 JSON。");
    }
    throw new ToolError("UPSTREAM_ERROR", "读取 KE 应答失败。");
  }
  const result = envelope.safeParse(body);
  if (result.success) {
    if (result.data.code === "401") throw accessDenied(401);
    if (result.data.code === "403" || ["KE-010024001", "KE-010024002"].includes(result.data.error_code ?? "")) {
      throw accessDenied(403);
    }
  }
  const errorCode = result.success ? (result.data.error_code ?? result.data.code) : undefined;
  const diagnostics = errorCode && /^(?:KE-\d{9}|\d{3})$/.test(errorCode) && errorCode !== "000" ? { upstreamCode: errorCode } : undefined;
  if (path === "/api/query" && (!response.ok || (result.success && result.data.code !== "000"))) {
    const failure = z.object({msg:z.string().nullish(), data:z.object({queryId:z.string().nullish(),exceptionMessage:z.string().nullish()}).nullish()}).safeParse(body);
    if (failure.success) {
      const info = { ...diagnostics, ...(failure.data.data?.queryId?.trim() ? {queryId:failure.data.data.queryId} : {}) };
      const noIndex = missingIndex(failure.data.data?.exceptionMessage ?? failure.data.msg, errorCode);
      throw new ToolError(noIndex ? "NO_MATCHING_INDEX" : "UPSTREAM_ERROR", noIndex ? "KE 未找到匹配索引。" : "KE 查询失败。", response.status, info);
    }
  }
  if (!response.ok) throw new ToolError("UPSTREAM_ERROR", "KE 返回 HTTP " + response.status + "。", response.status, diagnostics);
  if (!result.success) throw new ToolError("INCOMPATIBLE_RESPONSE", "KE 应答缺少有效状态码。");
  if (result.data.code !== "000") {
    const safeCode = /^(?:KE-\d{9}|\d{3})$/.test(result.data.code) ? " (" + result.data.code + ")" : "";
    throw new ToolError("UPSTREAM_ERROR", "KE 返回业务错误" + safeCode + "。", response.status, diagnostics);
  }
  return result.data.data;
}

export function missingIndex(message: string | null | undefined, code?: string | null) {
  return code === "KE-010012003" || /(?:^|\n)(?:No realization found for\b|No matching index\b)/i.test(message ?? "");
}
