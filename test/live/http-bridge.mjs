// 旧联调脚本用此模块将指定基址的请求转为 HTTP 并记录方法、路径和状态码。
// 普通 HTTP 连接直接配置 KE_BASE_URL 即可。
const realFetch = globalThis.fetch;
const origin = new URL(process.env.KE_BASE_URL).origin;

globalThis.fetch = async (url, options) => {
  const target = new URL(url);
  if (target.origin === origin) target.protocol = "http:";
  const line = "KE " + (options?.method ?? "GET") + " " + target.pathname + target.search + " -> ";
  try {
    const response = await realFetch(target, options);
    console.error(line + response.status);
    return response;
  } catch (error) {
    console.error(line + "FAILED");
    throw error;
  }
};
