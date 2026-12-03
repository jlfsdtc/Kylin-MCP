// 联调专用预加载模块。服务只接受 HTTPS 的 KE_BASE_URL，目标 KE 仅开放 HTTP 时，
// 把发往该基址的请求改走 HTTP，并向 stderr 记录每个 KE 请求的方法、路径和状态码。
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
