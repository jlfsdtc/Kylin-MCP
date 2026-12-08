import assert from "node:assert/strict";
import { catalogResponse } from "./catalog-ke.mjs";

globalThis.fetch = async (url, options) => {
  assert.equal(url.origin, new URL(process.env.KE_BASE_URL).origin);
  assert.equal(options.method ?? "GET", "GET");
  assert.equal(options.headers.Authorization, "Basic " + Buffer.from("analyst:test-only").toString("base64"));
  assert.equal(options.redirect, "error");
  assert.ok(options.signal instanceof AbortSignal);
  if (url.pathname !== "/kylin/api/projects" || url.searchParams.has("exact")) return catalogResponse(url, options);
  assert.equal(options.headers.Accept, "application/vnd.apache.kylin-v4-public+json");
  assert.equal(url.searchParams.get("permission"), "READ");
  const name = url.searchParams.get("project");
  switch (name) {
    case "denied": return new Response("private upstream detail", { status: 403 });
    case "expired": return Response.json({ code: "401", msg: "private upstream detail" });
    case "bad-shape": return Response.json({ code: "000", data: { total_size: 1, value: [{}] } });
    case "ke-error": return Response.json({ code: "999", msg: "private upstream detail" });
    case "sales & ops": {
      assert.equal(url.searchParams.get("page_size"), "1");
      const page = url.searchParams.get("page_offset");
      assert.ok(page === "0" || page === "1");
      const row = page === "0"
        ? { name: "sales", permission: "READ", secret: "private upstream detail" }
        : { name: "ops", permission: "ADMINISTRATION", description: "" };
      return Response.json({ code: "000", data: { total_size: 2, value: [row] } });
    }
    default: throw new Error("Unexpected request in fixture");
  }
};
