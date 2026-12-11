import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { DynamicTool } from "@langchain/core/tools";
import { wrapLanguageModel } from "ai";
import { MockLanguageModelV2 } from "ai/test";
import express from "express";
import { Hono } from "hono";
import { createGuard } from "llm-prompt-guard";
import { guardExpress } from "llm-prompt-guard/adapters/express";
import { guardHono } from "llm-prompt-guard/adapters/hono";
import { guardTool } from "llm-prompt-guard/adapters/langchain";
import { guardMcpClient } from "llm-prompt-guard/adapters/mcp";
import { guardMiddleware } from "llm-prompt-guard/adapters/vercel-ai";

interface ChatBody {
  prompt: string;
}

express().post<{ room: string }, { ok: boolean }, ChatBody>(
  "/chat/:room", express.json(), guardExpress({ mode: "block" }), (_req, res) => {
    res.json({ ok: true });
  }
);

const hono = new Hono();
hono.post("/required", guardHono({ requireField: true }), c => c.json({ ok: true }));
hono.post("/optional", guardHono(), c => c.json({ ok: true }));

for (const { path, body, status } of [
  { path: "/required", body: { prompt: "hello" }, status: 200 },
  { path: "/required", body: { prompt: null }, status: 400 },
  { path: "/required", body: {}, status: 400 },
  { path: "/required", body: null, status: 400 },
  { path: "/optional", body: null, status: 200 },
]) {
  const response = await hono.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  assert.equal(response.status, status);
  assert.deepEqual(await response.json(), status === 400 ? { error: "prompt_rejected" } : { ok: true });
}

const middleware = guardMiddleware();
wrapLanguageModel({ model: new MockLanguageModelV2({}), middleware });
const params = { prompt: [{ role: "user", content: "hello" }], temperature: 0.4 };
const transformed: typeof params = await middleware.transformParams({ params });
assert.equal(transformed, params);

const tool: DynamicTool<string> = guardTool(
  new DynamicTool<string>({ name: "echo", description: "Echo text", func: async text => text }),
  { wrapOutput: false }
);
assert.equal(await tool.invoke("hello"), "hello");

const client: Client = guardMcpClient(new Client({ name: "test", version: "1.0.0" }));
await client.close();

const legacyGuard = createGuard({
  extraPatterns: [{ pattern: /green swatch/, severity: "high", category: "color" }],
});
const request = { body: { prompt: "green swatch" }, userContext: "reader" };
let requestSeen = false;
guardExpress({
  guard: legacyGuard,
  onDetect: (_result, { req }) => {
    assert.equal(req, request);
    assert.equal(req.body?.prompt, "green swatch");
    assert.equal(req.userContext, "reader");
    requestSeen = true;
  },
})(request, { status: () => ({ json: () => undefined }) }, () => undefined);
assert.equal(requestSeen, true);

const context = {
  req: { json: async () => ({ prompt: "green swatch" }) },
  json: () => new Response(),
  set: () => undefined,
  userContext: "reader",
};
let contextSeen = false;
await guardHono({
  guard: legacyGuard,
  onDetect: (_result, { c }) => {
    assert.equal(c, context);
    assert.equal(c.userContext, "reader");
    contextSeen = true;
  },
})(context, async () => undefined);
assert.equal(contextSeen, true);
