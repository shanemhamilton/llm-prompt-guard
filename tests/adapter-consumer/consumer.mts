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
import { guardMiddleware, type GuardMiddleware } from "llm-prompt-guard/adapters/vercel-ai";

interface ChatBody {
  prompt: string;
}

export const expressRoute = guardExpress();
express().post<{ room: string }, { ok: boolean }, ChatBody>(
  "/chat/:room", express.json(), expressRoute, (_req, res) => {
    res.json({ ok: true });
  }
);

const hono = new Hono();
export const honoRoute = guardHono();
hono.post("/required", guardHono({ requireField: true }), c => c.json({ ok: true }));
hono.post("/optional", honoRoute, c => c.json({ ok: true }));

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

const legacyGuard = createGuard({
  extraPatterns: [{ pattern: /green swatch/, severity: "high", category: "color" }],
});
const params: Parameters<MockLanguageModelV2["doGenerate"]>[0] = {
  prompt: [{ role: "user", content: [
    { type: "text", text: "green swatch" },
    { type: "file", data: new Uint8Array(), mediaType: "text/plain" },
  ] }],
  temperature: 0.4,
};
let paramsSeen = false;
const middleware = guardMiddleware({
  guard: legacyGuard,
  mode: "flag",
  onDetect: (_result, { params: detectedParams }) => {
    assert.equal(detectedParams.temperature, 0.4);
    const { content } = detectedParams.prompt[0];
    assert.ok(typeof content !== "string");
    const part = content[1];
    assert.equal(part.type, "file");
    const file = part as Exclude<typeof part, { type: "text" }>;
    assert.equal(file.mediaType, "text/plain");
    assert.equal(detectedParams, params);
    paramsSeen = true;
  },
});
export const aiMiddleware = guardMiddleware();
wrapLanguageModel({ model: new MockLanguageModelV2({}), middleware: aiMiddleware });
const transformed: typeof params = await middleware.transformParams({ params });
assert.equal(transformed, params);
assert.equal(paramsSeen, true);

const legacyMiddleware: GuardMiddleware = {
  async transformParams({ params }) {
    return { prompt: params.prompt };
  },
};
const legacyParams = { prompt: [{ role: "user", content: "hello" }] };
assert.deepEqual(await legacyMiddleware.transformParams({ params: legacyParams }), legacyParams);

const tool: DynamicTool<string> = guardTool(
  new DynamicTool<string>({ name: "echo", description: "Echo text", func: async text => text }),
  { wrapOutput: false }
);
assert.equal(await tool.invoke("hello"), "hello");

const client: Client = guardMcpClient(new Client({ name: "test", version: "1.0.0" }));
await client.close();

const request = { body: { prompt: "green swatch" }, userContext: "reader" };
const response = { status: () => ({ json: () => undefined }) };
let parserError: unknown;
guardExpress()({ method: "GET" }, response, error => { parserError = error; });
assert.ok(parserError instanceof Error);
assert.match(parserError.message, /mount a body parser/);

let requestSeen = false;
guardExpress({
  guard: legacyGuard,
  onDetect: (_result, { req }) => {
    assert.equal(req, request);
    assert.equal(req.body?.prompt, "green swatch");
    assert.equal(req.userContext, "reader");
    requestSeen = true;
  },
})(request, response, () => undefined);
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
