const assert = require("node:assert/strict");
const { createGuard } = require("llm-prompt-guard");
const { guardTool, GuardBlockedError: ToolError } = require("llm-prompt-guard/adapters/langchain");
const { guardMiddleware, GuardBlockedError: MiddlewareError } = require("llm-prompt-guard/adapters/vercel-ai");

const guard = createGuard({
  extraPatterns: [{ pattern: /green swatch/, severity: "high", category: "color" }],
});
const tool = guardTool({ invoke: async text => text }, { guard });
const middleware = guardMiddleware({ guard });

async function main() {
  assert.equal(ToolError, MiddlewareError);
  await assert.rejects(() => tool.invoke("green swatch"), MiddlewareError);
  await assert.rejects(() => middleware.transformParams({
    params: { prompt: [{ role: "user", content: "green swatch" }] },
  }), ToolError);
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
