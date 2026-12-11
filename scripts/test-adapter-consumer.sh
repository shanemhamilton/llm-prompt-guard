#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "$0")/.." && pwd -P)"
consumer_dir="$(mktemp -d)"
trap 'rm -rf "$consumer_dir"' EXIT

(cd "$project_dir" && npm pack --ignore-scripts --pack-destination "$consumer_dir" --loglevel error >/dev/null)
cp "$project_dir"/tests/adapter-consumer/* "$consumer_dir/"
cd "$consumer_dir"
printf '{"private":true}\n' > package.json
npm install --ignore-scripts --no-package-lock --no-audit --no-fund ./*.tgz \
  express@5.3.0 @types/express@5.0.6 "hono@${HONO_VERSION:-5.0.1}" ai@5.0.298 @types/json-schema@7.0.15 \
  @langchain/core@1.5.4 @modelcontextprotocol/sdk@1.32.2

node "$project_dir/node_modules/typescript/bin/tsc" \
  --strict --declaration --target ES2022 --module NodeNext consumer.mts
node consumer.mjs
node commonjs.cjs
