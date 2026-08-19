# ua-knowledge-sync

A minimal, local, read-only knowledge API for a Markdown vault (the personal
knowledge base). It publishes a deterministic manifest of vault documents and
artifacts and serves their bytes over authenticated HTTP — it never writes to
the vault.

The service defaults to **localhost-only** and refuses the DSH-protected
ports (8787 / 3080). For LAN self-hosting (a phone on the same Wi-Fi) set
`UA_BIND_HOST=0.0.0.0` — see the setup guide below.

## Quick start（零基础自建，中文）

小白从零搭建"电脑跑服务器 + 手机看自己笔记"的完整图文步骤：
[小白自建知识库服务器指南](docs/小白自建服务器指南.md)
（需要 Windows + Node.js，约 30 分钟，全程照做即可。）

## Routes

All routes are under the `/v1` prefix. `/v1/health` is public; everything else
requires a device token (`Authorization: Bearer <token>`).

| Route                    | Auth   | Description                                                    |
| ------------------------ | ------ | -------------------------------------------------------------- |
| `GET /v1/health`         | public | Liveness probe → `{ "ok": true }`                              |
| `GET /v1/manifest`       | bearer | Deterministic manifest of vault documents and artifacts        |
| `GET /v1/documents/:id`  | bearer | One Markdown document, streamed with ETag / byte-range support |
| `GET /v1/artifacts/:id`  | bearer | One artifact (e.g. APK), streamed with ETag / byte-range support |
| `POST /v1/ask`           | bearer | Knowledge-base assistant: composes the prompt with client-supplied context chunks and proxies to an OpenAI-compatible LLM |

Route 404s are generic — no path or policy detail is ever echoed. Tokens are
stored as SHA-256 hashes only; the plaintext token is printed once at creation.

## Environment variables

| Variable                | Required | Default                 | Notes                                              |
| ----------------------- | -------- | ----------------------- | -------------------------------------------------- |
| `UA_VAULT_ROOT`         | yes      | —                       | Path to the vault to serve (e.g. `<vault-root>`).  |
| `UA_TOKEN_STORE`        | no       | `./runtime/devices.json`| Token store path. Must NOT be inside the vault.    |
| `UA_BIND_HOST`          | no       | `127.0.0.1`             | Loopback only: `127.0.0.1`, `::1` or `localhost`.  |
| `UA_PORT`               | no       | `8790`                  | Never `8787` or `3080` (DSH-protected).             |
| `UA_MARKDOWN_MAX_BYTES` | no       | `5242880`               | Per-document size limit (5 MB).                    |
| `UA_APK_MAX_BYTES`      | no       | `262144000`             | Per-artifact size limit (250 MB).                  |
| `UA_LLM_API_KEY`        | no       | —                       | LLM provider key; without it `/v1/ask` returns 503.|
| `UA_LLM_BASE_URL`       | no       | `https://api.deepseek.com` | OpenAI-compatible chat completions base URL.    |
| `UA_LLM_MODEL`          | no       | `deepseek-chat`         | Model id for the assistant.                        |
| `UA_LLM_TIMEOUT_MS`     | no       | `60000`                 | LLM upstream timeout.                              |

All `UA_*` variables can be supplied via environment or a `.env` file next to
the deploy directory (explicit environment values win). See `.env.example` for
a commented template.

## Build, test, run

```bash
npm install
npm run build     # tsc → dist/
npm test          # vitest (unit + app.inject() integration, no real server)
npm start         # node dist/server.js  (npm run dev for tsx src/server.ts)
```

The server reads `UA_*` from the environment, validates them (failing closed),
and listens only on the validated loopback host/port. `SIGINT`/`SIGTERM`
trigger graceful shutdown via `app.close()`. Startup failures print a single
generic line — never config values, paths or secrets.

## Device tokens

```bash
npm run token -- create --label "desktop"     # prints the plaintext once
npm run token -- list                          # tabular list of devices
npm run token -- list --json                   # machine-readable list
npm run token -- revoke --id <device-id>       # revoke a device
```

## DSH no-regression boundary

The DeepSeek Harness host owns port **8787** (gateway) and port **3080** (web
UI), served publicly through the **dsh-gateway** cloudflared tunnel. This
project must never:

- bind or otherwise use ports `8787` / `3080`;
- bind any non-loopback interface;
- start, stop, reconfigure or restart DSH processes, tasks or the tunnel.

The read-only guard `scripts/dsh-regression.ps1` verifies the gateway (local
and public origin) and the tunnel's connectors. Run it **before and after**
any work here:

```bash
npm run guard:dsh
```

It exits `0` when all checks pass and `1` on any failure. Treat a guard
failure as a blocker — do not continue until DSH is healthy again.