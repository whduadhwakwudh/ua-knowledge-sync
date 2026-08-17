# UA Knowledge API — 运维手册（Operations Runbook）

> 适用：feature/scaffold 分支。本文档只写操作步骤与安全边界，**不含任何密钥**：
> 不出现设备令牌明文、哈希或可复现的令牌示例。

## 1. 路径与目录约定

- **生产部署目录（服务主目录，必须是 ASCII 路径）**：`D:\ua-knowledge-sync`
  - 代码、`dist\server.js`、`runtime\devices.json`、`runtime\server.out.log`、`runtime\server.err.log` 都位于此。
- **开发 worktree（非 ASCII 路径）**：`D:\个人知识库\.worktrees\ua-knowledge-sync`
  - 仅用于开发与测试，**不用于生产部署**。计划任务、`start-hidden.vbs`、日志重定向一律引用 `D:\ua-knowledge-sync`，绝不指向 worktree。
- 服务以 `node D:\ua-knowledge-sync\dist\server.js` 运行，仅绑定回环 `127.0.0.1:8790`。

> **为什么必须用 ASCII 部署路径**：计划任务 / `wscript` / `cmd` 对非 ASCII 路径的解析在部分场景不可靠，且生产部署目录需要从代码库独立检出并就地 `npm run build`。固定 `D:\ua-knowledge-sync` 可同时满足「可预测路径」与「构建产物在部署目录」两个要求。

## 2. 服务环境变量（UA_*）

| 变量 | 说明 |
|---|---|
| `UA_VAULT_ROOT` | 必填。vault 根目录，真实路径：`D:\个人知识库`（仅路径，非机密） |
| `UA_TOKEN_STORE` | 设备令牌库，默认 `./runtime/devices.json`；自启脚本固定为 `D:\ua-knowledge-sync\runtime\devices.json` |
| `UA_BIND_HOST` | 仅回环：`127.0.0.1`（服务启动时拒绝非回环绑定） |
| `UA_PORT` | 默认 `8790`；严禁 `8787` / `3080`（DSH 占用，启动即被拒绝） |

其余可选变量见 `.env.example`（有默认值，未设置也可启动）。

## 3. 构建（生产部署前）

```powershell
cd D:\ua-knowledge-sync
npm ci
npm run build        # tsc -> dist\server.js 等
npm test
```

## 4. 启动 API

### 4.1 开机自启（计划任务，推荐）

```powershell
cd D:\ua-knowledge-sync
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1
```

- 创建任务 **`UA Knowledge API`**（ONLOGON、当前用户）→ `wscript.exe D:\ua-knowledge-sync\scripts\start-hidden.vbs`。
- 自启任务已存在时脚本**拒绝执行**；需要替换时加 `-Force`。
- 启动后 stdout/stderr 追加写入 `D:\ua-knowledge-sync\runtime\server.out.log` / `server.err.log`；`start-hidden.vbs` 内部已确保 runtime 目录存在。

```powershell
# 卸载自启（只删除该任务，任务不存在则提示并退出 0）
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ua-knowledge-sync\scripts\uninstall-autostart.ps1
```

### 4.2 手动启动（调试/临时）

```powershell
cd D:\ua-knowledge-sync
$env:UA_VAULT_ROOT    = 'D:\个人知识库'
$env:UA_TOKEN_STORE   = 'D:\ua-knowledge-sync\runtime\devices.json'
$env:UA_BIND_HOST     = '127.0.0.1'
$env:UA_PORT          = '8790'
node dist\server.js        # Ctrl+C（SIGINT）优雅退出
```

验证在线：`Invoke-RestMethod http://127.0.0.1:8790/v1/health` → `{"ok":true}`。

## 5. 停止 / 回滚 API

```powershell
# 停止 8790 上的服务进程（先校验命令行含 ua-knowledge-sync，不符则拒绝）
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ua-knowledge-sync\scripts\rollback.ps1

# 停止并同时删除自启任务
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ua-knowledge-sync\scripts\rollback.ps1 -RemoveTask
```

安全机制（fail closed）：

1. `Get-NetTCPConnection -LocalPort 8790 -State Listen` 找到监听进程；
2. 用 `Win32_Process CommandLine` 校验命令行**包含 `ua-knowledge-sync`**，否则输出通用错误并**拒绝停止**（防止误杀其它进程）；
3. 只 `Stop-Process -Id` 该 PID；`-RemoveTask` 时再删除任务 `UA Knowledge API`。

rollback **绝不**触碰 DSH 资源；输出已脱敏（只含服务名、端口与 PID）。

## 6. 设备令牌管理

明文令牌**只在创建时打印一次**，且仅打印到终端。打印后立即保存，任何日志、文档、聊天记录都不得再出现令牌。

```powershell
cd D:\ua-knowledge-sync
npm run token -- create --label "desktop"   # 输出一行明文令牌 + 警告（仅此一次）
npm run token -- list                        # 设备列表（表格）
npm run token -- list --json                 # machine-readable
npm run token -- revoke --id <device-id>     # 撤销设备
```

- 令牌格式：`uak_` 前缀 + 43 位 base64url 随机字符；**本手册不展示任何真实或示例令牌**。
- 令牌库 `runtime\devices.json` **只存 SHA-256 哈希**，不存明文；撤销后立即失效（验签返回 401）。
- 疑似泄露时：`revoke` 该设备并重新 `create`，再在所有客户端更新令牌。

## 7. 公网烟雾测试 public-smoke

`scripts\public-smoke.ps1` 是**只读**端到端冒烟测试（默认目标 `https://kb-api.ghhvn22.online`）：

```powershell
$env:UA_DEVICE_TOKEN = '<你的设备令牌>'
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ua-knowledge-sync\scripts\public-smoke.ps1
```

要点：

- 令牌**只能**通过环境变量 `UA_DEVICE_TOKEN` 传入；脚本**不接受命令行参数形式的令牌，也绝不打印令牌**。
- 脚本会**先**运行 DSH 只读守卫 `scripts\dsh-regression.ps1`（相对脚本自身目录定位），守卫失败即中止。
- 检查项：未认证 `/v1/manifest` → 401；无效令牌 `/v1/manifest` → 401；`/v1/health` → 200 且正文严格 `{"ok":true}`；携带真实令牌 `/v1/manifest` → 200 且 `schemaVersion=1`，只打印 revision 前 12 位、条目数与耗时毫秒。
- 全部通过退出 0，任一失败退出 1，每项一行 `[PASS]/[FAIL]`。
- 自定义目标：`-ApiBaseUrl 'https://your-origin'`。

## 8. 回滚演练（Rollback Drill）

1. **守卫生效**：`npm run guard:dsh`（应全 PASS）。
2. 记录状态：`git -C D:\ua-knowledge-sync status`；确认服务在线：`Invoke-RestMethod http://127.0.0.1:8790/v1/health`。
3. 执行回滚：`scripts\rollback.ps1` → 输出仅提及知识库服务与 PID，退出码 0。
4. 验证端口释放：`Get-NetTCPConnection -LocalPort 8790 -State Listen` 无结果。
5. （可选）移除自启：`scripts\rollback.ps1 -RemoveTask`，再确认：`schtasks /Query /TN "UA Knowledge API"` 报不存在。
6. **守卫生效（复检）**：再次 `npm run guard:dsh`，仍应全 PASS —— 证明本次操作未影响 DSH。
7. 如需重新上线：按第 4 节启动，再 `scripts\public-smoke.ps1` 全 PASS。

## 9. DSH 无回归边界（最高优先级）

DeepSeek Harness 拥有端口 **8787**（网关）与 **3080**（Web UI），并通过 **dsh-gateway** cloudflared 隧道对外服务。任何运维操作：

- **绝不**绑定、占用或探测端口 8787 / 3080；
- **绝不**启动 / 停止 / 重配 / 重启 DSH 进程、任务或隧道；
- **绝不**写入 `C:\Users\32416\.cloudflared\config.yml` 或任何 DSH 配置文件；
- 本仓库对 DSH **只读**：`scripts\dsh-regression.ps1` 仅检查本地 8787 健康、公网登录页 200 与隧道连接数，从不改动；
- 每次操作**前后**各运行一次 `npm run guard:dsh`，退出码必须为 0。

## 10. 日志与诊断

- 自启日志（追加）：`D:\ua-knowledge-sync\runtime\server.out.log`（stdout）、`server.err.log`（stderr）。
- 服务启动失败只输出一行通用错误（`server failed to start`），不泄露配置/路径/密钥；结合 err.log 排查（如 dist 未构建、端口被占）。
- 端口占用：`Get-NetTCPConnection -LocalPort 8790 -State Listen | Select-Object OwningProcess`。
- 令牌库：`D:\ua-knowledge-sync\runtime\devices.json`（只存哈希；不要提交、不要外发）。

## 11. 部署脚本注意事项（2026-08-17 实测）

- **`start-hidden.vbs` 必须是 UTF-16 LE + BOM 编码**。WSH 的 VBScript 引擎不认 UTF-8 BOM（cscript 报"无效字符"），而本文件含非 ASCII vault 路径（`D:\个人知识库`）。若被误存为 UTF-8，自启将完全失效；静态测试 `test/public-smoke.static.test.ts` 有编码断言（首两字节 `FF FE`）防止回归。
- 修改 VBS 时请保持 UTF-16 LE + BOM；可用 `node -e` 或 PowerShell 写入时指定 `UnicodeEncoding($false, $true)`。

## 12. 响应头与 manifest 缓存行为

- 所有响应带 `X-Content-Type-Options: nosniff`。
- `/v1/manifest` 返回 `Cache-Control: no-store`（客户端绝不缓存 manifest）。
- `/v1/documents/:id` 与 `/v1/artifacts/:id` 返回 `Cache-Control: private, max-age=0, must-revalidate`（新鲜度由 ETag/304 条件请求决定）。
- manifest 构建有**指纹缓存**（`src/manifest-cache.ts`）：按允许列表文件的 `路径:size:mtime` 生成目录指纹 + 5 秒 TTL；vault 未变时复用缓存，不读文件内容。任何增删改都会改变指纹而失效。纯逻辑层，不影响 `buildManifest` 正确性。