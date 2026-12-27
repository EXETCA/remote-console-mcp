# MCP 等待事件通知（异步唤醒）改进议案

- 文档编号：P-2026-12-27-01
- 状态：待评审（未改动代码）
- 范围：`remote-console-mcp`（服务端 + MCP 工具 + Web API）、`remote-console-gui`、`src/ui.html`
- 核心诉求：agent 发送已知耗时较长的命令/工具序列（如 `bitbake`、整机重启、U-Boot 停留）后，**可以预设关键字/正则/静默条件与超时**，由服务端在条件满足时把结果交回或唤醒 agent，**不再让 agent 反复调用 `session_read` / `watcher_alerts` 轮询**。

---

## 1. 现状与问题

### 1.1 现有相关能力（代码事实）

| 能力 | 位置 | 现状 | 对「异步唤醒」的不足 |
|---|---|---|---|
| `session_exec.wait_for_regex` | `src/mcp.rs:855-991`（匹配循环 918-954） | 发命令后在**同一次调用内**按 50ms 切片读输出，命中正则或 `wait_ms` 到期返回 | 只能覆盖单条命令、单次调用；超时不区分「命中/未命中」；等待期间持有 `sess_arc.lock()` 直到返回 |
| `session_read` | `src/mcp.rs:1058-1104` | 阻塞读 `timeout_ms`（默认 500ms）的终端输出 | agent 必须周期性调用，即「轮询」；每次读取还会产生 `kind=read` 的 out 事件 |
| `watcher_add / watcher_list / watcher_alerts` | `src/mcp.rs:2157-2211`；`src/session.rs:1240-1332` | 规则匹配写入内存 `alerts`，可选 `auto_flush` 归档 | **只记录不通知**；无超时、无阻塞等待、无游标续等；且 `check_watchers` 只在 `record_event_raw` 的 out 事件上执行（`session.rs:651-655`） |
| 输出进入事件流的时机 | `session.rs:551-660`；`session.rs:668-674`；`web.rs:101-127` | 只有有人调用 `session.read()`（`session_exec`/`session_read`/GUI「自动轮询输出」/Web `readNow`）时才 `record_event_raw` 写入历史并广播 | **没有服务端常驻输出泵**：无人读取时，终端输出只停在各自后端的读缓冲里，`broadcast::Sender`/SSE/Watcher 都看不到。`session_wait` 若要靠事件流触发，必须先补输出泵 |
| SSE `/api/sessions/{id}/events` | `src/web.rs:101-127` | 订阅 `entry.tx` 推给浏览器 | 仅供 UI 展示，不构成对 agent 的唤醒通道 |
| `record_event_raw` | `src/session.rs:551-660` | 写 `HistoryBuffer` → `entry.tx.send` → `check_watchers` | `check_watchers` 每次匹配都 `Regex::new` 重编译；匹配为整条事件 `content`，跨 chunk 切分的关键字会漏检 |

### 1.2 三个关键缺口

1. **没有服务端输出泵**：长时间运行时 agent 不读，输出就不进历史、不触发 watcher。
2. **没有「可等待的触发器」**：watcher 只落库到 `alerts` 队列，不阻塞、不推送、不超时；`wait_for_regex` 绑死在一次 `session_exec` 里且占用会话锁。
3. **没有唤醒通道**：agent 侧目前唯一稳定可见的是「工具调用返回」，所以异步唤醒必须至少有一个「agent 发起一次、条件满足才返回」的调用；MCP 服务端主动通知（`notifications/*`）只能作为客户端支持时的增强。

---

## 2. 目标与非目标

**目标**
- 一次调用即可等待长任务：支持 **关键字/正则、输出静默（quiescence）、超时、会话关闭/EOF、Bug 类错误关键字** 触发。
- 支持**异步句柄**：`session_exec` 以后台模式立即返回 `wait_id`，agent 随后用 `wait_result` 长轮询取结果；等待期间可取消、可查询、可续等（游标 `event_cursor`）。
- **不丢输出、不长时间占会话锁**：输出泵持续落事件，历史与 SSE 实时可见。
- 超时返回明确 `status=timeout` + `elapsed_ms` + `tail_output` + `next_cursor`，agent 不把「等超时」误判为成功。
- 复用/扩展现有 `WatcherRule` 体系，`watcher_*` 旧 API 向后兼容。
- 等待中的 waiter、命中、超时在 GUI / Web UI 可见。

**非目标**
- 不改变终端读写语义与已有工具名；不引入外部消息队列/Redis；不要求 WorkBuddy 客户端立刻支持 MCP 服务端通知才能工作。

---

## 3. 总体设计

### 3.1 架构

```
             ┌──────────────────── remote-console-mcp ────────────────────┐
 agent       │                                                             │
 ── tool ──▶ │  session_exec(async) / session_wait / wait_result           │
             │      │  创建 / 查询                                               │
             │      ▼                                                      │
             │  WaitRegistry（WaitSub：patterns + quiet_ms + timeout + 状态）   │◀── watcher_add 兼容映射
             │      ▲   notify / watch 通道（tokio Notify + broadcast）       │
             │      │                                                      │
 ┌─────────┐ │  OutputPump（每会话一个 reader task，唯一 read owner）          │
 │ backend │─┼─▶ read(≤200ms) ─▶ record_event_raw(out) ─▶ HistoryBuffer     │
 │ SSH/串口 │ │      │                  │                       │             │
 └─────────┘ │      │                  ├─▶ entry.tx.broadcast ─▶ SSE (UI)   │
             │      │                  └─▶ evaluate_waits(滑动窗口 tail 8KB)  │
             │      │                                                      │
             │  session_read / session_exec(sync) 改为按游标从事件流取输出（兼容旧行为）│
             └─────────────────────────────────────────────────────────────┘
```

### 3.2 输出泵（OutputPump，P0 必做）

- `SessionEntry` 增加 `pump: Option<OutputPumpHandle>`；连接建立后（或 `MCP_OUTPUT_PUMP=auto` 时在首个 wait/watch/SSE 订阅时）启动一个异步任务：
  - 短读循环：`guard.read(200ms)` → 非空则 `record_event_raw(session, "system"|"ai", "out", "pump", ...)`；
  - 合并节流：写事件前把 50ms 内的多个 chunk 合并为一条（默认阈值 `256B / 50ms`，可配），避免高频进度条刷爆 `HistoryBuffer`；
  - 退出条件：会话关闭 / EOF / `read` 返回错误；退出时向所有 `wait_id` 广播 `closed`。
- **读归口**：pump 启动后，`session_exec` / `session_read` 不再直接 `guard.read()`，而是按 `after_id` 从 `HistoryBuffer`/`broadcast` 里取 `direction=out` 的事件（`session_exec` 记录 `in` 事件的 `event_id` 作为起点）。这样：
  - 不会出现「pump 把输出吃掉，agent 读到空」；
  - `session_exec.wait_for_regex` 与 `session_read` 仍保持原签名与返回格式；
  - 多个 waiter / GUI / Web 同时看同一路输出互不抢占。
- 兼容开关：`MCP_OUTPUT_PUMP=off|auto|on`（默认 `auto`：有等待/UI 订阅时启用）。关闭时退回旧路径（read 时顺带评估 waiters，不保证无人读时触发）。

### 3.3 等待订阅 WaitSub（替代/扩展 WatcherRule）

在 `WatcherRule` 基础上扩展（旧字段保留，`/api/watchers` 与 `watcher_add` 仍可用）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | String | `wait-xxxxxxxx` |
| `name` | Option\<String\> | 语义化名称（如 `bitbake-done`） |
| `session_id` | Option\<String\> | 为空表示跨会话监听 |
| `patterns` | Vec\<Trigger\> | 每条含 `pattern`、`is_regex`、`case_sensitive`、`source`=`out`（默认）\|`any`、可选 `label` |
| `match_mode` | `any`\|`all`\|`sequence` | 默认 `any`；`sequence` 用于「先出现 A 再出现 B」 |
| `quiet_ms` | Option\<u64\> | 静默触发：有新输出且停止 `quiet_ms` 毫秒 → 命中（未知任务兜底） |
| `debounce_ms` | Option\<u64\> | 命中去重冷却，默认 500ms |
| `timeout_ms` | Option\<u64\> | 等待超时；服务端硬上限 `WAIT_MAX_MS`（默认 120000） |
| `expires_at` | DateTime | 异步句柄 TTL（默认 10 分钟，可续） |
| `cursor_event_id` | u64 | 起点游标，用于续等不重复返回旧事件 |
| `context_before / context_after` | usize | 命中后附带的上下文事件条数（默认 2 / 4） |
| `on_match` | `{ auto_flush, notify }` | 命中后是否归档、推送通道 |
| `preset` | Option\<String\> | 预置模板名（见 3.6） |
| `owner_agent_id` | Option\<String\> | 多 agent 隔离 |
| `state` | `armed`/`matched`/`timeout`/`closed`/`cancelled` | 查询与 UI 展示 |

**匹配规则**
- 只对 `direction == "out"` 的事件匹配（可配 `source=any`）；默认忽略 `in`（命令回显）避免自触发。
- 跨 chunk 关键字：对每个 session 维护 `tail: String`（最近 8KB，按字符边界截断），匹配文本 = `tail + 当前 chunk`，解决 `all suc` + `ceeded` 被拆开的情况。
- 正则编译缓存：规则创建时 `Regex::new` 预编译并存入规则，不再每事件重编译。
- 命中后写入 `alerts`（复用现有 `WatcherAlert`，加 `wait_id` 字段）并唤醒等待者；`quiet_ms` 通过每个 session 一个 `sleep_until` / `Notify` 计时器实现。

### 3.4 唤醒/通知通道（分层，逐级增强）

| 层 | 机制 | 何时用 | 依赖 |
|---|---|---|---|
| A | **同步长轮询工具** `session_wait` | 默认路径；一次调用阻塞到命中/超时/关闭 | 无，任何 MCP 客户端可用 |
| B | **异步句柄** `session_exec(async)` + `wait_result`（长轮询） | 调用方不想被单次调用困太久，或命令发送与等待分离（批处理） | 无 |
| C1 | **MCP 进度通知** `notifications/progress`（阻塞期间心跳与尾部输出） | 保持 HTTP 连接活跃、客户端显示进度 | 客户端需带 progressToken 并支持 |
| C2 | **MCP 日志/自定义通知** `notifications/message`（logger=`remote-console.wait`） | 客户端支持服务端通知时的即时唤醒 | 客户端支持度待验证 |
| C3 | **Web 推送** `/api/waits/events` SSE + GUI/Web 浮层提醒 | 人工观察 / 后续交给外部编排器 | 仅 UI |
| C4 | 可选 `webhook_url`（命中/超时 POST JSON） | 外部编排器/CI 集成 | 仅 P2 |

> 说明：当前 agent 只有在「工具调用返回」时才能看到新内容，所以 A/B 是可靠唤醒兜底；C 层属于增强，不阻塞 P0/P1 交付。

### 3.5 工具接口草案

#### (1) `session_wait`（P0，一次调用等待）

```jsonc
// args
{
  "session_id": "sess-a1b2",          // 可空：仅配合 wait_id 续等时可省略
  "keywords": ["all succeeded", "ERROR:", "Summary:"], // 关键字（字面量）或与 regex 二选一
  "regex": null,
  "case_sensitive": false,
  "preset": null,                      // 可选："bitbake" | "shell_prompt" | "reboot" ...
  "quiet_ms": null,                    // 输出静默触发
  "timeout_ms": 30000,                 // 本次阻塞上限（服务端 clamp 到 WAIT_MAX_MS）
  "since_event_id": 128,               // 游标；缺省取当前末尾（只等之后的新输出）
  "context_after": 4,
  "max_chars": 12000,
  "read_as_hex": false,
  "agent_id": "ai"
}
// 返回（命中）
{
  "status": "matched",
  "session_id": "sess-a1b2",
  "matched_pattern": "ERROR:",
  "matched_event_id": 146,
  "elapsed_ms": 8421,
  "output": "...关键输出尾部（head+tail 截断）...",
  "events": [ /* 命中上下文事件，含 id/timestamp/kind/snippet */ ],
  "next_cursor": 146,
  "hint": "命中关键字；可继续 session_wait(since_event_id=146) 等待后续输出"
}
// 返回（超时，非错误）
{
  "status": "timeout",
  "session_id": "sess-a1b2",
  "elapsed_ms": 30000,
  "matched_pattern": null,
  "new_events": 12,
  "output": "...期间新增输出尾部...",
  "next_cursor": 140,
  "still_running": true,             // 会话仍 active
  "hint": "未命中关键字；任务可能仍在跑，可用 since_event_id=140 继续等待，或先 session_history 查看"
}
```

#### (2) 异步执行：`session_exec` 扩展参数（P1）

在现有 `SessionExecArgs`（`src/mcp.rs:81-98`）增加：

| 参数 | 默认 | 说明 |
|---|---|---|
| `async_mode` | false | true 时发完命令立即返回，不阻塞等输出 |
| `wake_keywords` / `wake_regex` / `preset` | null | 自动注册 `WaitSub` |
| `wake_timeout_ms` | 600000 | 异步等待总时限（仅影响 waiter 超时提示，不限制单次 `wait_result`） |
| `quiet_ms` | null | 静默唤醒 |
| `on_timeout` | `"notify"` | `"notify"` 返回 timeout 结果；`"close"` 不处理 |

```jsonc
// session_exec(async_mode=true, wake_keywords=["all succeeded","ERROR:","Summary:"])
{
  "status": "started",
  "session_id": "sess-a1b2",
  "wait_id": "wait-3f9a1c2d",
  "event_cursor": 128,
  "next_tool": "wait_result",
  "hint": "wait_result(wait_id=\"wait-3f9a1c2d\", timeout_ms=30000) 获取命中或超时结果"
}
```

#### (3) `wait_result` / `wait_cancel` / `wait_list`（P1）

- `wait_result { wait_id, timeout_ms=30000, since_event_id?, max_chars? }`：长轮询；状态 `matched|timeout|closed|cancelled|pending`；`pending` 仅在 `timeout_ms` 内无变化时返回，**可反复调用**（每次只占用一个等待期，不再高频轮询）。
- `wait_cancel { wait_id }`、`wait_list { session_id? }`。
- `wait_create { ...与 session_wait 同字段... }`：仅注册不阻塞（供不使用 `session_exec(async)` 的场景）。

#### (4) 现有 `watcher_*` 兼容

`watcher_add` 增加可选 `timeout_ms` / `quiet_ms` / `notify`；内部映射到 `WaitSub`（`state=matched` 落 alerts），旧调用行为不变。

### 3.6 预置关键词模板（`preset`）

| preset | 关键字/正则 | 适用场景 |
|---|---|---|
| `bitbake` | `all succeeded`、`ERROR:`、`Summary:`、`do_image_complete` | Yocto / OpenWrt 构建完成或失败 |
| `shell_prompt` | `(?m)(^|\n)[^\n]*[$#>] $`（可配排除关键字） | 普通命令返回提示符 |
| `login` | `login:`、`Password:`、`~ #`、`~ $` | 串口/SSH 登录 |
| `u_boot` | `=>`、`U-Boot SPL`、`Hit any key to stop autoboot` | U-Boot 中断/启动 |
| `linux_boot` | `login:`、`Kernel panic`、`reboot: Restarting system`、`Freeing unused kernel memory` | 内核启动 |
| `reboot` | `reboot: Restarting system`、`System halted`、`login:` | 整机重启 |
| `build_fail_fast` | `error:`、`fatal error:`、`undefined reference`、`Killed`、`No space left on device` | make/cmake/编译 |
| `idle_quiet` | 无关键词，`quiet_ms` 触发 | 不知道输出特征的长任务兜底 |

模板可由会话连接参数 `default_preset` 或 profile 预设，也可在 `session_wait` / `session_exec(async)` 显式传 `preset`。

### 3.7 并发、锁与资源约束（针对已知挂起事故）

- **等待期间不长期持会话锁**：P0 若由 `session_wait` 自己读，也只能每轮 `read(≤200ms)` 后释放锁；P1 由 OutputPump 独占读，等待者只监听事件总线（`broadcast` + `Notify`）。
- 不使用阻塞线程 `std::thread::sleep`；等待用 `tokio::select!`：`notify.notified()` / `timeout` / `entry.tx` 收到 `closed` / 请求取消。
- 单次阻塞 `timeout_ms` clamp 到 `[1000, WAIT_MAX_MS]`（默认 120000，可环境变量配置），避免超出 MCP 客户端工具调用超时导致客户端断连而服务端挂任务。
- 客户端断连/取消（rmcp 取消或 HTTP 连接断开）→ Future drop → `WaitGuard` 清理 armed waiter；`expires_at` 到期的异步句柄由后台清扫任务回收。
- 上限：单会话 waiter ≤ 16、全局 ≤ 256；`broadcast` 容量 256（`session.rs:28`），`Lagged` 时用 `get_history_since(cursor)` 回补，不丢事件。
- 超时/命中返回体截断沿用 `format_for_ai`（`session.rs:1585`），避免大输出撑爆上下文。

### 3.8 可观测性 / UI

- Web API：`GET /api/waits`（活动/最近 waits 列表与倒计时）、`/api/alerts` 增加 `timeout`、`closed` 记录的 alert 类型；可选 `GET /api/waits/events` SSE。
- GUI（`remote-console-gui`）：状态栏或侧栏显示「等待中 (N)」面板：wait_id、关键词、已等待/剩余时间、命中结果；可一键取消；命中/超时用状态栏提示 + 「告警」窗口记录。
- Web UI：现有「告警」按钮角标同时显示等待中数量；命中/超时弹 toast。

---

## 4. 典型时序（3.20 Yocto bitbake）

```
agent → session_exec(sess-a1b2, "bitbake openwrt-rock4d-image",
                     wait_ms=200, async_mode=true, preset="bitbake",
                     wake_timeout_ms=900000)
      ← {status:"started", wait_id:"wait-3f9a1c2d", event_cursor:128}

  [OutputPump 持续 read → record_event_raw(out) → evaluate_waits]
  [外部输出："Summary: 1 task ... failed" / "ERROR: ..." 命中 preset]

agent → wait_result(wait_id:"wait-3f9a1c2d", timeout_ms:30000)
      ← {status:"matched", matched_pattern:"ERROR:", matched_event_id:151,
         output:"...ERROR: ...\nSummary: ...", next_cursor:151}
```

若 30s 内未命中：`wait_result` 返回 `{status:"pending", elapsed_ms:30000, new_events:3, tail:"...", next_cursor:131}`，agent 可再调一次或先做别的事；**无需每 1.5s 轮一次 `session_read`**。

---

## 5. 改动点映射

| 模块 | 文件 | 改动 |
|---|---|---|
| 输出泵 | `src/session.rs` | `SessionEntry.pump`；pump 任务；`record_event_raw` 合并节流；读游标接口 `get_events_after(session_id, cursor, direction)` |
| 等待注册表 | `src/session.rs` | `WaitSub` 结构 + `WaitRegistry`（新增/查询/取消/清扫）；`check_watchers` 扩展为 `evaluate_waits`（预编译正则 + 滑动窗口 tail）；`WatcherRule` 兼容映射 |
| 兼容性读取 | `src/mcp.rs` | `session_exec` / `session_read` 在 pump 启用时从事件流取 out 事件；`async_mode` 新参数；新增 `session_wait` / `wait_result` / `wait_cancel` / `wait_list` / `wait_create` 工具；更新工具说明与 `session_exec` description |
| HTTP API | `src/web.rs` | `/api/waits`、`/api/waits/{id}`（取消）；`/api/watchers` 支持新字段；可选 `/api/waits/events` SSE |
| Web UI | `src/ui.html` | 等待中角标/面板、命中/超时 toast、取消按钮 |
| 原生 GUI | `remote-console-gui/src/main.rs` | 等待面板（wait_id / 关键词 / 倒计时 / 命中预览 / 取消），告警窗口展示 `WaitAlert` |
| 配置/文档 | `src/main.rs` 或常量 | `WAIT_MAX_MS`、`OUTPUT_PUMP_MODE`、`WAIT_TTL_SECS`、presets 表；README/工具说明同步 |

---

## 6. 分阶段实施计划

### P0 — 最小可用（先解决「不用轮询」）

1. `OutputPump` + `MCP_OUTPUT_PUMP=auto`；`record_event_raw` 节流合并；会话关闭广播。
2. `session_wait` 工具：关键字/正则/`preset`（先内置 4 个：`shell_prompt`、`bitbake`、`u_boot`、`reboot`）+ `quiet_ms` + `timeout_ms` + `since_event_id` + `closed` 触发。
3. 等待循环基于 `broadcast`/`Notify`，不占会话锁；`WAIT_MAX_MS` 默认 120s。
4. 单测/集成测试：
   - 关键字跨 chunk 切分仍命中；
   - 超时返回 `status=timeout` 且含 tail；
   - 会话关闭立即 `closed`；
   - 等待期间 `session_send` 不被锁阻塞；
   - `broadcast` Lagged 回补；
   - 请求取消后 waiter 清理（无泄漏）。
5. 验收：Yocto bitbake 长任务场景，agent 只需 `session_exec(async)` 一次 + `wait_result` 1–2 次即可拿到结果，期间 GUI 实时看到输出。

### P1 — 异步句柄与兼容统一

1. `session_exec(async_mode)`、`wait_result` / `wait_cancel` / `wait_list` / `wait_create`；游标续等与 `pending` 状态。
2. `watcher_add` 扩展 `timeout_ms/quiet_ms/notify`，内部统一到 `WaitSub`；alerts 增加 wait 相关类型。
3. 其余 presets（`login`、`linux_boot`、`build_fail_fast`、`idle_quiet`）；按 profile 配置 `default_preset`。
4. `/api/waits` + Web UI / GUI 等待面板与提醒。
5. 验收：agent 发 3 条长任务命令，只注册 waiter 即可并行等待；GUI 能看到活动 waiter 与命中。

### P2 — 推送增强与外部集成

1. MCP `progress` 心跳 + `notifications/message` 通知（客户端支持时即时唤醒）。
2. `/api/waits/events` SSE；可选 webhook。
3. 命中自动归档 / 自动附带 `session_history` 上下文；多会话聚合等待（`session_ids` 列表）。

---

## 7. 风险与待确认决策

| # | 问题 | 建议 | 需用户确认 |
|---|---|---|---|
| 1 | 常驻泵改变 `read` 归口，可能影响 `session_exec`/`session_read` 既有输出路径 | `MCP_OUTPUT_PUMP=auto` 灰度，保留 `off` 回退；先跑回归测试 | 是否接受 pump 作为默认 |
| 2 | 单次阻塞上限 | 默认 120s（客户端工具超时未知，先保守），长任务用 `wait_result` 续 | 客户端工具调用超时上限 |
| 3 | 服务端通知（notifications）优先级 | P2 再做，不阻塞 P0/P1 | 是否需要立即验证客户端通知能力 |
| 4 | 关键字大小写/回显干扰 | 仅匹配 `out`、默认忽略 `in`；`case_sensitive` 可配 | — |
| 5 | 是否默认开启 `auto_flush` | 默认关闭，仅命中写 alerts；`on_match.auto_flush` 显式开启 | — |
| 6 | 工具命名 | `session_wait` / `wait_result` / `wait_cancel` / `wait_list`；`session_exec` 加 `async_mode` | 命名是否 OK |
| 7 | 多 agent 共享等待 | waiter 带 `owner_agent_id`，默认仅 owner 可取结果 | 是否需要共享 |
