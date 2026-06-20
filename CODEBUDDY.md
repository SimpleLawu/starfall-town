# CODEBUDDY.md

This file provides guidance to CodeBuddy Code when working with code in this repository.

## 项目概述

星落镇（Starfall Town）——为腾讯云黑客松赛题三（叙事类游戏）开发的奇幻 RPG 文字冒险网页游戏。融合经营模拟、剧情驱动、开放探索、钓鱼、采集、随机事件等玩法。

技术栈：原生 HTML + CSS + JavaScript（Canvas 2D），自研渲染引擎，无前端框架、无构建工具、无打包步骤。`game.js` 单文件约 25000 行，承载全部游戏逻辑。

## 常用命令

```bash
# 启动游戏服务器（同时提供静态文件 + 后端 API）
node server.js
# 然后浏览器打开 http://localhost:3000

# 语法检查（无测试框架、无 lint 配置，这是唯一的静态校验手段）
node --check game.js
node --check server.js
```

无 `package.json`、无 npm 依赖、无测试套件、无构建步骤。Node.js v22 可直接运行。

## 架构

### 三大源文件

- `server.js`（740 行）——纯 Node.js `http` 模块实现，不依赖 Express。提供静态文件服务 + 后端 API。
- `index.html`（1869 行）——HTML 结构 + CSS（`:root` 内全部主题变量）+ 内联诊断脚本。
- `game.js`（25753 行）——所有游戏逻辑、数据表、引擎类、渲染、音频、存档。**全局作用域单脚本**，无模块化。

### 服务器（`server.js`）

- **存储**：纯内存（`users` / `sessions` / `rateLimitMap` / `actionLogs`）。重启即丢失，无数据库。
- **鉴权**：PBKDF2-SHA512（10000 轮）密码哈希 + 48 字节随机 token，5 次错误锁定 15 分钟，会话 30 分钟超时。
- **API 路由**（`handleAPI`）：
  - `/api/auth/{register,login,logout,session}`
  - `/api/data/{save,load,verify}` ——存档结构校验 + HMAC-SHA256 完整性签名 + 异常数值变化检测
  - `/api/security/{report,logs}`、`/api/system/status`
- **安全特性**：速率限制（10 req/s/IP）、请求体 1MB 上限、XSS 转义（`sanitize`）、路径穿越防护、CORS `*`。
- 修改存档字段时，必须同步更新 `validateSaveData()`（结构校验）与 `detectAnomalousChanges()`（阈值检测）。

### 前端入口（`index.html`）

- 布局：左侧 `#scene-panel`（`#scene-canvas` + `#weather-canvas`）承载场景渲染；右侧 `#interaction-panel` 含 14 个 tab（对话/背包/装备/任务/关系/技能/图鉴/成就/统计/养殖/寻宝/世界观/安全/占卜）。
- 顶层覆盖层：`#intro-cinematic`（开场动画）、`#cutscene-overlay`（过场）、`#battle-overlay`（战斗）、`#tutorial-overlay`（新手引导）。
- 底部诊断脚本（`diagnostic` IIFE）每 2 秒检查 canvas 像素，若全黑则强制重绘——**这是兜底机制，不要删除**。

### `game.js` 内部结构（按 `// ==================== XXX ====================` 横幅划分）

**数据表（顶层 const）**：`WORLD_SETTING`、`LORE_CODEX`、`PASSERBY_DATABASE`、`PASSERBY_LOCATIONS`、`NPC_DATABASE`、`LOCATIONS`（约 913 行）、`QUEST_DATABASE`（约 1196 行）、物品/技能/同伴/装备/炼金/分支对话/心事件/延迟后果/占卜等。

**核心类**：
- `GameState`（约 3720 行）——所有玩家状态字段集中地。新字段必须在此初始化。
- `GameController`（约 8093 行）——UI 总控、事件绑定、面板渲染入口。构造时串联所有子系统。
- `DialogueEngine`（约 7093 行）——关键词匹配的伪 AI 对话生成。
- `BattleSystem`（约 20132 行）——回合制战斗 + 技能冷却 + 连招。
- `WeatherSystem`（约 20921 行）——雨/雪/雾粒子动画。
- `MusicSystem`（约 20711 行）/ `playSound`（约 19449 行）——Web Audio API 程序化生成音效与 BGM。
- `CinematicSystem`（约 21654 行）——开场星空动画与过场。
- `AdventurerGuild`（约 21376 行）——每日任务、赏金、公会等级。
- `SecuritySystem`（约 6013 行）——客户端侧的输入校验、XSS 过滤、与服务端同步存档。
- `EnhancedSystems`（约 6776 行）——分支对话运行时、延迟后果触发、心事件。
- `CreativeSystems`（约 5760 行）——占卜、天气联动加成。

**渲染管线**：`drawScene(location)`（约 16550 行）分发到各 `drawXXX(ctx, w, h)` 函数（`drawPlaza`、`drawForest`、`drawCave` 等）。`drawNpcCharacter`、`drawPasserbyNpcs`、`drawPlayer`、`drawMiniMap` 为通用绘制工具。

**主循环**：`DOMContentLoaded`（约 22622 行）→ `new GameController()` → `requestAnimationFrame(animateScene)`（约 23305 行）。`animateScene` 每帧调用 `updatePlayerMovement` / `tickPasserby` / `tickNpcs` / `tickForestAnimals` / `drawScene` / `weather.resize` / `updateWorldEvents`，**每个子调用都独立 try/catch，外层再 try/catch，确保 RAF 循环永不中断**——修改时保留此模式。

**存档**：`saveGame(gs)`（约 21021 行）→ `localStorage['starfall_save']` + `localStorage['starfall_save_hash']`。恢复在 `DOMContentLoaded` 内（约 22643 行）。**新增 `GameState` 字段时，必须同步更新 `saveGame()` 序列化与 DOMContentLoaded 反序列化两处**，否则存档丢失数据。NG+ 数据走 `localStorage['starfall_ngplus']`。

### NPC 与资源

- NPC 头像图片位于 `generated-images/npc/`，由 `NPC_DATABASE[xxx].image` 字段引用；`getNpcImage()`（约 17667 行）负责加载。
- 背景/怪物图：`generated-images/` 根目录。
- 这些 PNG 是 AI 预生成素材，文件名带时间戳，**不要重命名**（会被 NPC 数据库引用断裂）。

## 编辑约定

- **不要拆分 `game.js`**。延续 `// ==================== 区域名 ====================` 横幅惯例新增代码。
- 顶层函数与类均挂在全局作用域（`window.game`、`window.game.gs`、`drawScene`、`LOCATIONS` 等）。`index.html` 诊断脚本依赖这些全局名，保留。
- 历史遗留：`NPC_INTERACTION_RESPONSES` 末尾（约 4873–4874 行）曾有冗余 `};` 引发语法错误，编辑该区域时注意闭合。
- 渲染兜底链：`drawScene` → `animateScene` 内 try/catch → `ensureSceneDrawn`（4 个延迟保险）→ HTML 诊断脚本。任何一环出错下一环会接管，**修改时不要破坏链式兜底**。
- `server.js` 无数据库，新增字段需同时改 `validateSaveData` / `detectAnomalousChanges` / 客户端 `SecuritySystem` 三处。
- 修改右栏 tab 时，注意 `GameController.switchPanel` → `renderPanel` 的分发路径，以及 `index.html` 中 `.panel-tab[data-tab]` 的对应关系。
