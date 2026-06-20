# 星落镇 - 奇幻RPG文字冒险游戏

## 项目简介
这是一个基于 Canvas 的奇幻 RPG 文字冒险网页游戏。玩家在"星落镇"世界中探索、与NPC互动、完成任务。

## 项目文件结构

```
├── index.html          # 游戏主页面（HTML + CSS + 诊断脚本）
├── game.js             # 游戏核心逻辑（约1.3MB，完整游戏代码）
├── server.js           # 简易HTTP服务器（Node.js）
├── 作品介绍.html        # 游戏介绍页
├── generated-images/   # AI生成的游戏素材图片
│   ├── fantasy_RPG_game_background_*.png   # 游戏背景
│   ├── a_dark_shadow_creature_monster_*.png # 怪物图
│   └── npc/            # NPC头像
│       ├── A_beautiful_young_female_bard_*.png
│       ├── A_cool_elegant_young_Chinese_f_*.png
│       ├── A_handsome_middle_aged_male_me_*.png
│       ├── A_mysterious_hooded_figure__fa_*.png
│       ├── A_rugged_old_male_blacksmith___*.png
│       ├── A_wise_elderly_Chinese_man_in__*.png
│       ├── portrait_of_an_elderly_Chinese_*.png
│       ├── portrait_of_a_mystical_female__*.png
│       ├── portrait_of_a_rugged_male_boun_*.png
│       └── portrait_of_a_young_female_app_*.png
└── README_项目说明.md   # 本文件
```

## 运行方式

1. 确保安装了 Node.js
2. 在项目目录下运行：
   ```
   node server.js
   ```
3. 打开浏览器访问：`http://localhost:3000`

## 技术栈
- 前端：原生 HTML + CSS + JavaScript (Canvas 2D)
- 后端：简易 Node.js HTTP 静态文件服务器
- 游戏引擎：自研 Canvas 2D 渲染引擎

## 游戏功能
- 多场景探索（中央广场、酒馆、森林、公会等）
- NPC 对话系统
- 任务系统
- 战斗系统
- 天气系统
- 开场动画（intro cinematic）
- 玩家移动（WASD/方向键）
- 路人/NPC AI 移动
- 动态世界事件

## 已知修复
- 修复了 game.js 第4874行多余的 `};` 语法错误
- 增强了 drawScene、animateScene 的错误处理
- 增强了 ensureSceneDrawn 的兜底逻辑

## 关键代码位置（game.js）
- LOCATIONS 对象：约第913行
- NPC_INTERACTION_RESPONSES：约第4580行
- GameController 类：约第8070行
- startGame()：约第8144行
- playIntro()：约第21647行
- drawScene()：约第16551行
- animateScene()：约第23286行（DOMContentLoaded内）
- DOMContentLoaded 初始化：约第23115行
