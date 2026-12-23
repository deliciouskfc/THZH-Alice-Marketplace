# THZH-Alice-Marketplace · AL-1S Cordis 插件市场

**THZH：上吧爱丽丝！** 的官方与社区插件索引注册表仓库。提供零外部依赖的确定性 `registry.json`、JSON Schema 规范、v23.1 Thin SDK 类型定义、静态 Web 浏览页（GitHub Pages 就绪）以及四门禁自动化安全校验 CI。

## 远程索引订阅地址

```text
https://raw.githubusercontent.com/thomasthzh/THZH-Alice-Marketplace/main/registry.json
```

## 当前收录插件

| 插件 ID | 名称 | 版本 | 分类 | 风险等级 | 信任徽标 | 能力声明 |
| --- | --- | --- | --- | --- | --- | --- |
| `header-guard` | Header Guard 请求头卫士 | `1.0.0` | `security` | `low` | `official` | `pipeline:request-hook`, `ui:status-pill` |
| `route-tagger` | Route Tagger 路由标签器 | `1.0.0` | `observability` | `low` | `official` | `pipeline:request-hook`, `ui:status-pill`, `ui:command`, `http:route` |
| `starter-template` | Starter Template 开发模板 | `1.0.0` | `template` | `low` | `official` | `ui:card`, `ui:status-pill` |

## 安装插件（Windows PowerShell）

将目标插件目录放置到 `~/.thzh-alice/plugins/<plugin-id>/`，随后在客户端 Armory 面板点击「重新扫描外部插件」：

```powershell
$id = "header-guard"
$tmp = Join-Path $env:TEMP "alice-marketplace"
git clone --depth 1 https://github.com/thomasthzh/THZH-Alice-Marketplace.git $tmp
New-Item -ItemType Directory -Force "$HOME\.thzh-alice\plugins" | Out-Null
Copy-Item -Recurse -Force "$tmp\plugins\$id" "$HOME\.thzh-alice\plugins\$id"
Remove-Item -Recurse -Force $tmp
```

## 仓库结构

```text
THZH-Alice-Marketplace/
├── index.html                           # 零依赖静态浏览页（无 innerHTML，可直接部署 GitHub Pages）
├── registry.json                        # 确定性插件索引（含 SHA-256 逐文件与聚合摘要）
├── sdk/index.d.ts                       # AL-1S Cordis v23.1 Thin SDK 类型定义
├── schemas/
│   ├── plugin-manifest.schema.json      # alice-plugin.json Draft 2020-12 Schema
│   └── registry.schema.json             # registry.json Draft 2020-12 Schema
├── plugins/                             # 插件源码目录（与 manifest id 严格一一对应）
│   ├── header-guard/
│   ├── route-tagger/
│   └── starter-template/
├── scripts/
│   ├── build-registry.mjs               # 确定性索引生成器（支持 --check）
│   └── validate-registry.mjs            # 四门禁自动化安全校验器
└── .github/
    ├── workflows/validate.yml           # PR / Push 自动门禁与 Safety Scorecard
    ├── ISSUE_TEMPLATE/submit-plugin.yml # 插件投稿表单
    └── PULL_REQUEST_TEMPLATE.md         # PR 自检清单
```

## 四门禁校验 (CI)

```bash
node scripts/build-registry.mjs --check
node scripts/validate-registry.mjs
```

1. **Gate 1 — Schema & Registry Parity**：校验 `schemaVersion`、ID 格式、SemVer、枚举字段及确定性索引一致性。
2. **Gate 2 — SHA-256 Integrity & Path Containment**：逐文件（文本 LF 归一化）与聚合摘要校验，阻止路径穿越。
3. **Gate 3 — Static Security Audit**：扫描 `eval`、`new Function`、`innerHTML`、`outerHTML`、`document.write`、`child_process` 与未声明文件写删调用。
4. **Gate 4 — Live Cordis Mock Lifecycle**：真实 `import()` 每个插件入口，验证 `apply()`、`getMetrics()`、`onConfigUpdate()` 及卸载后活跃句柄归零（零泄漏）。

## 提交新插件

1. 复制 `plugins/starter-template/` 为 `plugins/<your-id>/`
2. 补齐 `alice-plugin.json`、`index.mjs`（所有副作用均通过 `ctx.effect()` 注册）与 `README.md`
3. 运行 `node scripts/build-registry.mjs` 更新 `registry.json`
4. 运行 `node scripts/validate-registry.mjs` 确认 4 道门禁全部 `PASS`
5. 发起 Pull Request，或使用「提交 AL-1S Cordis 插件」Issue 表单登记。
