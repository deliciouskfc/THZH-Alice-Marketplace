# Starter Template 开发模板 (`starter-template`)

5 分钟上手编写你自己的 **AL-1S Cordis** 外部插件。

## 开发步骤

1. 复制 `plugins/starter-template/` 为 `plugins/<your-plugin-id>/`
2. 修改 `alice-plugin.json` 中的 `id`、`version`、`displayName`、`description`、`capabilities`
3. 在 `index.mjs` 中编写业务逻辑，**所有** Hook / 路由 / UI 注册都必须包在 `ctx.effect(() => ...)` 中，确保停用或热重载时零泄漏
4. 在仓库根目录执行：
   ```bash
   node scripts/build-registry.mjs
   node scripts/validate-registry.mjs --strict
   ```
5. 确认 4 道门禁全部 PASS 后提交 Pull Request。
