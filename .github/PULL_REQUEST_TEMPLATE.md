## 插件变更说明

- 插件 ID：
- 版本号：
- 分类与风险等级 (`riskTier`)：

## 合并前自检清单

- [ ] `alice-plugin.json` 符合 `schemas/plugin-manifest.schema.json`
- [ ] 已声明全部 `capabilities`，且与源码实际使用权限一致
- [ ] 所有注册的 Hook / 路由 / UI 槽位均通过 `ctx.effect()` 回收（零泄漏）
- [ ] 已执行 `node scripts/build-registry.mjs` 更新确定性 `registry.json`
- [ ] 已执行 `node scripts/validate-registry.mjs --strict` 且 4 道门禁全部 PASS
- [ ] 不包含任何私有域名、Token、密钥或本机绝对路径
