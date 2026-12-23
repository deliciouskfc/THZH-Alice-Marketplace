# Route Tagger 路由标签器 (`route-tagger`)

演示 AL-1S Cordis v23.1 的可选依赖注入（`inject.optional: ["http"]`）与动态路由生命周期回收机制。

## 特性

- 在 `pre-route` 阶段根据路径前缀或 `agent` 名称注入 `x-alice-route-tag` 观测头
- 使用有界 `Map`（最多 64 个标签键）记录路由分布，防止无界内存增长
- 当宿主机提供 `ctx.http.route` 时，自动挂载 `GET /__alice/ext/route-tagger/stats`；停用插件后自动卸载（`200 -> 404`）
- 对外提供 `routeTagger` 服务与 `getMetrics()` 指标

## 权限与能力

- `pipeline:request-hook`
- `ui:status-pill`
- `ui:command`
- `http:route`

## 安装

将本目录复制至 `~/.thzh-alice/plugins/route-tagger/`，随后在 Armory 面板点击「重新扫描外部插件」。
