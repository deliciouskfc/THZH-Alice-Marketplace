# Header Guard 请求头卫士 (`header-guard`)

在 AL-1S Cordis 管线的 `pre-route` 阶段剥离指定敏感调试请求头，并注入自定义标识头，同时在状态栏注册轻量运行徽标。

## 配置项

```json
{
  "stripHeaders": ["x-debug-trace"],
  "injectHeaders": {
    "x-alice-ext": "header-guard/1.0"
  }
}
```

## 权限与能力

- `pipeline:request-hook`：注册 `pre-route` 请求头钩子
- `ui:status-pill`：注册状态栏徽标

## 安装

将本目录复制至 `~/.thzh-alice/plugins/header-guard/`，随后在 Armory 面板点击「重新扫描外部插件」。
