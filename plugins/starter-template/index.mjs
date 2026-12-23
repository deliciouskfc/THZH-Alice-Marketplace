// @ts-check
/**
 * Starter Template — minimal AL-1S Cordis plugin scaffold.
 * Copy this directory, rename `id`/`name`, declare your capabilities in `alice-plugin.json`,
 * register every resource through `ctx.effect()`, and run `npm test` before opening a PR.
 */

/** @type {import('../../sdk/index.d.ts').AlicePlugin<{ greeting?: string, badge?: string }>} */
export default (() => {
  let greeting = 'Hello from AL-1S Cordis plugin!'
  let badge = 'READY'
  let configUpdates = 0

  return {
    name: 'starter-template',
    displayName: 'Starter Template',
    description: '最小外部插件脚手架：演示 apply / ctx.effect / onConfigUpdate / ui.registerCard。',
    category: 'external',
    version: '1.0.0',
    inject: {
      required: ['ui'],
      optional: ['pipeline'],
    },
    defaultConfig: {
      greeting: 'Hello from AL-1S Cordis plugin!',
      badge: 'READY',
    },
    getMetrics() {
      return {
        configUpdates,
        badge,
      }
    },
    onConfigUpdate(newConfig = {}) {
      if (typeof newConfig.greeting === 'string' && newConfig.greeting.trim()) {
        greeting = newConfig.greeting.trim()
      }
      if (typeof newConfig.badge === 'string' && newConfig.badge.trim()) {
        badge = newConfig.badge.trim()
      }
      configUpdates++
    },
    apply(ctx, config = {}) {
      if (typeof config.greeting === 'string' && config.greeting.trim()) {
        greeting = config.greeting.trim()
      }
      if (typeof config.badge === 'string' && config.badge.trim()) {
        badge = config.badge.trim()
      }

      // Every registration MUST go through ctx.effect() so disabling/unloading leaks nothing.
      ctx.effect(() => ctx.ui.registerStatusPill({
        id: 'starter-template.status',
        owner: 'starter-template',
        label: 'Starter',
        value: badge,
        tone: 'muted',
        order: 99,
      }))

      ctx.effect(() => ctx.ui.registerCard({
        id: 'starter-template.card',
        owner: 'starter-template',
        title: 'Starter Template 示例卡片',
        subtitle: greeting,
        badge,
        badgeTone: 'accent',
        order: 99,
        fields: [
          { label: '模式', value: 'External ESM', tone: 'ok' },
          { label: '配置更新次数', value: String(configUpdates), tone: 'muted' },
        ],
      }, 'starter-template'))
    },
  }
})()
