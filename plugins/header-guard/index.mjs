// @ts-check
/**
 * Header Guard — AL-1S Cordis official security plugin.
 * Strips configured sensitive headers and injects declared identification headers
 * during the pre-route phase, releasing every registration cleanly on unload.
 */

const DEFAULT_STRIP = ['x-debug-trace']
const DEFAULT_INJECT = { 'x-alice-ext': 'header-guard/1.0' }

function normalizeStripList(raw) {
  if (!Array.isArray(raw)) return [...DEFAULT_STRIP]
  return raw
    .map((h) => String(h || '').trim().toLowerCase())
    .filter(Boolean)
}

function normalizeInjectMap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ...DEFAULT_INJECT }
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(raw)) {
    const key = String(k || '').trim().toLowerCase()
    if (!key) continue
    out[key] = String(v ?? '')
  }
  return out
}

/** @type {import('../../sdk/index.d.ts').AlicePlugin<{ stripHeaders?: string[], injectHeaders?: Record<string, string> }>} */
export default (() => {
  let stripList = [...DEFAULT_STRIP]
  /** @type {Record<string, string>} */
  let injectMap = { ...DEFAULT_INJECT }
  let processed = 0
  let strippedCount = 0
  let injectedCount = 0

  return {
    name: 'header-guard',
    displayName: 'Header Guard',
    description: '在 pre-route 阶段剥离敏感调试头并注入自定义标识头，支持热更新与零泄漏卸载。',
    category: 'external',
    version: '1.0.0',
    inject: ['pipeline', 'ui'],
    defaultConfig: {
      stripHeaders: [...DEFAULT_STRIP],
      injectHeaders: { ...DEFAULT_INJECT },
    },
    getMetrics() {
      return {
        processed,
        strippedCount,
        injectedCount,
        stripRuleCount: stripList.length,
        injectRuleCount: Object.keys(injectMap).length,
      }
    },
    onConfigUpdate(newConfig = {}) {
      stripList = normalizeStripList(newConfig.stripHeaders)
      injectMap = normalizeInjectMap(newConfig.injectHeaders)
    },
    apply(ctx, config = {}) {
      stripList = normalizeStripList(config.stripHeaders)
      injectMap = normalizeInjectMap(config.injectHeaders)

      ctx.effect(() => ctx.pipeline.registerRequestHook({
        id: 'header-guard:pre-route',
        owner: 'header-guard',
        phase: 'pre-route',
        priority: 50,
        run(reqCtx) {
          if (!reqCtx || !reqCtx.headers) return
          processed++
          for (const key of stripList) {
            if (Object.prototype.hasOwnProperty.call(reqCtx.headers, key)) {
              delete reqCtx.headers[key]
              strippedCount++
            }
          }
          for (const [k, v] of Object.entries(injectMap)) {
            reqCtx.headers[k] = v
            injectedCount++
          }
        },
      }))

      ctx.effect(() => ctx.ui.registerStatusPill({
        id: 'header-guard.status',
        owner: 'header-guard',
        label: 'Header Guard',
        value: 'Active',
        tone: 'ok',
        order: 90,
      }))
    },
  }
})()
