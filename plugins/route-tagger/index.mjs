// @ts-check
/**
 * Route Tagger — AL-1S Cordis v23.1 observability plugin.
 * Tags incoming requests with `x-alice-route-tag` based on path prefixes or agent name,
 * keeps bounded in-memory counters, and dynamically mounts an optional HTTP stats route
 * when `ctx.http?.route` is available (unmounted automatically on plugin disable).
 */

const MAX_COUNTER_KEYS = 64

const DEFAULT_RULES = [
  { prefix: '/v1/responses', tag: 'responses' },
  { prefix: '/v1/messages', tag: 'messages' },
  { prefix: '/v1/chat', tag: 'chat' },
]

function normalizeRules(raw) {
  if (!Array.isArray(raw)) return DEFAULT_RULES.map((r) => ({ ...r }))
  return raw
    .filter((r) => r && typeof r.prefix === 'string' && typeof r.tag === 'string')
    .map((r) => ({ prefix: r.prefix.trim(), tag: r.tag.trim() }))
    .filter((r) => r.prefix.length > 0 && r.tag.length > 0)
}

function classify(reqCtx, rules, fallbackTag) {
  const path = String(reqCtx?.path || reqCtx?.url || '')
  for (const rule of rules) {
    if (path.startsWith(rule.prefix)) return rule.tag
  }
  const agent = String(reqCtx?.agent || '').trim()
  if (agent) return `agent:${agent.slice(0, 24)}`
  return fallbackTag
}

/** @type {import('../../sdk/index.d.ts').AlicePlugin<{ headerName?: string, fallbackTag?: string, rules?: Array<{ prefix: string, tag: string }> }>} */
export default (() => {
  let headerName = 'x-alice-route-tag'
  let fallbackTag = 'default'
  let rules = DEFAULT_RULES.map((r) => ({ ...r }))
  let totalTagged = 0
  /** @type {Map<string, number>} */
  const counts = new Map()

  const record = (tag) => {
    totalTagged++
    if (!counts.has(tag) && counts.size >= MAX_COUNTER_KEYS) {
      const oldest = counts.keys().next().value
      if (oldest !== undefined) counts.delete(oldest)
    }
    counts.set(tag, (counts.get(tag) || 0) + 1)
  }

  const getStatsSnapshot = () => ({
    headerName,
    totalTagged,
    trackedTags: counts.size,
    byTag: Object.fromEntries(counts),
  })

  return {
    name: 'route-tagger',
    displayName: 'Route Tagger',
    description: '按路径前缀与 Agent 注入路由观测标签，并在可选 http 服务可用时挂载只读统计路由。',
    category: 'external',
    version: '1.0.0',
    inject: {
      required: ['pipeline', 'ui'],
      optional: ['http'],
    },
    provides: ['routeTagger'],
    defaultConfig: {
      headerName: 'x-alice-route-tag',
      fallbackTag: 'default',
      rules: DEFAULT_RULES.map((r) => ({ ...r })),
    },
    getMetrics() {
      return getStatsSnapshot()
    },
    onConfigUpdate(newConfig = {}) {
      if (typeof newConfig.headerName === 'string' && newConfig.headerName.trim()) {
        headerName = newConfig.headerName.trim().toLowerCase()
      }
      if (typeof newConfig.fallbackTag === 'string' && newConfig.fallbackTag.trim()) {
        fallbackTag = newConfig.fallbackTag.trim()
      }
      rules = normalizeRules(newConfig.rules)
    },
    apply(ctx, config = {}) {
      this.onConfigUpdate?.(config, ctx)

      ctx.effect(() => ctx.provide('routeTagger', {
        getStats: getStatsSnapshot,
        reset() {
          totalTagged = 0
          counts.clear()
        },
      }))

      ctx.effect(() => ctx.pipeline.registerRequestHook({
        id: 'route-tagger:pre-route',
        owner: 'route-tagger',
        phase: 'pre-route',
        priority: 40,
        run(reqCtx) {
          if (!reqCtx || !reqCtx.headers) return
          const tag = classify(reqCtx, rules, fallbackTag)
          reqCtx.headers[headerName] = tag
          record(tag)
        },
      }))

      ctx.effect(() => ctx.ui.registerStatusPill({
        id: 'route-tagger.status',
        owner: 'route-tagger',
        label: 'Route Tagger',
        value: 'Tracking',
        tone: 'accent',
        order: 92,
      }))

      ctx.effect(() => ctx.ui.registerCommand({
        id: 'route-tagger.stats',
        owner: 'route-tagger',
        title: '查看 Route Tagger 标签统计',
        subtitle: 'GET /__alice/ext/route-tagger/stats',
        tab: 'armory',
        action: 'refresh',
      }))

      if (ctx.http && typeof ctx.http.route === 'function') {
        ctx.effect(() => ctx.http.route('GET', '/__alice/ext/route-tagger/stats', (_req, res) => {
          const payload = JSON.stringify({ ok: true, plugin: 'route-tagger', ...getStatsSnapshot() })
          if (res && typeof res === 'object' && 'writeHead' in res && 'end' in res) {
            const httpRes = /** @type {{ writeHead: (code: number, headers: Record<string, string>) => void, end: (body: string) => void }} */ (res)
            httpRes.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
            httpRes.end(payload)
            return
          }
          return payload
        }))
      }
    },
  }
})()
