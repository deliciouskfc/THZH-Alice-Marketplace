#!/usr/bin/env node
/**
 * 4-Gate Marketplace Validator for THZH-Alice-Marketplace.
 * Zero external dependencies (Node >= 22).
 *
 * Gates:
 *   1. Schema & deterministic registry parity
 *   2. SHA-256 integrity & entry path containment
 *   3. Static security audit (Safety Scorecard)
 *   4. Live Cordis mock lifecycle smoke test (mount -> config update -> zero-leak dispose)
 */
import { createHash } from 'node:crypto'
import { appendFileSync, existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  buildRegistryJson,
  computeFileIntegrity,
  listPluginFiles,
  resolveContainedEntry,
} from './build-registry.mjs'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PLUGINS_DIR = join(ROOT_DIR, 'plugins')
const REGISTRY_PATH = join(ROOT_DIR, 'registry.json')

const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/
const VALID_CATEGORIES = new Set(['security', 'network', 'observability', 'ui', 'workflow', 'template'])
const VALID_RISK_TIERS = new Set(['low', 'medium', 'high'])
const VALID_TRUST_LEVELS = new Set(['official', 'verified', 'community'])

const SECURITY_RULES = [
  { name: 'eval()', re: /\beval\s*\(/, requiresHighRisk: true, capability: 'code:eval' },
  { name: 'new Function()', re: /\bnew\s+Function\b/, requiresHighRisk: true, capability: 'code:eval' },
  { name: 'innerHTML assignment', re: /\.innerHTML\s*=/, requiresHighRisk: true, capability: 'ui:raw-html' },
  { name: 'outerHTML assignment', re: /\.outerHTML\s*=/, requiresHighRisk: true, capability: 'ui:raw-html' },
  { name: 'document.write()', re: /document\.write\s*\(/, requiresHighRisk: true, capability: 'ui:raw-html' },
  { name: 'node:child_process import', re: /['"]node:child_process['"]/, requiresHighRisk: true, capability: 'system:exec' },
  { name: 'child_process import', re: /['"]child_process['"]/, requiresHighRisk: true, capability: 'system:exec' },
  { name: 'fs mutating call', re: /\bfs\.(?:rm|unlink|writeFile)(?:Sync)?\s*\(/, requiresHighRisk: true, capability: 'fs:write' },
]

function createMockCtx(pluginId) {
  let activeHandles = 0
  let totalEffects = 0
  const disposers = []
  const routes = new Map()
  const services = new Map()
  const hooks = new Map()
  const pills = new Map()
  const commands = new Map()
  const cards = new Map()

  const track = (map, key, value) => {
    map.set(key, value)
    activeHandles++
    let disposed = false
    return () => {
      if (disposed) return
      disposed = true
      map.delete(key)
      activeHandles--
    }
  }

  const ctx = {
    pipeline: {
      registerTrack: (entry) => track(hooks, `track:${entry.id}`, entry),
      registerRefusalDetector: (entry) => track(hooks, `detector:${entry.id}`, entry),
      registerRequestHook: (entry) => track(hooks, `hook:${entry.id}`, entry),
      compileNow: () => true,
      acquire: () => ({ snapshot: {}, acquiredAt: Date.now(), release: () => {} }),
      peek: () => ({}),
      getStats: () => ({
        version: 1,
        registrySeq: 1,
        activeRefs: 0,
        retiredPending: 0,
        oldestRefAgeMs: 0,
        compileCount: 1,
        compileErrors: 0,
        lastCompileError: '',
        trackCount: 0,
        detectorCount: 0,
        hookCount: hooks.size,
      }),
    },
    ui: {
      registerTab: (def) => track(cards, `tab:${def.id}`, def),
      registerWidget: (def) => track(cards, `widget:${def.id}`, def),
      registerStatusPill: (def) => track(pills, def.id, def),
      registerCommand: (def) => track(commands, def.id, def),
      registerCard: (def, owner) => track(cards, def.id || `${owner}:card`, def),
      registerSurface: (id, _owner, provider) => track(cards, `surface:${id}`, provider),
      hasSurface: (id) => cards.has(`surface:${id}`),
      getSurface: (id) => cards.get(`surface:${id}`) || null,
    },
    http: {
      route: (method, path, handler) => track(routes, `${method}:${path}`, handler),
    },
    effect(fn) {
      totalEffects++
      const cleanup = fn()
      if (typeof cleanup === 'function') {
        disposers.push(cleanup)
        return cleanup
      }
      return () => {}
    },
    provide(serviceName, impl) {
      return track(services, serviceName, impl)
    },
    log() {},
  }

  return {
    ctx,
    getState: () => ({
      activeHandles,
      totalEffects,
      hookCount: hooks.size,
      routeCount: routes.size,
      pillCount: pills.size,
      commandCount: commands.size,
      cardCount: cards.size,
      serviceCount: services.size,
    }),
    disposeAll() {
      for (let i = disposers.length - 1; i >= 0; i--) {
        try {
          disposers[i]()
        } catch (err) {
          throw new Error(`${pluginId} disposer threw: ${err?.message || err}`)
        }
      }
    },
  }
}

async function run() {
  const errors = []
  const scorecard = []

  // Gate 1: Schema & Deterministic Registry Parity
  let registry
  if (!existsSync(REGISTRY_PATH)) {
    console.error('FAIL [Gate 1]: registry.json does not exist.')
    process.exit(1)
  }
  const rawRegistry = readFileSync(REGISTRY_PATH, 'utf8').replace(/\r\n/g, '\n')
  try {
    registry = JSON.parse(rawRegistry)
  } catch (err) {
    console.error(`FAIL [Gate 1]: registry.json is invalid JSON: ${err.message}`)
    process.exit(1)
  }

  if (registry.schemaVersion !== '1.0.0') {
    errors.push(`[Gate 1] invalid schemaVersion: ${registry.schemaVersion}`)
  }
  if (!registry.marketplace || !Array.isArray(registry.categories) || !Array.isArray(registry.plugins)) {
    errors.push('[Gate 1] registry missing required top-level fields')
  }

  const expectedJson = buildRegistryJson()
  if (rawRegistry !== expectedJson) {
    errors.push('[Gate 1] registry.json does not match deterministic build-registry.mjs output')
  }

  const diskDirs = readdirSync(PLUGINS_DIR)
    .filter((name) => !name.startsWith('.') && !name.startsWith('_') && statSync(join(PLUGINS_DIR, name)).isDirectory())
    .sort()
  const regIds = new Set()

  for (const p of registry.plugins || []) {
    if (!ID_RE.test(String(p.id || ''))) errors.push(`[Gate 1] invalid plugin id: ${p.id}`)
    if (regIds.has(p.id)) errors.push(`[Gate 1] duplicate plugin id: ${p.id}`)
    regIds.add(p.id)
    if (!SEMVER_RE.test(String(p.version || ''))) errors.push(`[Gate 1] ${p.id}: invalid semver ${p.version}`)
    if (!VALID_CATEGORIES.has(p.category)) errors.push(`[Gate 1] ${p.id}: invalid category ${p.category}`)
    if (!VALID_RISK_TIERS.has(p.riskTier)) errors.push(`[Gate 1] ${p.id}: invalid riskTier ${p.riskTier}`)
    if (!VALID_TRUST_LEVELS.has(p.trustLevel)) errors.push(`[Gate 1] ${p.id}: invalid trustLevel ${p.trustLevel}`)
  }
  for (const d of diskDirs) {
    if (!regIds.has(d)) errors.push(`[Gate 1] plugins/${d} is missing from registry.json`)
  }

  const gate1Ok = errors.length === 0
  console.log(`${gate1Ok ? 'PASS' : 'FAIL'} [Gate 1] Schema & Registry Parity (${(registry.plugins || []).length} plugins)`)

  // Gates 2, 3, 4 per plugin
  let gate2Fails = 0
  let gate3Fails = 0
  let gate4Fails = 0

  for (const p of registry.plugins || []) {
    const pluginDir = join(PLUGINS_DIR, p.id)
    const row = { id: p.id, version: p.version, riskTier: p.riskTier, g2: 'PASS', g3: 'PASS', g4: 'PASS', effects: 0, leaked: 0 }

    // Gate 2: Integrity & Path Containment
    try {
      const entryAbs = resolveContainedEntry(pluginDir, p.source?.entry || '')
      const actualFiles = listPluginFiles(pluginDir)
      const declaredFiles = (p.integrity?.files || []).map((f) => f.path).sort()
      if (JSON.stringify(actualFiles) !== JSON.stringify(declaredFiles)) {
        throw new Error(`file list mismatch: expected [${declaredFiles.join(',')}] got [${actualFiles.join(',')}]`)
      }
      const recomputed = []
      for (const f of p.integrity.files) {
        const info = computeFileIntegrity(join(pluginDir, f.path))
        if (info.sha256 !== f.sha256 || info.bytes !== f.bytes) {
          throw new Error(`SHA-256 mismatch on ${f.path}`)
        }
        recomputed.push(`${f.path}:${info.sha256}\n`)
      }
      const digest = createHash('sha256').update(recomputed.join(''), 'utf8').digest('hex')
      if (digest !== p.integrity.digest) {
        throw new Error(`aggregate digest mismatch`)
      }

      // Gate 3: Static Security Audit
      const caps = new Set(Array.isArray(p.capabilities) ? p.capabilities : [])
      for (const rel of actualFiles) {
        if (!/\.(?:mjs|js)$/i.test(rel)) continue
        const code = readFileSync(join(pluginDir, rel), 'utf8')
        for (const rule of SECURITY_RULES) {
          if (rule.re.test(code)) {
            const allowed = p.riskTier === 'high' && caps.has(rule.capability)
            if (!allowed) {
              row.g3 = 'FAIL'
              gate3Fails++
              errors.push(`[Gate 3] ${p.id}/${rel}: forbidden pattern "${rule.name}" without riskTier=high & capability "${rule.capability}"`)
            }
          }
        }
      }

      // Gate 4: Live Cordis Mock Lifecycle Smoke Test
      const mod = await import(pathToFileURL(entryAbs).href + `?validate_t=${Date.now()}`)
      const def = mod?.default && typeof mod.default === 'object' ? mod.default : mod
      if (!def || typeof def.apply !== 'function') {
        throw new Error('entry module must export default object with apply(ctx, config)')
      }
      if (def.name !== p.id) {
        throw new Error(`export name "${def.name}" does not match manifest id "${p.id}"`)
      }
      const mock = createMockCtx(p.id)
      def.apply(mock.ctx, def.defaultConfig || {})
      const mounted = mock.getState()
      row.effects = mounted.totalEffects
      if (mounted.totalEffects < 1) {
        throw new Error('apply() must register at least 1 resource via ctx.effect()')
      }
      if (typeof def.getMetrics === 'function') {
        const metrics = def.getMetrics()
        if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) {
          throw new Error('getMetrics() must return a plain object')
        }
      }
      if (typeof def.onConfigUpdate === 'function') {
        def.onConfigUpdate(def.defaultConfig || {}, mock.ctx)
      }
      mock.disposeAll()
      const disposed = mock.getState()
      row.leaked = disposed.activeHandles
      if (disposed.activeHandles !== 0) {
        row.g4 = 'FAIL'
        gate4Fails++
        errors.push(`[Gate 4] ${p.id}: leaked ${disposed.activeHandles} active handle(s) after dispose`)
      }
    } catch (err) {
      const msg = err?.message || String(err)
      if (msg.includes('SHA-256') || msg.includes('digest') || msg.includes('file list') || msg.includes('escapes') || msg.includes('not found')) {
        row.g2 = 'FAIL'
        gate2Fails++
        errors.push(`[Gate 2] ${p.id}: ${msg}`)
      } else {
        row.g4 = 'FAIL'
        gate4Fails++
        errors.push(`[Gate 4] ${p.id}: ${msg}`)
      }
    }

    scorecard.push(row)
  }

  console.log(`${gate2Fails === 0 ? 'PASS' : 'FAIL'} [Gate 2] SHA-256 Integrity & Path Containment`)
  console.log(`${gate3Fails === 0 ? 'PASS' : 'FAIL'} [Gate 3] Static Security Audit (Safety Scorecard)`)
  console.log(`${gate4Fails === 0 ? 'PASS' : 'FAIL'} [Gate 4] Live Cordis Mock Lifecycle & Zero-Leak Dispose`)

  console.log('\nSafety Scorecard:')
  for (const r of scorecard) {
    console.log(`  - ${r.id}@${r.version} [risk=${r.riskTier}] integrity=${r.g2} security=${r.g3} lifecycle=${r.g4} effects=${r.effects} leaked=${r.leaked}`)
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    const lines = [
      '### AL-1S Cordis Marketplace Safety Scorecard',
      '',
      '| Plugin | Version | Risk | Integrity | Security | Lifecycle | Effects | Leaked |',
      '| --- | --- | --- | --- | --- | --- | ---: | ---: |',
      ...scorecard.map((r) => `| \`${r.id}\` | ${r.version} | ${r.riskTier} | ${r.g2} | ${r.g3} | ${r.g4} | ${r.effects} | ${r.leaked} |`),
      '',
    ]
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n'), 'utf8')
  }

  if (errors.length > 0) {
    console.error('\nValidation Errors:')
    for (const e of errors) console.error(`  x ${e}`)
    process.exit(1)
  }

  console.log(`\nALL 4 GATES PASS (${scorecard.length} plugins verified).`)
}

run().catch((err) => {
  console.error('FATAL:', err?.stack || err)
  process.exit(1)
})
