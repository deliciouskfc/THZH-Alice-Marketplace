#!/usr/bin/env node
/**
 * Hardened 4-Gate Marketplace Validator for THZH-Alice-Marketplace (v24 Phase 5A-4).
 * Zero external dependencies (Node >= 22).
 *
 * Gates:
 *   1. Schema, maintainer-derived trustLevel & deterministic registry parity
 *   2. SHA-256 integrity, symlink ban & realpath containment
 *   3. Lexical/token static security audit (blocks eval/Function/dynamic import/getBuiltinModule/fs/child_process/etc.)
 *      -> HARD SHORT-CIRCUIT: any Gate 1/2/3 failure skips Gate 4 completely (0 code execution!)
 *   4. Isolated child-process Cordis mock lifecycle smoke test (empty env: {}, timeout 5s, --permission when supported)
 */
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs'
import { extname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { crc32 } from 'node:zlib'
import {
  ALLOWED_PLUGIN_EXTS,
  buildRegistryJson,
  computeFileIntegrity,
  deriveTrustLevel,
  listPluginFiles,
  loadMaintainers,
  resolveContainedEntry,
} from './build-registry.mjs'
import { verifyRegistrySignature } from './sign-registry.mjs'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PLUGINS_DIR = join(ROOT_DIR, 'plugins')
const REGISTRY_PATH = join(ROOT_DIR, 'registry.json')

const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/
const VALID_CATEGORIES = new Set(['security', 'network', 'observability', 'ui', 'workflow', 'template'])
const VALID_RISK_TIERS = new Set(['low', 'medium', 'high'])
const VALID_TRUST_LEVELS = new Set(['official', 'verified', 'community'])
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const WIN32_RESERVED_RE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[0-9]|lpt[0-9])\s*(?:\..*)?$/i
const VALID_PNG_BITS = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] }
const SVG_FORBIDDEN_RES = [
  /<!\s*(?:doctype|entity)\b/i,
  /<!\[CDATA\[/i,
  /<\?xml-stylesheet\b/i,
  /<\?(?!xml\s)/i,
  /<\s*(?:[a-z0-9_.-]+:)?(?:script|foreignobject|iframe|embed|object|audio|video|link|meta|base|style|image|feimage|a|handler|listener)\b/i,
  /<\s*(?:[a-z0-9_.-]+:)?(?:animate|animatetransform|animatemotion|set)\b(?:"[^"]*"|'[^']*'|[^>])*\b(?:xlink:)?href\s*=/i,
  /\bon[a-z]+\s*=/i,
  /\bstyle\s*=/i,
  /\b(?:javascript|vbscript)\s*:/i,
  /\bdata\s*:\s*text\/html/i,
  /\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i,
  /@import\b/i,
  /\burl\(\s*["']?\s*(?!#)/i,
]

function decodeXmlEntities(raw) {
  let cur = String(raw || '')
  for (let pass = 0; pass < 2; pass++) {
    const next = cur
      .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
        const cp = parseInt(hex, 16)
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
      })
      .replace(/&#([0-9]+);?/g, (_, dec) => {
        const cp = parseInt(dec, 10)
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
      })
      .replace(/&amp;/gi, '&')
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&apos;/gi, "'")
    if (next === cur) break
    cur = next
  }
  return cur
}

function validateIconFile(pluginDir, iconRel) {
  if (typeof iconRel !== 'string' || !iconRel.trim()) return { ok: false, error: 'missing required icon field' }
  const rel = iconRel.trim()
  if (/^(?:https?:|data:|file:|\/\/)/i.test(rel) || rel.includes('\\') || rel.includes(':') || rel.includes('\0') || rel.startsWith('/')) {
    return { ok: false, error: `unsafe icon path: ${rel}` }
  }
  const parts = rel.split('/')
  for (const seg of parts) {
    if (!seg || seg === '.' || seg === '..' || seg.endsWith(' ') || seg.endsWith('.') || WIN32_RESERVED_RE.test(seg)) {
      return { ok: false, error: `unsafe icon segment: ${seg}` }
    }
  }
  const ext = extname(rel).toLowerCase()
  if (ext !== '.svg' && ext !== '.png') return { ok: false, error: `unsupported icon extension: ${ext}` }
  const abs = resolveContainedEntry(pluginDir, rel)
  const st = lstatSync(abs)
  const maxBytes = ext === '.svg' ? 16384 : 65536
  if (!st.isFile() || st.isSymbolicLink()) return { ok: false, error: `invalid icon entry: ${rel}` }
  if (st.size > maxBytes) return { ok: false, error: `${ext.slice(1)} icon too large (${st.size}B > ${maxBytes}B)` }
  const buf = readFileSync(abs)
  if (!buf.byteLength) return { ok: false, error: `empty icon file: ${rel}` }
  if (ext === '.svg') {
    if (buf.byteLength > 16384) return { ok: false, error: `svg icon too large (${buf.byteLength}B > 16384B)` }
    let text
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf) } catch { return { ok: false, error: 'svg icon invalid utf-8' } }
    const stripped = text.replace(/^\uFEFF/, '').trim()
    const noComments = stripped.replace(/<!--[\s\S]*?-->/g, '')
    if (noComments.includes('<!--') || noComments.includes('-->')) return { ok: false, error: 'svg icon unclosed comment' }
    if (/<!\[CDATA\[/i.test(noComments)) return { ok: false, error: 'svg icon CDATA forbidden' }
    const rootBody = noComments.replace(/^<\?xml\s+version=["']1\.0["'][^?]*\?>\s*/i, '').trim()
    if (/<\?/.test(rootBody)) return { ok: false, error: 'svg icon processing instruction forbidden' }
    if (!/^<svg\b/i.test(rootBody) || !/<\/svg\s*>$/i.test(rootBody)) return { ok: false, error: 'svg icon missing root <svg>...</svg>' }
    if (!/\bviewBox\s*=\s*["'][^"']+["']/i.test(rootBody)) return { ok: false, error: 'svg icon missing viewBox' }
    if (/<\s*[a-z0-9_.-]+:[a-z]/i.test(rootBody)) return { ok: false, error: 'svg icon namespace prefix forbidden' }
    if ((rootBody.match(/<\s*use\b/gi) || []).length > 8) return { ok: false, error: 'svg icon too many <use> elements' }
    const decoded = decodeXmlEntities(rootBody)
    const compact = decoded.replace(/[\x00-\x1f]+/g, '')
    for (const pat of SVG_FORBIDDEN_RES) {
      if (pat.test(noComments) || pat.test(decoded) || pat.test(compact)) return { ok: false, error: `unsafe svg icon content (${pat.source.slice(0, 28)})` }
    }
    const normBuf = Buffer.from(text.replace(/\r\n/g, '\n'), 'utf8')
    return { ok: true, rel, buf: normBuf, mime: 'image/svg+xml' }
  }
  if (buf.byteLength < 57 || buf.byteLength > 65536) return { ok: false, error: `png icon bad size (${buf.byteLength}B)` }
  if (!buf.subarray(0, 8).equals(PNG_SIG)) return { ok: false, error: 'invalid png icon signature' }
  let off = 8, w = 0, h = 0, idatCount = 0, sawIend = false
  while (off + 12 <= buf.byteLength) {
    const len = buf.readUInt32BE(off)
    const type = buf.subarray(off + 4, off + 8).toString('ascii')
    const dataEnd = off + 8 + len
    if (dataEnd + 4 > buf.byteLength) return { ok: false, error: 'truncated png chunk' }
    if ((crc32(buf.subarray(off + 4, dataEnd)) >>> 0) !== (buf.readUInt32BE(dataEnd) >>> 0)) return { ok: false, error: `bad png chunk CRC (${type})` }
    if (off === 8) {
      if (type !== 'IHDR' || len !== 13) return { ok: false, error: 'invalid png IHDR' }
      w = buf.readUInt32BE(off + 8); h = buf.readUInt32BE(off + 12)
      const [bd, ct, cp, fl, il] = [buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19], buf[off + 20]]
      if (!VALID_PNG_BITS[ct]?.includes(bd) || cp !== 0 || fl !== 0 || il > 1) return { ok: false, error: 'invalid png IHDR metadata' }
      if (w < 32 || w > 512 || h < 32 || h > 512 || w !== h) return { ok: false, error: `png icon must be square 32..512px (got ${w}x${h})` }
    } else if (type === 'IHDR') return { ok: false, error: 'duplicate png IHDR' }
    else if (type === 'IDAT') idatCount++
    else if (type === 'zTXt' || type === 'iTXt' || type === 'tEXt') return { ok: false, error: `forbidden png chunk (${type})` }
    else if (type === 'IEND') {
      if (len !== 0 || dataEnd + 4 !== buf.byteLength) return { ok: false, error: 'trailing bytes after png IEND' }
      sawIend = true
      break
    }
    off = dataEnd + 4
  }
  if (!sawIend || idatCount < 1) return { ok: false, error: 'incomplete png icon' }
  return { ok: true, rel, buf, mime: 'image/png' }
}

const FORBIDDEN_MODULES = new Set([
  'child_process', 'node:child_process',
  'fs', 'node:fs',
  'fs/promises', 'node:fs/promises',
  'vm', 'node:vm',
  'worker_threads', 'node:worker_threads',
  'net', 'node:net',
  'http', 'node:http',
  'https', 'node:https',
  'tls', 'node:tls',
  'dgram', 'node:dgram',
  'dns', 'node:dns',
  'module', 'node:module',
  'os', 'node:os',
  'process', 'node:process',
  'inspector', 'node:inspector',
  'v8', 'node:v8',
  'perf_hooks', 'node:perf_hooks',
])

const FORBIDDEN_PROPS = new Set([
  'getBuiltinModule',
  'binding',
  '_load',
  'dlopen',
  'innerHTML',
  'outerHTML',
  'insertAdjacentHTML',
])

/**
 * Zero-dep lexical tokenizer for JavaScript/ESM static security auditing.
 * Distinguishes comments, string literals, template literals, identifiers, and punctuators.
 */
export function tokenizeJs(source) {
  const src = String(source || '')
  const n = src.length
  const tokens = []
  let i = 0

  const isIdStart = (c) => /[A-Za-z_$]/.test(c)
  const isIdPart = (c) => /[A-Za-z0-9_$]/.test(c)

  while (i < n) {
    const c = src[i]
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') { i++; continue }
    if (c === '/' && src[i + 1] === '/') {
      i += 2
      while (i < n && src[i] !== '\n') i++
      continue
    }
    if (c === '/' && src[i + 1] === '*') {
      i += 2
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++
      i = Math.min(n, i + 2)
      continue
    }
    if (c === '"' || c === "'") {
      const q = c
      let val = ''
      i++
      while (i < n && src[i] !== q) {
        if (src[i] === '\\' && i + 1 < n) {
          const esc = src[i + 1]
          val += esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc === 't' ? '\t' : esc
          i += 2
        } else {
          val += src[i++]
        }
      }
      if (src[i] === q) i++
      tokens.push({ type: 'string', value: val })
      continue
    }
    if (c === '`') {
      let val = ''
      i++
      while (i < n && src[i] !== '`') {
        if (src[i] === '\\' && i + 1 < n) {
          val += src[i + 1]
          i += 2
        } else if (src[i] === '$' && src[i + 1] === '{') {
          tokens.push({ type: 'string', value: val })
          val = ''
          tokens.push({ type: 'punct', value: '${' })
          i += 2
          let depth = 1
          let inner = ''
          while (i < n && depth > 0) {
            if (src[i] === '{') depth++
            else if (src[i] === '}') {
              depth--
              if (depth === 0) { i++; break }
            }
            inner += src[i++]
          }
          tokens.push(...tokenizeJs(inner))
          tokens.push({ type: 'punct', value: '}' })
        } else {
          val += src[i++]
        }
      }
      if (src[i] === '`') i++
      tokens.push({ type: 'string', value: val })
      continue
    }
    if (isIdStart(c)) {
      let id = ''
      while (i < n && isIdPart(src[i])) id += src[i++]
      tokens.push({ type: 'ident', value: id })
      continue
    }
    if (/[0-9]/.test(c)) {
      let num = ''
      while (i < n && /[0-9._a-fA-FxXoObB]/.test(src[i])) num += src[i++]
      tokens.push({ type: 'number', value: num })
      continue
    }
    if (c === '.' && src[i + 1] === '.' && src[i + 2] === '.') {
      tokens.push({ type: 'punct', value: '...' }); i += 3; continue
    }
    tokens.push({ type: 'punct', value: c })
    i++
  }
  return tokens
}

/**
 * Audit plugin JS source using lexical tokens (cannot be bypassed by comments, spacing, or bracket access).
 * Returns array of findings: [{ rule, capability }].
 */
export function auditPluginCode(source) {
  const tokens = tokenizeJs(source)
  const findings = []
  const add = (rule, capability) => {
    if (!findings.some((f) => f.rule === rule)) findings.push({ rule, capability })
  }

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    const prev = tokens[i - 1]
    const next = tokens[i + 1]
    const next2 = tokens[i + 2]

    // 1. Forbidden built-in / dangerous module specifiers in module-loading contexts (or any explicit node:* built-in anywhere)
    if (t.type === 'string' && FORBIDDEN_MODULES.has(t.value)) {
      const isExplicitNodeBuiltin = t.value.startsWith('node:') || t.value.includes('/')
      const isImportContext = prev && (
        (prev.type === 'ident' && (prev.value === 'from' || prev.value === 'import')) ||
        (prev.type === 'punct' && prev.value === '(')
      )
      if (isExplicitNodeBuiltin || isImportContext) {
        add(`forbidden module "${t.value}"`, 'system:exec')
      }
    }
    if (t.type === 'string' && (t.value === 'getBuiltinModule' || t.value === 'dlopen' || t.value === 'binding' || t.value === 'eval' || t.value === 'Function')) {
      if (prev?.type === 'punct' && prev.value === '[') {
        add(`computed access ["${t.value}"]`, 'code:eval')
      }
    }

    // 2. Dynamic import(...) — allow only static `import ... from '...'`
    if (t.type === 'ident' && t.value === 'import' && next?.type === 'punct' && next.value === '(') {
      add('dynamic import()', 'code:eval')
    }

    // 3. eval(...) and Function(...) / new Function
    if (t.type === 'ident' && t.value === 'eval' && !(prev?.type === 'punct' && prev.value === '.')) {
      add('eval()', 'code:eval')
    }
    if (t.type === 'ident' && t.value === 'new' && next?.type === 'ident' && next.value === 'Function') {
      add('new Function()', 'code:eval')
    }
    if (t.type === 'ident' && t.value === 'Function' && next?.type === 'punct' && next.value === '(') {
      add('Function()', 'code:eval')
    }
    if (t.type === 'ident' && t.value === 'Reflect' && next?.type === 'punct' && next.value === '.' && next2?.type === 'ident' && next2.value === 'construct') {
      add('Reflect.construct()', 'code:eval')
    }

    // 4. process.* dangerous APIs (dot or computed)
    if (t.type === 'ident' && FORBIDDEN_PROPS.has(t.value)) {
      if (t.value === 'innerHTML' || t.value === 'outerHTML' || t.value === 'insertAdjacentHTML') {
        add(`DOM sink .${t.value}`, 'ui:raw-html')
      } else {
        add(`dangerous property .${t.value}`, 'system:exec')
      }
    }

    // 5. createRequire / require(
    if (t.type === 'ident' && t.value === 'createRequire') {
      add('createRequire', 'system:exec')
    }
    if (t.type === 'ident' && t.value === 'require' && next?.type === 'punct' && next.value === '(' && !(prev?.type === 'punct' && prev.value === '.')) {
      add('require()', 'system:exec')
    }

    // 6. document.write(
    if (t.type === 'ident' && t.value === 'document' && next?.type === 'punct' && next.value === '.' && next2?.type === 'ident' && next2.value === 'write') {
      add('document.write()', 'ui:raw-html')
    }

    // 7. globalThis / window bracket indirection for eval/process
    if (t.type === 'ident' && t.value === 'process' && next?.type === 'punct' && (next.value === '[' || next.value === '.')) {
      add('direct process access', 'system:exec')
    }
    if (t.type === 'ident' && t.value === 'globalThis' && next?.type === 'punct' && next.value === '[') {
      add('computed globalThis[...]', 'code:eval')
    }

    // 8. Static import with suspicious relative traversal
    if (t.type === 'ident' && t.value === 'from' && next?.type === 'string' && next.value.includes('..')) {
      add(`parent traversal import "${next.value}"`, 'fs:write')
    }
  }

  return findings
}

let cachedPermissionSupport = null
function supportsNodePermissionFlag() {
  if (cachedPermissionSupport !== null) return cachedPermissionSupport
  const probe = spawnSync(process.execPath, ['--permission', '-e', 'process.exit(0)'], {
    env: {},
    timeout: 3000,
    stdio: 'ignore',
  })
  cachedPermissionSupport = probe.status === 0
  return cachedPermissionSupport
}

const ISOLATED_SMOKE_HARNESS = `
import { pathToFileURL } from 'node:url';
const [entryAbs, expectedId] = process.argv.slice(1);
function createMockCtx(pluginId) {
  let activeHandles = 0;
  let totalEffects = 0;
  const disposers = [];
  const track = (map, key, value) => {
    map.set(key, value);
    activeHandles++;
    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      map.delete(key);
      activeHandles--;
    };
  };
  const maps = { hooks: new Map(), routes: new Map(), services: new Map(), pills: new Map(), commands: new Map(), cards: new Map() };
  const ctx = {
    pipeline: {
      registerTrack: (entry) => track(maps.hooks, 'track:' + entry.id, entry),
      registerRefusalDetector: (entry) => track(maps.hooks, 'detector:' + entry.id, entry),
      registerRequestHook: (entry) => track(maps.hooks, 'hook:' + entry.id, entry),
      compileNow: () => true,
      acquire: () => ({ snapshot: {}, acquiredAt: Date.now(), release: () => {} }),
      peek: () => ({}),
      getStats: () => ({ version: 1, registrySeq: 1, activeRefs: 0, retiredPending: 0, oldestRefAgeMs: 0, compileCount: 1, compileErrors: 0, lastCompileError: '', trackCount: 0, detectorCount: 0, hookCount: maps.hooks.size }),
    },
    ui: {
      registerTab: (def) => track(maps.cards, 'tab:' + def.id, def),
      registerWidget: (def) => track(maps.cards, 'widget:' + def.id, def),
      registerStatusPill: (def) => track(maps.pills, def.id, def),
      registerCommand: (def) => track(maps.commands, def.id, def),
      registerCard: (def, owner) => track(maps.cards, def.id || owner + ':card', def),
      registerSurface: (id, _owner, provider) => track(maps.cards, 'surface:' + id, provider),
      hasSurface: (id) => maps.cards.has('surface:' + id),
      getSurface: (id) => maps.cards.get('surface:' + id) || null,
    },
    http: {
      route: (method, path, handler) => track(maps.routes, method + ':' + path, handler),
    },
    effect(fn) {
      totalEffects++;
      const cleanup = fn();
      if (typeof cleanup === 'function') { disposers.push(cleanup); return cleanup; }
      return () => {};
    },
    provide(serviceName, impl) { return track(maps.services, serviceName, impl); },
    on(_event, _fn) { return () => {}; },
    setInterval(_fn, _ms) { return () => {}; },
    setTimeout(_fn, _ms) { return () => {}; },
    storage: {
      async get() { return undefined; },
      async set() { return true; },
      async delete() { return false; },
      async keys() { return []; },
      async clear() { return true; },
    },
    log() {},
  };
  return {
    ctx,
    getState: () => ({ activeHandles, totalEffects }),
    disposeAll() {
      for (let i = disposers.length - 1; i >= 0; i--) disposers[i]();
    },
  };
}
const mod = await import(pathToFileURL(entryAbs).href);
const def = mod?.default && typeof mod.default === 'object' ? mod.default : mod;
if (!def || typeof def.apply !== 'function') throw new Error('entry module must export default object with apply(ctx, config)');
if (def.name !== expectedId) throw new Error('export name "' + def.name + '" does not match manifest id "' + expectedId + '"');
const mock = createMockCtx(expectedId);
def.apply(mock.ctx, def.defaultConfig || {});
const mounted = mock.getState();
if (mounted.totalEffects < 1) throw new Error('apply() must register at least 1 resource via ctx.effect()');
if (typeof def.getMetrics === 'function') {
  const metrics = def.getMetrics();
  if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) throw new Error('getMetrics() must return a plain object');
}
if (typeof def.onConfigUpdate === 'function') {
  def.onConfigUpdate(def.defaultConfig || {}, def.defaultConfig || {}, mock.ctx);
}
mock.disposeAll();
const disposed = mock.getState();
console.log(JSON.stringify({ ok: disposed.activeHandles === 0, effects: mounted.totalEffects, leaked: disposed.activeHandles }));
`

function runIsolatedGate4(pluginDir, entryAbs, pluginId) {
  const nodeArgs = []
  if (supportsNodePermissionFlag()) {
    nodeArgs.push('--permission', `--allow-fs-read=${pluginDir}`)
  }
  nodeArgs.push('--input-type=module', '-e', ISOLATED_SMOKE_HARNESS, '--', entryAbs, pluginId)
  const out = execFileSync(process.execPath, nodeArgs, {
    cwd: pluginDir,
    env: {}, // ZERO runner secrets / tokens passed to plugin code!
    timeout: 5000,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const lastLine = out.trim().split(/\r?\n/).pop() || '{}'
  return JSON.parse(lastLine)
}

export function scanRepoForPrivateKeys(rootDir = ROOT_DIR) {
  const hits = []
  const walk = (cur) => {
    for (const entry of readdirSync(cur, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue
      const full = join(cur, entry.name)
      const rel = full.slice(rootDir.length + 1).replace(/\\/g, '/')
      if (entry.isSymbolicLink()) continue
      if (entry.isDirectory()) {
        walk(full)
      } else if (entry.isFile()) {
        if (/\.pem$/i.test(entry.name) || /\.(?:key|p12|pfx)$/i.test(entry.name)) {
          hits.push(`forbidden-key-file:${rel}`)
          continue
        }
        try {
          const text = readFileSync(full, 'utf8')
          if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) {
            hits.push(`private-key-material:${rel}`)
          }
        } catch {}
      }
    }
  }
  walk(rootDir)
  return hits
}

export async function validateMarketplace({ rootDir = ROOT_DIR, quiet = false, release = false } = {}) {
  const pluginsDir = join(rootDir, 'plugins')
  const registryPath = join(rootDir, 'registry.json')
  const maintainersPath = join(rootDir, 'maintainers.json')
  const errors = []
  const scorecard = []
  const log = (s) => { if (!quiet) console.log(s) }

  let gate1Fails = 0
  let gate2Fails = 0
  let gate3Fails = 0
  let gate4Fails = 0
  let gate4Executions = 0

  // Gate 1: Schema, Maintainer Trust & Deterministic Registry Parity
  if (!existsSync(registryPath)) {
    return { ok: false, errors: ['[Gate 1] registry.json does not exist.'], scorecard, gate4Executions }
  }
  const rawRegistry = readFileSync(registryPath, 'utf8').replace(/\r\n/g, '\n')
  let registry
  try {
    registry = JSON.parse(rawRegistry)
  } catch (err) {
    return { ok: false, errors: [`[Gate 1] registry.json invalid JSON: ${err.message}`], scorecard, gate4Executions }
  }

  const maintainers = loadMaintainers(maintainersPath)
  if (registry.schemaVersion !== '1.0.0') {
    gate1Fails++; errors.push(`[Gate 1] invalid schemaVersion: ${registry.schemaVersion}`)
  }
  if (!registry.marketplace || !Array.isArray(registry.categories) || !Array.isArray(registry.plugins)) {
    gate1Fails++; errors.push('[Gate 1] registry missing required top-level fields')
  }
  if (rootDir === ROOT_DIR) {
    try {
      const expectedJson = buildRegistryJson()
      if (rawRegistry !== expectedJson) {
        gate1Fails++; errors.push('[Gate 1] registry.json does not match deterministic build-registry.mjs output')
      }
    } catch (err) {
      gate1Fails++; errors.push(`[Gate 1] build-registry failed: ${err?.message || err}`)
    }
  }

  const diskDirs = existsSync(pluginsDir)
    ? readdirSync(pluginsDir)
        .filter((name) => !name.startsWith('.') && !name.startsWith('_'))
        .filter((name) => {
          const st = lstatSync(join(pluginsDir, name))
          if (st.isSymbolicLink()) {
            gate2Fails++
            errors.push(`[Gate 2] symlink forbidden in plugins/: ${name}`)
            return false
          }
          return st.isDirectory()
        })
        .sort()
    : []

  const regIds = new Set()
  for (const p of registry.plugins || []) {
    if (!ID_RE.test(String(p.id || ''))) { gate1Fails++; errors.push(`[Gate 1] invalid plugin id: ${p.id}`) }
    if (regIds.has(p.id)) { gate1Fails++; errors.push(`[Gate 1] duplicate plugin id: ${p.id}`) }
    regIds.add(p.id)
    if (!SEMVER_RE.test(String(p.version || ''))) { gate1Fails++; errors.push(`[Gate 1] ${p.id}: invalid semver ${p.version}`) }
    if (!VALID_CATEGORIES.has(p.category)) { gate1Fails++; errors.push(`[Gate 1] ${p.id}: invalid category ${p.category}`) }
    if (!VALID_RISK_TIERS.has(p.riskTier)) { gate1Fails++; errors.push(`[Gate 1] ${p.id}: invalid riskTier ${p.riskTier}`) }
    if (!VALID_TRUST_LEVELS.has(p.trustLevel)) { gate1Fails++; errors.push(`[Gate 1] ${p.id}: invalid trustLevel ${p.trustLevel}`) }
    const expectedTrust = deriveTrustLevel(p.id, maintainers)
    if (p.trustLevel !== expectedTrust) {
      gate1Fails++
      errors.push(`[Gate 1] ${p.id}: trustLevel="${p.trustLevel}" does not match maintainers.json derived "${expectedTrust}"`)
    }
  }
  for (const d of diskDirs) {
    if (!regIds.has(d)) { gate1Fails++; errors.push(`[Gate 1] plugins/${d} is missing from registry.json`) }
  }

  log(`${gate1Fails === 0 ? 'PASS' : 'FAIL'} [Gate 1] Schema, Maintainer Trust & Registry Parity (${(registry.plugins || []).length} plugins)`)

  // Gates 2, 3 -> HARD SHORT-CIRCUIT -> Isolated Gate 4
  for (const p of registry.plugins || []) {
    const pluginDir = join(pluginsDir, p.id)
    const row = { id: p.id, version: p.version, riskTier: p.riskTier, trustLevel: p.trustLevel, g2: 'PASS', g3: 'PASS', g4: 'PASS', effects: 0, leaked: 0 }
    let pluginBlocked = gate1Fails > 0
    let entryAbs = ''

    // Gate 2: Integrity, Symlink Ban & Realpath Containment
    try {
      entryAbs = resolveContainedEntry(pluginDir, p.source?.entry || '')
      const actualFiles = listPluginFiles(pluginDir)
      const declaredFiles = (p.integrity?.files || []).map((f) => f.path).sort()
      if (JSON.stringify(actualFiles) !== JSON.stringify(declaredFiles)) {
        throw new Error(`file list mismatch: expected [${declaredFiles.join(',')}] got [${actualFiles.join(',')}]`)
      }
      const recomputed = []
      for (const f of p.integrity.files) {
        if (!ALLOWED_PLUGIN_EXTS.has(extname(f.path).toLowerCase())) {
          throw new Error(`disallowed file extension: ${f.path}`)
        }
        const info = computeFileIntegrity(join(pluginDir, f.path))
        if (info.sha256 !== f.sha256 || info.bytes !== f.bytes) {
          throw new Error(`SHA-256 mismatch on ${f.path}`)
        }
        recomputed.push(`${f.path}:${info.sha256}\n`)
      }
      const digest = createHash('sha256').update(recomputed.join(''), 'utf8').digest('hex')
      if (digest !== p.integrity.digest) {
        throw new Error('aggregate digest mismatch')
      }

      // Check manifest cannot self-declare higher trustLevel + mandatory valid icon
      const manifestPath = join(pluginDir, 'alice-plugin.json')
      if (!existsSync(manifestPath)) {
        row.g3 = 'FAIL'
        gate3Fails++
        pluginBlocked = true
        errors.push(`[Gate 3] ${p.id}: missing alice-plugin.json`)
      } else {
        const manifestObj = JSON.parse(readFileSync(manifestPath, 'utf8'))
        const expectedTrust = deriveTrustLevel(p.id, maintainers)
        if (manifestObj.trustLevel && manifestObj.trustLevel !== expectedTrust && (manifestObj.trustLevel === 'official' || manifestObj.trustLevel === 'verified')) {
          row.g3 = 'FAIL'
          gate3Fails++
          pluginBlocked = true
          errors.push(`[Gate 3] ${p.id}: manifest self-declared trustLevel="${manifestObj.trustLevel}" denied (expected "${expectedTrust}")`)
        }
        const iconCheck = validateIconFile(pluginDir, manifestObj.icon)
        if (!iconCheck.ok) {
          row.g3 = 'FAIL'
          gate3Fails++
          pluginBlocked = true
          errors.push(`[Gate 3] ${p.id}: invalid/missing icon (${iconCheck.error})`)
        } else if (String(p.icon || '').trim() !== iconCheck.rel) {
          row.g3 = 'FAIL'
          gate3Fails++
          pluginBlocked = true
          errors.push(`[Gate 3] ${p.id}: registry icon "${p.icon}" mismatches manifest "${iconCheck.rel}"`)
        } else {
          const expectedUri = `data:${iconCheck.mime};base64,${iconCheck.buf.toString('base64')}`
          if (typeof p.iconDataUri !== 'string' || p.iconDataUri !== expectedUri) {
            row.g3 = 'FAIL'
            gate3Fails++
            pluginBlocked = true
            errors.push(`[Gate 3] ${p.id}: iconDataUri missing or mismatch with on-disk ${iconCheck.rel}`)
          }
        }
      }

      // Gate 3: Lexical/Token Static Security Audit
      for (const rel of actualFiles) {
        if (!/\.(?:mjs|js)$/i.test(rel)) continue
        const code = readFileSync(join(pluginDir, rel), 'utf8')
        const findings = auditPluginCode(code)
        for (const f of findings) {
          row.g3 = 'FAIL'
          gate3Fails++
          pluginBlocked = true
          errors.push(`[Gate 3] ${p.id}/${rel}: forbidden pattern "${f.rule}" (capability=${f.capability})`)
        }
      }
    } catch (err) {
      row.g2 = 'FAIL'
      gate2Fails++
      pluginBlocked = true
      errors.push(`[Gate 2] ${p.id}: ${err?.message || err}`)
    }

    // HARD SHORT-CIRCUIT: Never run Gate 4 if Gate 1, 2, or 3 failed!
    if (pluginBlocked || !entryAbs) {
      row.g4 = 'SKIPPED_BLOCKED'
      scorecard.push(row)
      continue
    }

    // Gate 4: Isolated Child-Process Cordis Mock Lifecycle Smoke Test (empty env, no secrets)
    try {
      gate4Executions++
      const res = runIsolatedGate4(pluginDir, entryAbs, p.id)
      row.effects = Number(res.effects || 0)
      row.leaked = Number(res.leaked || 0)
      if (!res.ok || row.leaked !== 0) {
        row.g4 = 'FAIL'
        gate4Fails++
        errors.push(`[Gate 4] ${p.id}: leaked ${row.leaked} active handle(s) after dispose`)
      }
    } catch (err) {
      row.g4 = 'FAIL'
      gate4Fails++
      errors.push(`[Gate 4] ${p.id}: ${String(err?.stderr || err?.message || err).trim()}`)
    }

    scorecard.push(row)
  }

  log(`${gate2Fails === 0 ? 'PASS' : 'FAIL'} [Gate 2] SHA-256 Integrity, Symlink Ban & Path Containment`)
  log(`${gate3Fails === 0 ? 'PASS' : 'FAIL'} [Gate 3] Lexical Static Security Audit (Short-Circuit Enabled)`)
  log(`${gate4Fails === 0 ? 'PASS' : 'FAIL'} [Gate 4] Isolated Child-Process Lifecycle (env={}, executions=${gate4Executions})`)

  if (release) {
    let releaseFails = 0
    const keyLeaks = scanRepoForPrivateKeys(rootDir)
    for (const leak of keyLeaks) {
      releaseFails++
      errors.push(`[Gate Release] ${leak}`)
    }
    const sigPath = join(rootDir, 'registry.sig.json')
    if (!existsSync(sigPath)) {
      releaseFails++
      errors.push('[Gate Release] registry.sig.json missing (required in --release mode)')
    } else {
      try {
        const sigEnvelope = JSON.parse(readFileSync(sigPath, 'utf8'))
        const sigRes = verifyRegistrySignature({
          registryRaw: rawRegistry,
          sigEnvelope,
          publicKeys: maintainers.publicKeys || [],
          requireCommitSha: true,
        })
        if (!sigRes.ok) {
          releaseFails++
          errors.push(`[Gate Release] signature invalid: ${sigRes.error}`)
        }
      } catch (err) {
        releaseFails++
        errors.push(`[Gate Release] signature parse failed: ${err?.message || err}`)
      }
    }
    log(`${releaseFails === 0 ? 'PASS' : 'FAIL'} [Gate Release] Ed25519 Signature (<=90d, 40-hex commit) & Zero Private Keys`)
  }

  return {
    ok: errors.length === 0,
    errors,
    scorecard,
    gate4Executions,
    permissionIsolated: supportsNodePermissionFlag(),
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) {
  const release = process.argv.includes('--release')
  validateMarketplace({ release }).then((res) => {
    console.log('\nSafety Scorecard:')
    for (const r of res.scorecard) {
      console.log(`  - ${r.id}@${r.version} [trust=${r.trustLevel} risk=${r.riskTier}] integrity=${r.g2} security=${r.g3} lifecycle=${r.g4} effects=${r.effects} leaked=${r.leaked}`)
    }
    if (process.env.GITHUB_STEP_SUMMARY) {
      const lines = [
        '### AL-1S Cordis Marketplace Safety Scorecard',
        '',
        '| Plugin | Version | Trust | Risk | Integrity | Security | Lifecycle | Effects | Leaked |',
        '| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |',
        ...res.scorecard.map((r) => `| \`${r.id}\` | ${r.version} | ${r.trustLevel} | ${r.riskTier} | ${r.g2} | ${r.g3} | ${r.g4} | ${r.effects} | ${r.leaked} |`),
        '',
      ]
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n'), 'utf8')
    }
    if (!res.ok) {
      console.error('\nValidation Errors:')
      for (const e of res.errors) console.error(`  x ${e}`)
      process.exit(1)
    }
    console.log(`\nALL 4 GATES PASS (${res.scorecard.length} plugins verified, permissionIsolated=${res.permissionIsolated}).`)
  }).catch((err) => {
    console.error('FATAL:', err?.stack || err)
    process.exit(1)
  })
}
