#!/usr/bin/env node
/**
 * Deterministic registry builder for THZH-Alice-Marketplace.
 * Zero external dependencies (Node >= 22).
 * Usage:
 *   node scripts/build-registry.mjs          # write registry.json
 *   node scripts/build-registry.mjs --check  # exit 1 if registry.json is out of sync
 */
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PLUGINS_DIR = join(ROOT_DIR, 'plugins')
const REGISTRY_PATH = join(ROOT_DIR, 'registry.json')
const MAINTAINERS_PATH = join(ROOT_DIR, 'maintainers.json')

export const REPO_SLUG = 'thomasthzh/THZH-Alice-Marketplace'
export const REPO_URL = `https://github.com/${REPO_SLUG}`
export const RAW_BASE_URL = `https://raw.githubusercontent.com/${REPO_SLUG}/main`

export const MAX_PLUGIN_FILES = 64
export const MAX_PLUGIN_TOTAL_BYTES = 5 * 1024 * 1024
export const ALLOWED_PLUGIN_EXTS = new Set(['.mjs', '.js', '.json', '.md', '.txt', '.svg', '.png'])

export function loadMaintainers(maintainersPath = MAINTAINERS_PATH) {
  if (!existsSync(maintainersPath)) {
    return { schemaVersion: '1.0.0', official: [], verified: [], publicKeys: [] }
  }
  const raw = JSON.parse(readFileSync(maintainersPath, 'utf8'))
  return {
    schemaVersion: String(raw.schemaVersion || '1.0.0'),
    official: Array.isArray(raw.official) ? raw.official.map(String) : [],
    verified: Array.isArray(raw.verified) ? raw.verified.map(String) : [],
    publicKeys: Array.isArray(raw.publicKeys) ? raw.publicKeys : [],
  }
}

export function deriveTrustLevel(pluginId, maintainers) {
  const m = maintainers || loadMaintainers()
  if (m.official.includes(pluginId)) return 'official'
  if (m.verified.includes(pluginId)) return 'verified'
  return 'community'
}

export const CATEGORIES = [
  { id: 'security', label: '安全护盾', description: '请求头清理、权限审计与边界防护插件' },
  { id: 'network', label: '网络与路由', description: '代理策略、隧道与分流增强插件' },
  { id: 'observability', label: '观测与遥测', description: '标签追踪、指标统计与健康诊断插件' },
  { id: 'ui', label: '界面与动效', description: '控制台卡片、徽标与交互增强插件' },
  { id: 'workflow', label: '工作流协同', description: '自动化命令、IDE 联动与效率工具插件' },
  { id: 'template', label: '开发模板', description: '官方脚手架与最佳实践示例插件' },
]

const IGNORED_FILES = new Set(['.DS_Store', 'Thumbs.db'])
const TEXT_EXTS = new Set(['.mjs', '.js', '.json', '.md', '.txt', '.svg', '.css', '.html', '.ts', '.yml', '.yaml'])

export function computeFileIntegrity(absPath) {
  const raw = readFileSync(absPath)
  const ext = extname(absPath).toLowerCase()
  const normalized = TEXT_EXTS.has(ext)
    ? Buffer.from(raw.toString('utf8').replace(/\r\n/g, '\n'), 'utf8')
    : raw
  return {
    sha256: createHash('sha256').update(normalized).digest('hex'),
    bytes: normalized.byteLength,
  }
}

function isPathInside(baseReal, targetReal) {
  const rel = relative(baseReal, targetReal)
  return Boolean(rel) && !rel.startsWith('..') && !rel.includes(':') && resolve(baseReal, rel) === targetReal
}

export function listPluginFiles(dirPath, baseDir = dirPath, baseReal = '') {
  const rootReal = baseReal || realpathSync(baseDir)
  const out = []
  let totalBytes = 0
  const walk = (cur) => {
    for (const name of readdirSync(cur).sort()) {
      if (IGNORED_FILES.has(name)) continue
      const full = join(cur, name)
      const st = lstatSync(full)
      if (st.isSymbolicLink()) {
        throw new Error(`symlink forbidden in plugin directory: ${relative(baseDir, full)}`)
      }
      const realFull = realpathSync(full)
      if (!isPathInside(rootReal, realFull)) {
        throw new Error(`path escapes plugin directory: ${relative(baseDir, full)}`)
      }
      if (st.isDirectory()) {
        walk(full)
      } else if (st.isFile()) {
        const rel = relative(baseDir, full).replace(/\\/g, '/')
        const ext = extname(rel).toLowerCase()
        if (!ALLOWED_PLUGIN_EXTS.has(ext)) {
          throw new Error(`disallowed file extension in plugin: ${rel}`)
        }
        totalBytes += st.size
        out.push(rel)
        if (out.length > MAX_PLUGIN_FILES) {
          throw new Error(`plugin exceeds max file count (${MAX_PLUGIN_FILES})`)
        }
        if (totalBytes > MAX_PLUGIN_TOTAL_BYTES) {
          throw new Error(`plugin exceeds max total bytes (${MAX_PLUGIN_TOTAL_BYTES})`)
        }
      }
    }
  }
  walk(dirPath)
  return out.sort()
}

export function resolveContainedEntry(pluginDir, entry) {
  const baseSt = lstatSync(pluginDir)
  if (baseSt.isSymbolicLink()) {
    throw new Error(`plugin directory must not be a symlink: ${pluginDir}`)
  }
  const realDir = realpathSync(pluginDir)
  const absEntry = resolve(realDir, entry)
  if (!isPathInside(realDir, absEntry)) {
    throw new Error(`entry escapes plugin directory: ${entry}`)
  }
  if (!existsSync(absEntry)) {
    throw new Error(`entry file not found: ${entry}`)
  }
  const entrySt = lstatSync(absEntry)
  if (entrySt.isSymbolicLink() || !entrySt.isFile()) {
    throw new Error(`entry must be a regular non-symlink file: ${entry}`)
  }
  const realEntry = realpathSync(absEntry)
  if (!isPathInside(realDir, realEntry)) {
    throw new Error(`entry escapes plugin directory: ${entry}`)
  }
  return realEntry
}

export function buildRegistryObject() {
  if (!existsSync(PLUGINS_DIR)) {
    throw new Error(`plugins directory not found: ${PLUGINS_DIR}`)
  }

  const maintainers = loadMaintainers()
  const dirs = readdirSync(PLUGINS_DIR)
    .filter((name) => !name.startsWith('.') && !name.startsWith('_'))
    .sort()

  const plugins = []

  for (const dirName of dirs) {
    const pluginDir = join(PLUGINS_DIR, dirName)
    const dirSt = lstatSync(pluginDir)
    if (dirSt.isSymbolicLink()) {
      throw new Error(`symlink forbidden in plugins/: ${dirName}`)
    }
    if (!dirSt.isDirectory()) continue

    const manifestPath = join(pluginDir, 'alice-plugin.json')
    if (!existsSync(manifestPath)) {
      throw new Error(`missing alice-plugin.json in plugins/${dirName}`)
    }

    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
    const id = String(manifest.id || '').trim()
    if (!id) throw new Error(`missing id in plugins/${dirName}/alice-plugin.json`)
    if (id !== dirName) {
      throw new Error(`plugin directory "${dirName}" must match manifest id "${id}"`)
    }

    // Derive trustLevel strictly from maintainers.json; never let PR self-declare official/verified.
    const derivedTrust = deriveTrustLevel(id, maintainers)
    if (manifest.trustLevel && manifest.trustLevel !== derivedTrust && (manifest.trustLevel === 'official' || manifest.trustLevel === 'verified')) {
      throw new Error(`plugin "${id}" self-declared trustLevel="${manifest.trustLevel}" but maintainers.json grants "${derivedTrust}"`)
    }

    resolveContainedEntry(pluginDir, String(manifest.entry || ''))
    const iconRel = String(manifest.icon || '').trim().replace(/\\/g, '/')
    if (!iconRel) {
      throw new Error(`plugin "${id}" missing required "icon" field in alice-plugin.json`)
    }
    if (!/\.(?:svg|png)$/i.test(iconRel)) {
      throw new Error(`plugin "${id}" icon must be .svg or .png: ${iconRel}`)
    }
    resolveContainedEntry(pluginDir, iconRel)
    const iconAbs = resolveContainedEntry(pluginDir, iconRel)
    const iconBufRaw = readFileSync(iconAbs)
    const iconIsSvg = /\.svg$/i.test(iconRel)
    const iconBuf = iconIsSvg ? Buffer.from(iconBufRaw.toString('utf8').replace(/\r\n/g, '\n'), 'utf8') : iconBufRaw
    const iconMime = iconIsSvg ? 'image/svg+xml' : 'image/png'
    const iconDataUri = `data:${iconMime};base64,${iconBuf.toString('base64')}`

    const relFiles = listPluginFiles(pluginDir)
    const files = relFiles.map((relPath) => {
      const info = computeFileIntegrity(join(pluginDir, relPath))
      return { path: relPath, sha256: info.sha256, bytes: info.bytes }
    })

    const digestInput = files.map((f) => `${f.path}:${f.sha256}\n`).join('')
    const digest = createHash('sha256').update(digestInput, 'utf8').digest('hex')

    const inject = Array.isArray(manifest.inject)
      ? manifest.inject.map(String)
      : (manifest.inject && typeof manifest.inject === 'object'
        ? {
            required: Array.isArray(manifest.inject.required) ? manifest.inject.required.map(String) : [],
            optional: Array.isArray(manifest.inject.optional) ? manifest.inject.optional.map(String) : [],
          }
        : [])

    plugins.push({
      id,
      displayName: String(manifest.displayName || id),
      description: String(manifest.description || ''),
      version: String(manifest.version || '0.0.0'),
      category: String(manifest.category || 'template'),
      author: String(manifest.author || 'community'),
      license: String(manifest.license || 'MIT'),
      riskTier: String(manifest.riskTier || 'low'),
      trustLevel: derivedTrust,
      tags: Array.isArray(manifest.tags) ? manifest.tags.map(String) : [],
      engines: {
        alice: String(manifest.engines?.alice || '>=23.0.0'),
        node: String(manifest.engines?.node || '>=22.0.0'),
      },
      inject,
      provides: Array.isArray(manifest.provides) ? manifest.provides.map(String) : [],
      capabilities: Array.isArray(manifest.capabilities) ? manifest.capabilities.map(String) : [],
      icon: iconRel,
      iconUrl: `${RAW_BASE_URL}/plugins/${dirName}/${iconRel}`,
      iconDataUri,
      source: {
        type: 'in-repo',
        repo: REPO_SLUG,
        path: `plugins/${dirName}`,
        entry: String(manifest.entry),
        manifestUrl: `${RAW_BASE_URL}/plugins/${dirName}/alice-plugin.json`,
      },
      integrity: {
        algorithm: 'sha256',
        digest,
        files,
      },
    })
  }

  return {
    schemaVersion: '1.0.0',
    marketplace: {
      name: 'THZH Alice Cordis Plugin Marketplace',
      repository: REPO_URL,
      rawBaseUrl: RAW_BASE_URL,
      minKernelVersion: '>=23.0.0',
    },
    categories: CATEGORIES,
    plugins,
  }
}

export function buildRegistryJson() {
  return JSON.stringify(buildRegistryObject(), null, 2) + '\n'
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) {
  const checkOnly = process.argv.includes('--check')
  const generated = buildRegistryJson()

  if (checkOnly) {
    if (!existsSync(REGISTRY_PATH)) {
      console.error('FAIL: registry.json does not exist. Run: node scripts/build-registry.mjs')
      process.exit(1)
    }
    const existing = readFileSync(REGISTRY_PATH, 'utf8').replace(/\r\n/g, '\n')
    if (existing !== generated) {
      console.error('FAIL: registry.json is out of sync with plugins/. Run: node scripts/build-registry.mjs')
      process.exit(1)
    }
    console.log('PASS: registry.json is in deterministic sync.')
    process.exit(0)
  }

  writeFileSync(REGISTRY_PATH, generated, 'utf8')
  const obj = JSON.parse(generated)
  console.log(`OK: wrote registry.json (${obj.plugins.length} plugins).`)
}
