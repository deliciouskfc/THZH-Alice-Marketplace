#!/usr/bin/env node
/**
 * Deterministic registry builder for THZH-Alice-Marketplace.
 * Zero external dependencies (Node >= 22).
 * Usage:
 *   node scripts/build-registry.mjs          # write registry.json
 *   node scripts/build-registry.mjs --check  # exit 1 if registry.json is out of sync
 */
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PLUGINS_DIR = join(ROOT_DIR, 'plugins')
const REGISTRY_PATH = join(ROOT_DIR, 'registry.json')

export const REPO_SLUG = 'thomasthzh/THZH-Alice-Marketplace'
export const REPO_URL = `https://github.com/${REPO_SLUG}`
export const RAW_BASE_URL = `https://raw.githubusercontent.com/${REPO_SLUG}/main`

export const CATEGORIES = [
  { id: 'security', label: '安全护盾', description: '请求头清理、权限审计与边界防护插件' },
  { id: 'network', label: '网络与路由', description: '代理策略、隧道与分流增强插件' },
  { id: 'observability', label: '观测与遥测', description: '标签追踪、指标统计与健康诊断插件' },
  { id: 'ui', label: '界面与动效', description: '控制台卡片、徽标与交互增强插件' },
  { id: 'workflow', label: '工作流协同', description: '自动化命令、IDE 联动与效率工具插件' },
  { id: 'template', label: '开发模板', description: '官方脚手架与最佳实践示例插件' },
]

const IGNORED_FILES = new Set(['.DS_Store', 'Thumbs.db'])
const TEXT_EXTS = new Set(['.mjs', '.js', '.json', '.md', '.txt', '.css', '.html', '.ts', '.yml', '.yaml'])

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

export function listPluginFiles(dirPath, baseDir = dirPath) {
  const out = []
  for (const name of readdirSync(dirPath).sort()) {
    if (IGNORED_FILES.has(name)) continue
    const full = join(dirPath, name)
    const st = statSync(full)
    if (st.isDirectory()) {
      out.push(...listPluginFiles(full, baseDir))
    } else if (st.isFile()) {
      const rel = relative(baseDir, full).replace(/\\/g, '/')
      out.push(rel)
    }
  }
  return out.sort()
}

export function resolveContainedEntry(pluginDir, entry) {
  const absDir = resolve(pluginDir)
  const absEntry = resolve(absDir, entry)
  const rel = relative(absDir, absEntry)
  if (!rel || rel.startsWith('..') || resolve(rel) === absEntry) {
    throw new Error(`entry escapes plugin directory: ${entry}`)
  }
  if (!existsSync(absEntry)) {
    throw new Error(`entry file not found: ${entry}`)
  }
  return absEntry
}

export function buildRegistryObject() {
  if (!existsSync(PLUGINS_DIR)) {
    throw new Error(`plugins directory not found: ${PLUGINS_DIR}`)
  }

  const dirs = readdirSync(PLUGINS_DIR)
    .filter((name) => !name.startsWith('.') && !name.startsWith('_'))
    .sort()

  const plugins = []

  for (const dirName of dirs) {
    const pluginDir = join(PLUGINS_DIR, dirName)
    if (!statSync(pluginDir).isDirectory()) continue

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

    resolveContainedEntry(pluginDir, String(manifest.entry || ''))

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
      trustLevel: String(manifest.trustLevel || 'community'),
      tags: Array.isArray(manifest.tags) ? manifest.tags.map(String) : [],
      engines: {
        alice: String(manifest.engines?.alice || '>=23.0.0'),
        node: String(manifest.engines?.node || '>=22.0.0'),
      },
      inject,
      provides: Array.isArray(manifest.provides) ? manifest.provides.map(String) : [],
      capabilities: Array.isArray(manifest.capabilities) ? manifest.capabilities.map(String) : [],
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
