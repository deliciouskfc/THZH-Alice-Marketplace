#!/usr/bin/env node
/**
 * Ed25519 deterministic registry signer & verifier for THZH-Alice-Marketplace.
 * Zero external dependencies (Node >= 18).
 *
 * Usage:
 *   node scripts/sign-registry.mjs --keygen --pub-out <path> --key-out <path>
 *   node scripts/sign-registry.mjs --sign --key <pemPath> --key-id <id> --seq <int> [--commit <sha>] [--days <30>]
 *   node scripts/sign-registry.mjs --verify [--min-seq <int>]
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const REGISTRY_PATH = join(ROOT_DIR, 'registry.json')
const MAINTAINERS_PATH = join(ROOT_DIR, 'maintainers.json')
const SIG_PATH = join(ROOT_DIR, 'registry.sig.json')

/** Deterministic canonical JSON serialization with sorted object keys. */
export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null'
  if (typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new Error('canonicalJson does not support non-finite numbers')
    }
    return JSON.stringify(value)
  }
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']'
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort()
    const parts = []
    for (const k of keys) {
      if (value[k] === undefined) continue
      parts.push(`${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    }
    return '{' + parts.join(',') + '}'
  }
  throw new Error(`canonicalJson unsupported type: ${typeof value}`)
}

export function computeRegistrySha256(registryRaw) {
  const normalized = String(registryRaw || '').replace(/\r\n/g, '\n')
  return createHash('sha256').update(normalized, 'utf8').digest('hex')
}

export const MAX_SIG_TTL_DAYS = 90
export const MAX_SIG_TTL_MS = MAX_SIG_TTL_DAYS * 24 * 3600 * 1000
const COMMIT_SHA_40_RE = /^[0-9a-f]{40}$/i

export function buildSignedEnvelope({ registryRaw, seq, revision = '', keyId, commitSha = '', expiresAt, nowMs = Date.now(), requireCommitSha = false }) {
  const nSeq = Number(seq)
  if (!Number.isInteger(nSeq) || nSeq < 1) {
    throw new Error(`invalid seq (must be positive integer): ${seq}`)
  }
  if (!keyId || typeof keyId !== 'string') {
    throw new Error('keyId is required')
  }
  const normCommit = String(commitSha || '').trim()
  if ((requireCommitSha || normCommit) && !COMMIT_SHA_40_RE.test(normCommit)) {
    throw new Error(`invalid commitSha (must be 40-hex): ${normCommit}`)
  }
  const exp = expiresAt || new Date(nowMs + 30 * 24 * 3600 * 1000).toISOString()
  const expMs = Date.parse(String(exp))
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    throw new Error('expiresAt must be a valid future ISO timestamp')
  }
  if (expMs - nowMs > MAX_SIG_TTL_MS + 60_000) {
    throw new Error(`expiresAt exceeds max TTL of ${MAX_SIG_TTL_DAYS} days`)
  }
  return {
    schemaVersion: '1.0.0',
    algorithm: 'ed25519',
    keyId,
    seq: nSeq,
    revision: String(revision || `seq-${nSeq}`),
    commitSha: normCommit,
    expiresAt: String(exp),
    registrySha256: computeRegistrySha256(registryRaw),
  }
}

export function signRegistryPayload({ registryRaw, privateKeyPem, seq, revision = '', keyId, commitSha = '', expiresAt, nowMs = Date.now(), requireCommitSha = false }) {
  const payload = buildSignedEnvelope({ registryRaw, seq, revision, keyId, commitSha, expiresAt, nowMs, requireCommitSha })
  const message = Buffer.from(canonicalJson(payload), 'utf8')
  const keyObj = createPrivateKey(privateKeyPem)
  const signature = sign(null, message, keyObj).toString('base64')
  return {
    ...payload,
    signature,
  }
}

export function verifyRegistrySignature({
  registryRaw,
  sigEnvelope,
  publicKeys = [],
  minSeq = 0,
  cachedSha256 = '',
  requireCommitSha = false,
  nowMs = Date.now(),
}) {
  if (!sigEnvelope || typeof sigEnvelope !== 'object') {
    return { ok: false, error: 'missing-signature-envelope' }
  }
  if (sigEnvelope.algorithm !== 'ed25519') {
    return { ok: false, error: `unsupported-algorithm:${sigEnvelope.algorithm}` }
  }
  const seq = Number(sigEnvelope.seq)
  if (!Number.isInteger(seq) || seq < 1) {
    return { ok: false, error: 'invalid-seq' }
  }
  const normMinSeq = Number(minSeq || 0)
  if (seq < normMinSeq) {
    return { ok: false, error: `rollback-detected:seq=${seq}<minSeq=${normMinSeq}` }
  }
  const commitSha = String(sigEnvelope.commitSha || '').trim()
  if (requireCommitSha || commitSha) {
    if (!COMMIT_SHA_40_RE.test(commitSha)) {
      return { ok: false, error: `invalid-commit-sha:${commitSha || 'missing'}` }
    }
  }
  const expMs = Date.parse(String(sigEnvelope.expiresAt || ''))
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    return { ok: false, error: 'signature-expired' }
  }
  if (expMs - nowMs > MAX_SIG_TTL_MS + 60_000) {
    return { ok: false, error: `signature-ttl-too-long:>${MAX_SIG_TTL_DAYS}d` }
  }
  const expectedSha = computeRegistrySha256(registryRaw)
  if (sigEnvelope.registrySha256 !== expectedSha) {
    return { ok: false, error: 'registry-sha256-mismatch' }
  }
  if (cachedSha256 && normMinSeq > 0 && seq === normMinSeq && expectedSha !== cachedSha256) {
    return { ok: false, error: `replay-detected:seq=${seq}-digest-mismatch` }
  }
  const keyRec = (publicKeys || []).find((k) => k && k.keyId === sigEnvelope.keyId && k.algorithm === 'ed25519')
  if (!keyRec || !keyRec.publicKeyPem) {
    return { ok: false, error: `unknown-key-id:${sigEnvelope.keyId}` }
  }
  const { signature, ...unsignedPayload } = sigEnvelope
  if (typeof signature !== 'string' || !signature.length) {
    return { ok: false, error: 'missing-signature-bytes' }
  }
  try {
    const pubKey = createPublicKey(keyRec.publicKeyPem)
    const message = Buffer.from(canonicalJson(unsignedPayload), 'utf8')
    const sigBuf = Buffer.from(signature, 'base64')
    const valid = verify(null, message, pubKey, sigBuf)
    if (!valid) return { ok: false, error: 'invalid-ed25519-signature' }
    return { ok: true, seq, keyId: sigEnvelope.keyId, commitSha, registrySha256: expectedSha, expiresAt: sigEnvelope.expiresAt }
  } catch (err) {
    return { ok: false, error: `verify-error:${err?.message || err}` }
  }
}

function getArg(argv, flag, fallback = '') {
  const idx = argv.indexOf(flag)
  return idx >= 0 && argv[idx + 1] ? argv[idx + 1] : fallback
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) {
  const argv = process.argv.slice(2)
  if (argv.includes('--keygen')) {
    const keyOut = getArg(argv, '--key-out')
    const pubOut = getArg(argv, '--pub-out')
    if (!keyOut || !pubOut) {
      console.error('Usage: node scripts/sign-registry.mjs --keygen --key-out <private.pem> --pub-out <public.pem>')
      process.exit(1)
    }
    const resolvedKey = resolve(keyOut)
    if (resolvedKey.startsWith(ROOT_DIR)) {
      console.error('REFUSED: private key output must be outside the git repository directory.')
      process.exit(1)
    }
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    writeFileSync(resolvedKey, privateKey.export({ type: 'pkcs8', format: 'pem' }), { encoding: 'utf8', mode: 0o600 })
    writeFileSync(resolve(pubOut), publicKey.export({ type: 'spki', format: 'pem' }), 'utf8')
    console.log('OK: generated Ed25519 keypair.')
    process.exit(0)
  }

  if (argv.includes('--sign')) {
    const keyPath = getArg(argv, '--key')
    const keyId = getArg(argv, '--key-id', 'thzh-alice-2026-ed25519-1')
    const seq = Number(getArg(argv, '--seq', '1'))
    const commitSha = getArg(argv, '--commit', '')
    const days = Number(getArg(argv, '--days', '30'))
    const outPath = getArg(argv, '--out', SIG_PATH)
    if (!Number.isFinite(days) || days < 1 || days > MAX_SIG_TTL_DAYS) {
      console.error(`FAIL: --days must be between 1 and ${MAX_SIG_TTL_DAYS}.`)
      process.exit(1)
    }
    if (!keyPath || !existsSync(keyPath)) {
      console.error('FAIL: --key <private.pem> is required and must exist.')
      process.exit(1)
    }
    const registryRaw = readFileSync(REGISTRY_PATH, 'utf8')
    const privateKeyPem = readFileSync(keyPath, 'utf8')
    const expiresAt = new Date(Date.now() + days * 24 * 3600 * 1000).toISOString()
    const env = signRegistryPayload({ registryRaw, privateKeyPem, seq, keyId, commitSha, expiresAt, requireCommitSha: Boolean(commitSha) })
    writeFileSync(resolve(outPath), JSON.stringify(env, null, 2) + '\n', 'utf8')
    console.log(`OK: wrote signed envelope (seq=${env.seq}, keyId=${env.keyId}) -> ${outPath}`)
    process.exit(0)
  }

  if (argv.includes('--verify')) {
    const minSeq = Number(getArg(argv, '--min-seq', '0'))
    const cachedSha256 = getArg(argv, '--cached-sha', '')
    const requireCommitSha = argv.includes('--release')
    const sigPath = getArg(argv, '--sig', SIG_PATH)
    if (!existsSync(sigPath)) {
      console.error(`FAIL: signature file not found: ${sigPath}`)
      process.exit(1)
    }
    const maintainers = JSON.parse(readFileSync(MAINTAINERS_PATH, 'utf8'))
    const registryRaw = readFileSync(REGISTRY_PATH, 'utf8')
    const sigEnvelope = JSON.parse(readFileSync(sigPath, 'utf8'))
    const res = verifyRegistrySignature({
      registryRaw,
      sigEnvelope,
      publicKeys: maintainers.publicKeys || [],
      minSeq,
      cachedSha256,
      requireCommitSha,
    })
    if (!res.ok) {
      console.error(`FAIL: ${res.error}`)
      process.exit(1)
    }
    console.log(`PASS: Ed25519 signature valid (seq=${res.seq}, keyId=${res.keyId})`)
    process.exit(0)
  }

  console.error('Usage: --keygen | --sign | --verify')
  process.exit(1)
}
