#!/usr/bin/env node
/**
 * THZH-Alice-Marketplace — Unified Supply-Chain Verification Suite (scripts/verify-all.mjs)
 *
 * Checks:
 *  1. Existing 4-gate registry validation (scripts/validate-registry.mjs)
 *  2. Ed25519 sign/verify roundtrip + tamper / forge / rollback / expiry / unknown-key rejection
 *  3. --keygen refuses private key output inside the git repository
 *  4. index.html static safety audit (zero .innerHTML, strict plugin.id regex, prefers-reduced-motion)
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { signRegistryPayload, verifyRegistrySignature } from './sign-registry.mjs'

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))

// 1. Existing 4-gate registry validation
execFileSync(process.execPath, [join(ROOT_DIR, 'scripts', 'validate-registry.mjs')], {
  cwd: ROOT_DIR,
  stdio: 'inherit',
})

// 2. Ed25519 sign/verify security matrix (pure in-memory ephemeral keypair — zero repo writes)
{
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' })
  const keyId = 'ephemeral-test-ed25519-1'
  const pubKeys = [{ keyId, algorithm: 'ed25519', publicKeyPem: pubPem }]
  const registryRaw = readFileSync(join(ROOT_DIR, 'registry.json'), 'utf8')
  const futureIso = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString()

  const env = signRegistryPayload({
    registryRaw,
    privateKeyPem: privPem,
    seq: 5,
    keyId,
    commitSha: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
    expiresAt: futureIso,
    requireCommitSha: true,
  })
  const okRes = verifyRegistrySignature({ registryRaw, sigEnvelope: env, publicKeys: pubKeys, minSeq: 5, cachedSha256: env.registrySha256, requireCommitSha: true })
  assert.equal(okRes.ok, true, `expected valid signature: ${JSON.stringify(okRes)}`)

  // Same seq with different digest rejected (replay-detected)
  const replayRes = verifyRegistrySignature({ registryRaw, sigEnvelope: env, publicKeys: pubKeys, minSeq: 5, cachedSha256: '0'.repeat(64) })
  assert.equal(replayRes.ok, false)
  assert.match(replayRes.error, /^replay-detected/)

  // TTL > 90d rejected
  const longTtlEnv = { ...env, expiresAt: new Date(Date.now() + 120 * 24 * 3600 * 1000).toISOString() }
  const longTtlRes = verifyRegistrySignature({ registryRaw, sigEnvelope: longTtlEnv, publicKeys: pubKeys, minSeq: 1 })
  assert.equal(longTtlRes.ok, false)
  assert.match(longTtlRes.error, /^signature-ttl-too-long/)

  // Short non-40-hex commitSha rejected
  const badShaRes = verifyRegistrySignature({ registryRaw, sigEnvelope: { ...env, commitSha: 'deadbeef' }, publicKeys: pubKeys, minSeq: 1, requireCommitSha: true })
  assert.equal(badShaRes.ok, false)
  assert.match(badShaRes.error, /^invalid-commit-sha/)

  // Tampered registry
  const tamperedRes = verifyRegistrySignature({ registryRaw: registryRaw + '\n ', sigEnvelope: env, publicKeys: pubKeys, minSeq: 1 })
  assert.equal(tamperedRes.ok, false)
  assert.equal(tamperedRes.error, 'registry-sha256-mismatch')

  // Forged signature bytes
  const forgedEnv = { ...env, signature: Buffer.alloc(64, 0x42).toString('base64') }
  const forgedRes = verifyRegistrySignature({ registryRaw, sigEnvelope: forgedEnv, publicKeys: pubKeys, minSeq: 1 })
  assert.equal(forgedRes.ok, false)
  assert.equal(forgedRes.error, 'invalid-ed25519-signature')

  // Rollback rejected
  const rollbackRes = verifyRegistrySignature({ registryRaw, sigEnvelope: env, publicKeys: pubKeys, minSeq: 6 })
  assert.equal(rollbackRes.ok, false)
  assert.match(rollbackRes.error, /^rollback-detected/)

  // Expired signature rejected (signed 2m ago with 1m TTL)
  const expiredEnv = signRegistryPayload({
    registryRaw,
    privateKeyPem: privPem,
    seq: 5,
    keyId,
    nowMs: Date.now() - 120_000,
    expiresAt: new Date(Date.now() - 60_000).toISOString(),
  })
  const expiredRes = verifyRegistrySignature({ registryRaw, sigEnvelope: expiredEnv, publicKeys: pubKeys, minSeq: 1 })
  assert.equal(expiredRes.ok, false)
  assert.equal(expiredRes.error, 'signature-expired')

  // Unknown keyId rejected
  const unknownRes = verifyRegistrySignature({ registryRaw, sigEnvelope: env, publicKeys: [], minSeq: 1 })
  assert.equal(unknownRes.ok, false)
  assert.match(unknownRes.error, /^unknown-key-id/)
  console.log('PASS [Gate 5] Ed25519 Sign/Verify Security Matrix (valid/tamper/forge/rollback/expiry/unknown-key)')
}

// 3. --keygen refuses paths inside repository
{
  const tmpDir = mkdtempSync(join(tmpdir(), 'alice-mp-keygen-'))
  try {
    const insideKey = join(ROOT_DIR, 'should-not-exist.pem')
    const outPub = join(tmpDir, 'pub.pem')
    const r = spawnSync(process.execPath, [join(ROOT_DIR, 'scripts', 'sign-registry.mjs'), '--keygen', '--key-out', insideKey, '--pub-out', outPub], { encoding: 'utf8' })
    assert.notEqual(r.status, 0, '--keygen must refuse in-repo private key path')
    assert.match(r.stderr + r.stdout, /REFUSED/)
  } finally {
    rmSync(tmpDir, { recursive: true, force: true })
  }
  console.log('PASS [Gate 6] Keygen In-Repo Private Key Refusal')
}

// 4. index.html static safety audit
{
  const html = readFileSync(join(ROOT_DIR, 'index.html'), 'utf8')
  assert.equal(/\.innerHTML\s*=/.test(html), false, 'index.html must not assign .innerHTML')
  assert.equal(/SAFE_PLUGIN_ID_RE\s*=/.test(html), true, 'index.html must validate plugin.id via SAFE_PLUGIN_ID_RE')
  assert.equal(/SAFE_REPO_URL_RE\s*=/.test(html), true, 'index.html must validate repo URL via SAFE_REPO_URL_RE')
  assert.equal(html.includes('prefers-reduced-motion'), true, 'index.html must respect prefers-reduced-motion')
  console.log('PASS [Gate 7] index.html Zero-innerHTML, Regex Guard & Reduced-Motion Audit')
}

console.log('\nALL 7 MARKETPLACE SECURITY GATES PASS.')
