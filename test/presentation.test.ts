import { describe, expect, test } from 'bun:test'
import { CompactEncrypt, base64url, importJWK } from 'jose'
import {
  createMdocQuery, createPresentationSession, verifyEncryptedPresentation
} from '../src/index.js'
import type { MdocVerificationBackend, PresentationSession, ReplayGuard, VerifiedMdoc } from '../src/index.js'

const now = Date.UTC(2026, 11, 7, 12)
const namespace = 'example.identity.1'
const query = createMdocQuery({
  id: 'identity', docType: namespace,
  claims: [{ path: [namespace, 'age_over_18'], intent_to_retain: false, values: [true] }]
})

function makeSession() {
  return createPresentationSession({ clientId: 'x509_hash:test', responseUri: 'https://verifier.example/response', query, clock: () => now })
}

function replayGuard(): ReplayGuard {
  const consumed = new Set<string>()
  return { async consume(id) {
    if (consumed.has(id)) return false
    consumed.add(id)
    return true
  } }
}

const verified: VerifiedMdoc = {
  docType: namespace,
  claims: [{ namespace, element: 'age_over_18', value: true }]
}

/** Only tests protocol orchestration; this stand-in does not verify mdoc cryptography. */
function backend(result = verified): MdocVerificationBackend {
  return { async verify() { return result } }
}

async function encrypt(session: PresentationSession, payload: unknown = {
  state: session.state,
  vp_token: { identity: [base64url.encode(new Uint8Array([1, 2, 3]))] }
}, header: Record<string, string> = {}) {
  const key = await importJWK(session.publicEncryptionJwk, 'ECDH-ES')
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: session.id, ...header })
    .encrypt(key)
}

describe('encrypted mdoc presentation orchestration', () => {
  test('binds the backend to the original request and returns only requested claims', async () => {
    const session = await makeSession()
    let called = false
    const result = await verifyEncryptedPresentation({
      session, response: await encrypt(session), replayGuard: replayGuard(), clock: () => now,
      backend: { async verify(input) {
        called = true
        expect([...input.deviceResponse]).toEqual([1, 2, 3])
        expect(input.expected).toEqual({
          clientId: session.clientId, responseUri: session.responseUri, nonce: session.nonce,
          encryptionKeyThumbprint: session.encryptionKeyThumbprint, query: session.query, now
        })
        return { ...verified, claims: [...verified.claims, { namespace, element: 'name', value: 'Not requested' }] }
      } }
    })
    expect(called).toBe(true)
    expect(result).toEqual(verified)
    expect(session.encryptionKey.extractable).toBe(false)
    expect(session.publicEncryptionJwk.d).toBeUndefined()
  })

  test('blocks simultaneous responses with an atomic replay guard', async () => {
    const session = await makeSession()
    const input = { session, response: await encrypt(session), replayGuard: replayGuard(), backend: backend(), clock: () => now }
    const results = await Promise.allSettled([verifyEncryptedPresentation(input), verifyEncryptedPresentation(input)])
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1)
    expect(results.find((result) => result.status === 'rejected')).toMatchObject({ reason: { code: 'replayed_response' } })
  })

  test('does not expose decoded data after a backend rejects the credential', async () => {
    const session = await makeSession()
    const input = {
      session, response: await encrypt(session), replayGuard: replayGuard(), clock: () => now,
      backend: { async verify(): Promise<VerifiedMdoc> { throw new Error('Untrusted issuer') } }
    }
    await expect(verifyEncryptedPresentation(input)).rejects.toMatchObject({ code: 'invalid_presentation' })
    await expect(verifyEncryptedPresentation(input)).rejects.toMatchObject({ code: 'replayed_response' })
  })

  test('requires an explicitly configured credential backend', async () => {
    const session = await makeSession()
    await expect(verifyEncryptedPresentation({
      session, response: await encrypt(session), replayGuard: replayGuard(), clock: () => now,
      backend: undefined as unknown as MdocVerificationBackend
    })).rejects.toMatchObject({ code: 'invalid_configuration' })
  })

  test('rejects expired responses before invoking cryptography', async () => {
    const session = await makeSession()
    await expect(verifyEncryptedPresentation({
      session, response: await encrypt(session), replayGuard: replayGuard(), backend: backend(), clock: () => session.expiresAt
    })).rejects.toMatchObject({ code: 'expired_session' })
  })

  test('rejects a session that expires during backend verification', async () => {
    const session = await makeSession()
    let time = now
    await expect(verifyEncryptedPresentation({
      session, response: await encrypt(session), replayGuard: replayGuard(), clock: () => time,
      backend: { async verify() {
        time = session.expiresAt
        return verified
      } }
    })).rejects.toMatchObject({ code: 'expired_session' })
  })

  for (const [label, makePayload] of [
    ['wrong state', (s: PresentationSession) => ({ state: 'wrong', vp_token: { identity: ['AQID'] } })],
    ['wrong query id', (s: PresentationSession) => ({ state: s.state, vp_token: { other: ['AQID'] } })],
    ['extra credential', (s: PresentationSession) => ({ state: s.state, vp_token: { identity: ['AQID'], other: ['AQID'] } })],
    ['multiple documents', (s: PresentationSession) => ({ state: s.state, vp_token: { identity: ['AQID', 'BAUG'] } })],
    ['legacy bare token', (s: PresentationSession) => ({ state: s.state, vp_token: 'AQID' })],
    ['invalid token encoding', (s: PresentationSession) => ({ state: s.state, vp_token: { identity: ['%%%'] } })],
    ['wallet error', (s: PresentationSession) => ({ state: s.state, error: 'access_denied' })],
    ['conflicting error and token', (s: PresentationSession) => ({ state: s.state, error: 'access_denied', vp_token: { identity: ['AQID'] } })]
  ] as const) {
    test(`rejects ${label}`, async () => {
      const session = await makeSession()
      await expect(verifyEncryptedPresentation({
        session, response: await encrypt(session, makePayload(session)), backend: backend(),
        replayGuard: replayGuard(), clock: () => now
      })).rejects.toMatchObject({ code: 'invalid_response' })
    })
  }

  test('rejects a mismatched encryption key id', async () => {
    const session = await makeSession()
    await expect(verifyEncryptedPresentation({
      session, response: await encrypt(session, undefined, { kid: 'another-session' }),
      backend: backend(), replayGuard: replayGuard(), clock: () => now
    })).rejects.toMatchObject({ code: 'invalid_response' })
  })

  test('rejects tampered encrypted data', async () => {
    const session = await makeSession()
    const response = await encrypt(session)
    const parts = response.split('.')
    parts[3] = `${parts[3]![0] === 'x' ? 'y' : 'x'}${parts[3]!.slice(1)}`
    await expect(verifyEncryptedPresentation({
      session, response: parts.join('.'), backend: backend(), replayGuard: replayGuard(), clock: () => now
    })).rejects.toMatchObject({ code: 'invalid_response' })
  })

  for (const [label, result, code] of [
    ['wrong document type', { ...verified, docType: 'other' }, 'invalid_presentation'],
    ['missing claim', { ...verified, claims: [] }, 'claims_not_satisfied'],
    ['unsatisfied predicate', { ...verified, claims: [{ namespace, element: 'age_over_18', value: false }] }, 'claims_not_satisfied'],
    ['duplicate claim', { ...verified, claims: [...verified.claims, ...verified.claims] }, 'claims_not_satisfied']
  ] as const) {
    test(`rejects ${label}`, async () => {
      const session = await makeSession()
      await expect(verifyEncryptedPresentation({
        session, response: await encrypt(session), backend: backend(result), replayGuard: replayGuard(), clock: () => now
      })).rejects.toMatchObject({ code })
    })
  }
})

test('requires explicit minimal mdoc claims and secure response endpoints', async () => {
  expect(() => createMdocQuery({ id: 'a', docType: namespace, claims: [] })).toThrow()
  expect(() => createMdocQuery({ id: 'a', docType: namespace, claims: [...query.credentials[0].claims, ...query.credentials[0].claims] })).toThrow()
  await expect(createPresentationSession({ clientId: 'a', responseUri: 'http://example.test/response', query })).rejects.toThrow()
  await expect(createPresentationSession({ clientId: 'a', responseUri: 'https://example.test/response', query, ttlSeconds: Infinity })).rejects.toThrow()
})
