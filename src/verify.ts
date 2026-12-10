import { base64url, compactDecrypt } from 'jose'
import { VerificationError } from './errors.js'
import type { MdocQuery } from './query.js'
import { assertSessionActive } from './session.js'
import type { Clock, PresentationSession } from './session.js'

export interface DisclosedClaim {
  readonly namespace: string
  readonly element: string
  readonly value: unknown
}

export interface VerifiedMdoc {
  readonly docType: string
  readonly claims: readonly DisclosedClaim[]
}

/**
 * Trusted server dependency, not a decoder. Must reject on any invalid issuer chain,
 * issuer signature, item digest, validity, device signature, transcript or status.
 * Must enforce exactly one document and status=0. Trust anchors are configured
 * out of band by the backend, never taken from an untrusted presentation alone.
 * No default implementation is provided in this first milestone.
 */
export interface MdocVerificationBackend {
  verify(input: {
    deviceResponse: Uint8Array
    expected: {
      clientId: string
      responseUri: string
      nonce: string
      /** Base64url SHA-256 JWK thumbprint. Use its decoded bytes in the final 1.0 transcript. */
      encryptionKeyThumbprint: string
      query: MdocQuery
      now: number
    }
  }): Promise<VerifiedMdoc>
}

export interface ReplayGuard {
  /** Atomically reserve a session id until expiresAt (Unix milliseconds).
   * Return false if already reserved. A failed attempt also consumes the session.
   * Production implementations must share durable state across all workers.
   */
  consume(sessionId: string, expiresAt: number): Promise<boolean>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Decrypt and validate the response envelope, then delegate credential cryptography. */
export async function verifyEncryptedPresentation(input: {
  session: PresentationSession
  response: string
  backend: MdocVerificationBackend
  replayGuard: ReplayGuard
  clock?: Clock
}): Promise<VerifiedMdoc> {
  const { session } = input
  const clock = input.clock ?? Date.now
  assertSessionActive(session, clock())
  if (!input.backend || typeof input.backend.verify !== 'function') {
    throw new VerificationError('invalid_configuration', 'An mdoc verification backend is required')
  }
  if (typeof input.response !== 'string' || !input.response || input.response.length > 1_000_000) {
    throw new VerificationError('invalid_response', 'Missing or oversized encrypted response')
  }
  if (!await input.replayGuard.consume(session.id, session.expiresAt)) {
    throw new VerificationError('replayed_response', 'This presentation session has already been used')
  }
  let payload: unknown
  try {
    const { plaintext, protectedHeader } = await compactDecrypt(input.response, session.encryptionKey, {
      keyManagementAlgorithms: ['ECDH-ES'],
      contentEncryptionAlgorithms: ['A128GCM', 'A256GCM']
    })
    if (protectedHeader.kid !== session.id || protectedHeader.zip !== undefined) {
      throw new Error('Unexpected encryption header')
    }
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
  } catch (cause) {
    throw new VerificationError('invalid_response', 'Encrypted response could not be validated', { cause })
  }
  if (!isRecord(payload) || Object.hasOwn(payload, 'error') ||
    payload.state !== session.state || !isRecord(payload.vp_token)) {
    throw new VerificationError('invalid_response', 'Response state or VP token is invalid')
  }
  const credential = session.query.credentials[0]
  const tokens = payload.vp_token[credential.id]
  if (Object.keys(payload.vp_token).length !== 1 || !Array.isArray(tokens) || tokens.length !== 1 ||
    typeof tokens[0] !== 'string' || !/^[A-Za-z0-9_-]+$/.test(tokens[0])) {
    throw new VerificationError('invalid_response', 'Expected exactly one mdoc for the requested query')
  }
  assertSessionActive(session, clock())
  let result: VerifiedMdoc
  try {
    result = await input.backend.verify({
      deviceResponse: base64url.decode(tokens[0]),
      expected: {
        clientId: session.clientId, responseUri: session.responseUri, nonce: session.nonce,
        encryptionKeyThumbprint: session.encryptionKeyThumbprint, query: session.query, now: clock()
      }
    })
  } catch (cause) {
    throw new VerificationError('invalid_presentation', 'Credential verification failed', { cause })
  }
  assertSessionActive(session, clock())
  if (result.docType !== credential.meta.doctype_value) {
    throw new VerificationError('invalid_presentation', 'Unexpected credential document type')
  }
  const claims = credential.claims.map((requested) => {
    const matches = result.claims.filter((claim) =>
      claim.namespace === requested.path[0] && claim.element === requested.path[1])
    const claim = matches[0]
    if (matches.length !== 1 || !claim || claim.value === undefined || claim.value === null ||
      (requested.values && !requested.values.some((value) => value === claim.value))) {
      throw new VerificationError('claims_not_satisfied', 'Required claims were not satisfied')
    }
    return Object.freeze({ ...claim, value: structuredClone(claim.value) })
  })
  return Object.freeze({ docType: result.docType, claims: Object.freeze(claims) })
}
