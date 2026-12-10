import { base64url, calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose'
import type { JWK } from 'jose'
import { requireHttps, VerificationError } from './errors.js'
import { createMdocQuery } from './query.js'
import type { MdocQuery } from './query.js'

export type Clock = () => number

export function randomToken(): string {
  return base64url.encode(crypto.getRandomValues(new Uint8Array(32)))
}

/** Server-only state. Never return this object or its private key to the browser. */
export interface PresentationSession {
  readonly id: string
  readonly state: string
  readonly nonce: string
  readonly clientId: string
  readonly responseUri: string
  readonly query: MdocQuery
  readonly createdAt: number
  readonly expiresAt: number
  readonly encryptionKey: CryptoKey
  readonly publicEncryptionJwk: Readonly<JWK>
  readonly encryptionKeyThumbprint: string
}

export async function createPresentationSession(input: {
  clientId: string
  responseUri: string
  query: MdocQuery
  ttlSeconds?: number
  clock?: Clock
}): Promise<PresentationSession> {
  const ttl = input.ttlSeconds ?? 180
  if (!input.clientId.trim() || !Number.isInteger(ttl) || ttl < 1 || ttl > 300) {
    throw new VerificationError('invalid_configuration', 'A client id and lifetime between 1 and 300 seconds are required')
  }
  requireHttps(input.responseUri)
  if (input.query.credentials.length !== 1 || input.query.credentials[0].format !== 'mso_mdoc') {
    throw new VerificationError('invalid_configuration', 'Only a single mdoc credential is supported')
  }
  const credential = input.query.credentials[0]
  const query = createMdocQuery({ id: credential.id, docType: credential.meta.doctype_value, claims: credential.claims })
  const createdAt = (input.clock ?? Date.now)()
  if (!Number.isFinite(createdAt)) {
    throw new VerificationError('invalid_configuration', 'Invalid clock')
  }
  const id = randomToken()
  const { privateKey, publicKey } = await generateKeyPair('ECDH-ES', { crv: 'P-256' })
  const publicEncryptionJwk = Object.freeze({
    ...await exportJWK(publicKey), kid: id, use: 'enc', alg: 'ECDH-ES'
  })
  return Object.freeze({
    id, state: randomToken(), nonce: randomToken(), clientId: input.clientId,
    responseUri: input.responseUri, query, createdAt, expiresAt: createdAt + ttl * 1000,
    encryptionKey: privateKey, publicEncryptionJwk,
    encryptionKeyThumbprint: await calculateJwkThumbprint(publicEncryptionJwk, 'sha256')
  })
}

export function assertSessionActive(session: PresentationSession, now = Date.now()): void {
  if (!Number.isFinite(now) || now < session.createdAt || now >= session.expiresAt) {
    throw new VerificationError('expired_session', 'Presentation session is no longer active')
  }
}
