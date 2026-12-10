import { VerificationError } from './errors.js'

export type ClaimValue = string | number | boolean

export interface MdocClaim {
  readonly path: readonly [namespace: string, element: string]
  readonly intent_to_retain: boolean
  readonly values?: readonly ClaimValue[]
}

export interface MdocQuery {
  readonly credentials: readonly [{
    readonly id: string
    readonly format: 'mso_mdoc'
    readonly meta: { readonly doctype_value: string }
    readonly claims: readonly MdocClaim[]
  }]
}

/** Initial scope: one mdoc credential, all requested claims required, no alternatives. */
export function createMdocQuery(input: {
  id: string
  docType: string
  claims: readonly MdocClaim[]
}): MdocQuery {
  if (!/^[a-zA-Z0-9_-]+$/.test(input.id) || !input.docType.trim() || !input.claims.length) {
    throw new VerificationError('invalid_configuration', 'A query needs an id, document type, and explicit claims')
  }
  const paths = new Set<string>()
  const claims = input.claims.map((claim) => {
    if (claim.path.length !== 2 || claim.path.some((part) => typeof part !== 'string' || !part.trim()) ||
      typeof claim.intent_to_retain !== 'boolean') {
      throw new VerificationError('invalid_configuration', 'mdoc claims need a namespace, element, and retention choice')
    }
    const path = JSON.stringify(claim.path)
    if (paths.has(path)) {
      throw new VerificationError('invalid_configuration', 'Duplicate claim path')
    }
    paths.add(path)
    if (claim.values && (!claim.values.length || claim.values.some((value) =>
      !['string', 'number', 'boolean'].includes(typeof value) ||
      (typeof value === 'number' && !Number.isFinite(value))))) {
      throw new VerificationError('invalid_configuration', 'Claim values must be nonempty finite JSON primitives')
    }
    return Object.freeze({
      path: Object.freeze([...claim.path]) as readonly [string, string],
      intent_to_retain: claim.intent_to_retain,
      ...(claim.values ? { values: Object.freeze([...claim.values]) } : {})
    })
  })
  return Object.freeze({
    credentials: Object.freeze([Object.freeze({
      id: input.id,
      format: 'mso_mdoc' as const,
      meta: Object.freeze({ doctype_value: input.docType }),
      claims: Object.freeze(claims)
    })]) as MdocQuery['credentials']
  })
}
